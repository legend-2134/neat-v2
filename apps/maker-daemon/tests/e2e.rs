//! End-to-end: real otc-board over HTTP on localhost, the maker-daemon state machine, a
//! taker client, the real SBPFv3 escrow in LiteSVM (`swap_sim::chain::Chain`) and a mocked
//! monerod (`xmr_core::node_rpc` over a mock transport) serving the taker's lock tx.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex};

use base64::Engine as _;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use maker_daemon::board_client::BoardClient;
use maker_daemon::chain::{AccountInfo, SolanaChain};
use maker_daemon::keys::{journal_key, JournalStore, KeypairSigner};
use maker_daemon::maker::{system_now, Maker, MakerConfig, Phase};
use maker_daemon::Error;
use otc_board::api::{router, system_clock, AppState};
use otc_board::board::{Board, BoardConfig};
use otc_board::rpc::MockRpc;
use otc_board::wire::*;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use swap_sim::chain::{tag, Chain};
use xmr_core::journal::{Entry, Journal, SwapStatus};
use xmr_core::l1::{self, TxOutput};
use xmr_core::lws::HttpTransport;
use xmr_core::monero::Network;
use xmr_core::node_rpc::MoneroNodeRpc;
use xmr_core::pok::{Role, SwapContext};
use xmr_core::scalar::random_nonzero_scalar;
use xmr_core::swap::{reconstruct_spend_key, verify_counterparty, Announcement, PartyKeys, SharedSwap};

const SOL: u64 = 1_000_000_000;

// ------------------------------------------------------------------ board server

fn spawn_board(program_id: Address, rpc: Arc<MockRpc>) -> (String, Arc<Board>) {
    let board = Arc::new(Board::open_memory(rpc, BoardConfig::new(program_id)).unwrap());
    let (tx, rx) = mpsc::channel();
    let b = board.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let app = router(AppState { board: b, trust_forwarded_for: false, clock: system_clock() });
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
        });
    });
    (format!("http://{}", rx.recv().unwrap()), board)
}

// ------------------------------------------------------------------ LiteSVM adapter

#[derive(Clone)]
struct SvmChain(Rc<RefCell<Chain>>);

impl SolanaChain for SvmChain {
    fn slot(&self) -> Result<u64, Error> {
        Ok(self.0.borrow().svm.get_sysvar::<solana_clock::Clock>().slot)
    }
    fn latest_blockhash(&self) -> Result<Hash, Error> {
        Ok(self.0.borrow().svm.latest_blockhash())
    }
    fn send_transaction(&self, tx: &Transaction) -> Result<String, Error> {
        let mut c = self.0.borrow_mut();
        c.svm.send_transaction(tx.clone()).map_err(|f| Error::Chain(format!("{:?} logs={:?}", f.err, f.meta.logs)))?;
        c.svm.expire_blockhash();
        Ok(maker_daemon::escrow::tx_sig_b58(tx))
    }
    fn account(&self, addr: &Address) -> Result<Option<AccountInfo>, Error> {
        Ok(self
            .0
            .borrow()
            .svm
            .get_account(addr)
            .map(|a| AccountInfo { owner: a.owner.to_bytes(), lamports: a.lamports, data: a.data }))
    }
}

// ------------------------------------------------------------------ mock monerod

struct LockTx {
    outputs: Vec<TxOutput>,
    tx_pubkey: [u8; 32],
    block_height: u64,
    unlock_time: u64,
}

#[derive(Default)]
struct NodeState {
    /// Chain length (top block = height - 1).
    height: u64,
    txs: HashMap<[u8; 32], LockTx>,
    calls: Vec<String>,
}

#[derive(Clone, Default)]
struct MockNode(Arc<Mutex<NodeState>>);

fn h32(b: u8) -> String {
    hex::encode([b; 32])
}

impl HttpTransport for MockNode {
    fn post_json(&self, url: &str, body: &str) -> xmr_core::Result<String> {
        let mut st = self.0.lock().unwrap();
        let req: Value = serde_json::from_str(body).unwrap();
        if url.ends_with("/json_rpc") {
            let method = req["method"].as_str().unwrap().to_string();
            st.calls.push(method.clone());
            let result = match method.as_str() {
                "get_info" => json!({
                    "status": "OK", "untrusted": false, "height": st.height, "target_height": st.height,
                    "mainnet": true, "testnet": false, "stagenet": false, "nettype": "mainnet",
                    "synchronized": true, "busy_syncing": false, "top_block_hash": h32(0xaa),
                }),
                "get_block_header_by_height" => {
                    let h = req["params"]["height"].as_u64().unwrap();
                    json!({"status": "OK", "untrusted": false, "block_header": {
                        "hash": h32(0xbb), "height": h, "prev_hash": h32(0xcc), "timestamp": 1_700_000_000u64,
                        "num_txes": 1, "depth": st.height - 1 - h, "orphan_status": false, "major_version": 16,
                    }})
                }
                other => panic!("unexpected monerod method {other}"),
            };
            return Ok(json!({"jsonrpc": "2.0", "id": "0", "result": result}).to_string());
        }
        assert!(url.ends_with("/get_transactions"), "{url}");
        st.calls.push("get_transactions".into());
        let mut txs = Vec::new();
        let mut missed = Vec::new();
        for h in req["txs_hashes"].as_array().unwrap() {
            let hash: [u8; 32] = hex::decode(h.as_str().unwrap()).unwrap().try_into().unwrap();
            match st.txs.get(&hash) {
                Some(t) => {
                    let mut extra = vec![1u8];
                    extra.extend_from_slice(&t.tx_pubkey);
                    let as_json = json!({
                        "version": 2, "unlock_time": t.unlock_time, "vin": [],
                        "vout": t.outputs.iter().map(|o| json!({"amount": 0, "target": {"tagged_key": {
                            "key": hex::encode(o.one_time_key), "view_tag": hex::encode([o.view_tag.unwrap()])}}})).collect::<Vec<_>>(),
                        "extra": extra,
                        "rct_signatures": {"type": 6, "txnFee": 30_000,
                            "ecdhInfo": t.outputs.iter().map(|o| json!({"amount": hex::encode(o.amount_xor)})).collect::<Vec<_>>(),
                            "outPk": t.outputs.iter().map(|o| hex::encode(o.commitment)).collect::<Vec<_>>()},
                    });
                    txs.push(json!({
                        "tx_hash": hex::encode(hash), "as_json": as_json.to_string(), "in_pool": false,
                        "block_height": t.block_height, "confirmations": st.height - t.block_height, "double_spend_seen": false,
                    }));
                }
                None => missed.push(hex::encode(hash)),
            }
        }
        Ok(json!({"status": "OK", "untrusted": false, "txs": txs, "missed_tx": missed}).to_string())
    }
}

// ------------------------------------------------------------------ taker (Alice)

struct Signer2<'a>(&'a Keypair);
impl MsgSigner for Signer2<'_> {
    fn pubkey(&self) -> [u8; 32] {
        self.0.pubkey().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        *self.0.sign_message(msg).as_array()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LockPlan {
    Honest,
    Never,
    TimeLocked,
}

struct Taker {
    kp: Keypair,
    keys: PartyKeys,
    board: BoardClient,
    room: RoomView,
    swap_id: [u8; 32],
    maker: Address,
    program_id: Address,
    plan: LockPlan,
    since: u64,
    posted_r1: bool,
    posted_r2: bool,
    maker_ann: Option<Announcement>,
    shared: Option<SharedSwap>,
    escrow_init: Option<EscrowInitBody>,
    lock: Option<(TxOutput, [u8; 32])>,
    lock_claim_ok: bool,
    finalized: bool,
    leak_rejected: Option<String>,
}

impl Taker {
    fn signer(&self) -> Signer2<'_> {
        Signer2(&self.kp)
    }
    fn ctx(&self) -> SwapContext {
        SwapContext { swap_id: self.swap_id, alice_sol_pubkey: self.kp.pubkey().to_bytes(), bob_sol_pubkey: self.maker.to_bytes() }
    }
    fn post(&self, round: u8, kind: &str, body: String) -> Result<MessageView, Error> {
        let m = PostMessage::sign(&self.swap_id, round, kind, body, system_now(), &self.signer());
        self.board.post_message(&self.room.swap_id, &m)
    }

    fn step(&mut self, chain: &Rc<RefCell<Chain>>, node: &MockNode) {
        if !self.posted_r1 {
            let a = self.keys.announce();
            self.post(1, kind::ANNOUNCE, json!({"spend_pub": hex::encode(a.spend_pub), "view_pub": hex::encode(a.view_pub)}).to_string())
                .unwrap();
            self.posted_r1 = true;
            // A buggy/malicious client tries to push the real secret spend share through the board.
            let leak = json!({"tx_hash": hex::encode(self.keys.spend_share().to_bytes()), "amount_piconero": 1});
            match self.post(3, kind::XMR_LOCK, leak.to_string()) {
                Err(Error::BoardApi { status, code, message }) => {
                    assert_eq!((status, code.as_str()), (422, "secret_rejected"), "{message}");
                    self.leak_rejected = Some(message);
                }
                other => panic!("s_a leak was not rejected: {other:?}"),
            }
        }
        let auth = ReadAuth::sign(&self.swap_id, system_now(), &self.signer());
        let resp = self.board.messages(&self.room.swap_id, &auth, self.since, 0).unwrap();
        for m in resp.messages {
            self.since = m.seq;
            if m.sender_sol_pubkey != self.room.maker_sol_pubkey {
                continue;
            }
            let sig = parse_sig(&m.signature).unwrap();
            let pk = self.maker.to_bytes();
            assert!(verify_sig(&pk, &msg_signing_bytes(&self.swap_id, &pk, m.round, &m.kind, &m.body, m.timestamp), &sig));
            match m.kind.as_str() {
                kind::ANNOUNCE => {
                    let a: AnnounceBody = serde_json::from_str(&m.body).unwrap();
                    self.maker_ann = Some(Announcement {
                        spend_pub: parse_hex32(&a.spend_pub, "").unwrap(),
                        view_pub: parse_hex32(&a.view_pub, "").unwrap(),
                    });
                }
                kind::HANDSHAKE => {
                    let h: HandshakeBody = serde_json::from_str(&m.body).unwrap();
                    let vc = verify_counterparty(&self.ctx(), Role::Alice, &self.keys.spend_pub(), &self.maker_ann.unwrap(), &h.to_msg().unwrap())
                        .unwrap();
                    self.shared = Some(self.keys.derive_shared(&vc, Network::Mainnet).unwrap());
                }
                kind::ESCROW_INIT => self.escrow_init = Some(serde_json::from_str(&m.body).unwrap()),
                kind::LOCK_CLAIM_PARTIAL if !self.lock_claim_ok => {
                    let b: LockClaimPartialBody = serde_json::from_str(&m.body).unwrap();
                    self.claim(chain, &b.tx_base64);
                }
                _ => {}
            }
        }
        if let (Some(ann), false) = (self.maker_ann, self.posted_r2) {
            let msg = self.keys.handshake_msg(&self.ctx(), &ann.spend_pub, &mut OsRng).unwrap();
            self.post(2, kind::HANDSHAKE, serde_json::to_string(&HandshakeBody::from_msg(&msg)).unwrap()).unwrap();
            self.posted_r2 = true;
        }
        if let (Some(init), None, Some(shared)) = (&self.escrow_init, &self.lock, &self.shared) {
            if self.plan == LockPlan::Never {
                return;
            }
            // Alice checks the escrow byte-for-byte before locking any XMR.
            let c = chain.borrow();
            let (pda, _) = c.escrow_pda(&self.swap_id, &self.maker);
            assert_eq!(init.escrow_pda, pda.to_string());
            let e = c.escrow(&pda).expect("escrow live");
            assert_eq!(e.state, 0);
            assert_eq!(e.alice, self.kp.pubkey().to_bytes());
            assert_eq!(e.bob, self.maker.to_bytes());
            assert_eq!(e.s_a_point, self.keys.spend_pub());
            assert_eq!(e.s_b_point, self.maker_ann.unwrap().spend_pub);
            assert_eq!(e.amount, self.room.sol_lamports);
            assert_eq!((e.t1c, e.t1r, e.t2), (init.t1_cancel_start, init.t1_claim_reveal_end, init.t2_slash_start));
            assert!(e.lamports >= c.rent_exempt_escrow() + e.amount);
            drop(c);
            // Lock XMR: a decoy output plus the swap output in one tx.
            let r = random_nonzero_scalar(&mut OsRng);
            let mut st = node.0.lock().unwrap();
            let height = st.height;
            let decoy_spend = EdwardsPoint::mul_base(&random_nonzero_scalar(&mut OsRng));
            let decoy_view = EdwardsPoint::mul_base(&random_nonzero_scalar(&mut OsRng));
            let decoy = l1::create_output(&r, &decoy_spend, &decoy_view, 0, 123, height);
            let out = l1::create_output(&r, &shared.p_swap, &shared.view_pub, 1, self.room.xmr_piconeros, height);
            let mut tx_hash = [0u8; 32];
            OsRng.fill_bytes(&mut tx_hash);
            st.txs.insert(
                tx_hash,
                LockTx {
                    outputs: vec![decoy, out],
                    tx_pubkey: out.tx_pubkey,
                    block_height: height,
                    unlock_time: if self.plan == LockPlan::TimeLocked { 5_000_000 } else { 0 },
                },
            );
            st.height = height + 1; // mined; one confirmation
            drop(st);
            self.lock = Some((out, tx_hash));
            let body = json!({"tx_hash": hex::encode(tx_hash), "amount_piconero": self.room.xmr_piconeros});
            self.post(3, kind::XMR_LOCK, body.to_string()).unwrap();
        }
    }

    fn claim(&mut self, chain: &Rc<RefCell<Chain>>, tx_b64: &str) {
        let alice = self.kp.pubkey();
        let escrow = maker_daemon::escrow::escrow_pda(&self.program_id, &self.swap_id, &self.maker);
        // Same structural check the board ran, re-done client side.
        let mut tx = otc_board::txcheck::check_partial_lock_claim(tx_b64, &self.program_id, &alice, &self.maker, &escrow).unwrap();
        let bh = tx.message.recent_blockhash;
        tx.partial_sign(&[&self.kp], bh);
        let mut c = chain.borrow_mut();
        c.svm.send_transaction(tx).expect("co-signed lock_claim accepted by the program");
        assert_eq!(c.escrow(&escrow).unwrap().state, 1, "ClaimLocked");
        let fin = c.op_ix(tag::FINALIZE_CLAIM, &alice, &escrow, Some(self.keys.spend_share().to_bytes()));
        let out = c.send(fin, &[&self.kp]);
        assert!(out.is_ok(), "finalize_claim: {out:?}");
        assert_eq!(c.escrow(&escrow).unwrap().state, 3, "Claimed");
        drop(c);
        self.lock_claim_ok = true;
        self.post(3, kind::FINALIZE_NOTICE, json!({"tx_sig": b58(&[9u8; 64])}).to_string()).unwrap();
        self.finalized = true;
    }
}

// ------------------------------------------------------------------ harness

struct World {
    chain: Rc<RefCell<Chain>>,
    node: MockNode,
    board: Arc<Board>,
    maker: Maker<SvmChain, MockNode>,
    maker_journal_key: zeroize::Zeroizing<[u8; 32]>,
    journal_path: std::path::PathBuf,
    taker: Taker,
    maker_pk: Address,
}

fn world(plan: LockPlan) -> World {
    let chain = Rc::new(RefCell::new(Chain::new()));
    let program_id = chain.borrow().program_id;
    let rpc = Arc::new(MockRpc::new());
    let (url, board) = spawn_board(program_id, rpc.clone());

    let maker_kp = Keypair::new();
    let taker_kp = Keypair::new();
    let maker_pk = maker_kp.pubkey();
    chain.borrow_mut().fund(&maker_pk, 100 * SOL);
    chain.borrow_mut().fund(&taker_kp.pubkey(), SOL);
    rpc.set_balance(&maker_pk.to_bytes(), 100 * SOL);

    let node = MockNode::default();
    node.0.lock().unwrap().height = 3_000_000;
    let mut dir = std::env::temp_dir();
    dir.push(format!("maker-journal-{}.bin", hex::encode(OsRng.next_u64().to_le_bytes())));
    let jkey = journal_key(&maker_kp);
    let journal = JournalStore::open(Some(dir.clone()), jkey.clone()).unwrap();
    let mut maker = Maker::new(
        MakerConfig::new(program_id, Network::Mainnet),
        maker_kp,
        BoardClient::new(&url),
        SvmChain(chain.clone()),
        MoneroNodeRpc::new("http://monerod.invalid:18081", node.clone()).unwrap(),
        journal,
    );

    // Maker posts a signed XMR_TO_SOL offer: 0.5 XMR per SOL, 10 confirmations.
    let mut offer_id = [0u8; 16];
    OsRng.fill_bytes(&mut offer_id);
    let terms = OfferTerms {
        offer_id,
        maker: maker_pk.to_bytes(),
        side: Side::XmrToSol,
        min_sol_lamports: SOL,
        max_sol_lamports: 10 * SOL,
        rate_piconeros_per_sol: 500_000_000_000,
        required_xmr_confs: 10,
        t1_window_slots: 1_500,
        t2_window_slots: 18_000,
        expires_at_unix: system_now() + 3_600,
    };
    maker.post_offer(terms).unwrap();

    // Taker finds it and takes 3 SOL worth.
    let tboard = BoardClient::new(&url);
    let offers = tboard.list_offers().unwrap();
    assert_eq!(offers.len(), 1);
    let t = offers[0].offer.verify().unwrap();
    let mut swap_id = [0u8; 32];
    OsRng.fill_bytes(&mut swap_id);
    let take = TakeRequest::sign(&swap_id, &t.offer_id, 3 * SOL, system_now(), &Signer2(&taker_kp));
    let room = tboard.take(&take).unwrap();
    assert_eq!(room.xmr_piconeros, 1_500_000_000_000);

    let taker = Taker {
        kp: taker_kp,
        keys: PartyKeys::generate(Role::Alice, &mut OsRng),
        board: tboard,
        room,
        swap_id,
        maker: maker_pk,
        program_id,
        plan,
        since: 0,
        posted_r1: false,
        posted_r2: false,
        maker_ann: None,
        shared: None,
        escrow_init: None,
        lock: None,
        lock_claim_ok: false,
        finalized: false,
        leak_rejected: None,
    };
    World { chain, node, board, maker, maker_journal_key: jkey, journal_path: dir, taker, maker_pk }
}

fn journal_entry(w: &World) -> xmr_core::journal::PtlcEntry {
    let blob = std::fs::read(&w.journal_path).unwrap();
    let j = Journal::open(&blob, &w.maker_journal_key).unwrap();
    match j.get(&format!("ptlc:{}", hex::encode(w.taker.swap_id))).unwrap() {
        Entry::Ptlc(p) => p.clone(),
        _ => unreachable!(),
    }
}

fn encodings(s: &Scalar) -> Vec<String> {
    let le = s.to_bytes();
    let mut be = le;
    be.reverse();
    vec![
        hex::encode(le),
        hex::encode(le).to_uppercase(),
        hex::encode(be),
        bs58::encode(le).into_string(),
        base64::engine::general_purpose::STANDARD.encode(le),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(le),
    ]
}

#[test]
fn e2e_xmr_to_sol_otc_swap_through_the_board() {
    let mut w = world(LockPlan::Honest);
    let alice_start = w.chain.borrow().lamports(&w.taker.kp.pubkey());
    let mut saw_pending = false;
    for _ in 0..200 {
        w.maker.tick().unwrap();
        w.taker.step(&w.chain, &w.node);
        if let Some(s) = w.maker.swap(&w.taker.swap_id) {
            if s.last_note.contains("XMR lock pending") {
                saw_pending = true;
            }
            if s.phase == Phase::Closed {
                break;
            }
        }
        // Monero keeps mining while the maker waits for depth.
        if w.taker.lock.is_some() {
            w.node.0.lock().unwrap().height += 1;
        }
    }
    let swap = w.maker.swap(&w.taker.swap_id).expect("maker adopted the room");
    assert_eq!(swap.phase, Phase::Closed, "last note: {}", swap.last_note);
    assert!(saw_pending, "maker waited for 10 confirmations before co-signing");
    assert!(w.taker.leak_rejected.as_deref().unwrap().contains("secret spend scalar"));
    assert!(w.taker.lock_claim_ok && w.taker.finalized);

    // Maker's own monerod was consulted (inclusion + depth), never the taker's word.
    let calls = w.node.0.lock().unwrap().calls.clone();
    assert!(calls.iter().any(|c| c == "get_transactions") && calls.iter().any(|c| c == "get_block_header_by_height"));

    // Escrow closed by the maker; Alice received exactly the amount (minus her 2-signature fee).
    let c = w.chain.borrow();
    assert!(c.escrow(&swap.escrow).is_none(), "escrow closed");
    assert_eq!(c.lamports(&w.taker.kp.pubkey()), alice_start + 3 * SOL - 10_000);
    drop(c);

    // The maker reconstructed exactly the one-time spend key of the locked output.
    let (lock_out, _) = w.taker.lock.unwrap();
    let entry = journal_entry(&w);
    assert_eq!(entry.role, "bob");
    assert_eq!(entry.status, SwapStatus::Settled);
    assert_eq!(entry.pda, swap.escrow.to_string());
    let s_a = *w.taker.keys.spend_share();
    let s_b = Scalar::from_canonical_bytes(entry.s_local).unwrap();
    let shared = w.taker.shared.as_ref().unwrap();
    let x = reconstruct_spend_key(&s_a, &s_b, &shared.p_swap).unwrap();
    let scanned = l1::scan_output(&shared.v_swap, &shared.p_swap, &lock_out).unwrap();
    let expected = scanned.one_time_spend_key(&x).unwrap();
    let got = swap.sweep_key().expect("sweep key");
    assert_eq!(*got, *expected);
    assert_eq!(EdwardsPoint::mul_base(got).compress().to_bytes(), lock_out.one_time_key);

    // The journal on disk is encrypted.
    let raw = std::fs::read(&w.journal_path).unwrap();
    assert!(!raw.windows(32).any(|win| win == s_b.to_bytes()));
    assert!(!String::from_utf8_lossy(&raw).contains(&hex::encode(s_b.to_bytes())));

    // The board never saw s_a, s_b, x or the one-time key, in any encoding.
    let room = w.board.get_room(&w.taker.room.swap_id, system_now()).unwrap();
    assert_eq!(room.status, "closed");
    let dump = w.board.with_conn(otc_board::db::dump_all_text).unwrap().join("\n");
    assert!(dump.contains(&hex::encode(w.taker.keys.spend_pub())), "sanity: public data is stored");
    for secret in [s_a, s_b, *x, *expected] {
        for enc in encodings(&secret) {
            assert!(!dump.contains(&enc), "secret leaked into board DB");
        }
    }
    // Stronger: re-run the board's own detector over every stored value.
    let mut prot = otc_board::secrets::Protected::new();
    prot.push(EdwardsPoint::mul_base(&s_a), "S_a");
    prot.push(EdwardsPoint::mul_base(&s_b), "S_b");
    prot.push(shared.p_swap, "P_swap");
    otc_board::secrets::scan_text(&dump, &prot).expect("no stored token decodes to a secret spend scalar");
    let _ = std::fs::remove_file(&w.journal_path);
}

#[test]
fn e2e_maker_refunds_when_taker_never_locks() {
    let mut w = world(LockPlan::Never);
    let bob_start = w.chain.borrow().lamports(&w.maker_pk);
    for _ in 0..20 {
        w.maker.tick().unwrap();
        w.taker.step(&w.chain, &w.node);
    }
    let t1c = {
        let s = w.maker.swap(&w.taker.swap_id).unwrap();
        assert_eq!(s.phase, Phase::EscrowFunded);
        s.init_args().unwrap().t1c
    };
    w.chain.borrow_mut().warp(t1c);
    for _ in 0..5 {
        w.maker.tick().unwrap();
    }
    let s = w.maker.swap(&w.taker.swap_id).unwrap();
    assert_eq!(s.phase, Phase::Refunded, "{}", s.last_note);
    let c = w.chain.borrow();
    let e = c.escrow(&s.escrow).unwrap();
    assert_eq!(e.state, 4, "Refunded");
    // The refund revealed s_b, so Alice could recover any XMR she might have sent.
    let entry = journal_entry(&w);
    assert_eq!(e.revealed_secret, entry.s_local);
    assert_eq!(entry.status, SwapStatus::Settled);
    // Bob got the amount back; only rent (until Alice closes) and fees are outstanding.
    let bob_now = c.lamports(&w.maker_pk);
    assert_eq!(bob_start - bob_now, c.rent_exempt_escrow() + 3 * 5_000);
    let _ = std::fs::remove_file(&w.journal_path);
}

#[test]
fn e2e_maker_never_cosigns_a_time_locked_xmr_output() {
    let mut w = world(LockPlan::TimeLocked);
    for _ in 0..40 {
        w.maker.tick().unwrap();
        w.taker.step(&w.chain, &w.node);
        if w.taker.lock.is_some() {
            w.node.0.lock().unwrap().height += 1;
        }
    }
    let s = w.maker.swap(&w.taker.swap_id).unwrap();
    assert_eq!(s.phase, Phase::EscrowFunded, "never moved to ClaimCosigned");
    assert!(s.last_note.contains("unlock_time"), "{}", s.last_note);
    assert!(!w.taker.lock_claim_ok);
    let room = w.board.get_room(&w.taker.room.swap_id, system_now()).unwrap();
    assert_eq!(room.status, "xmr_locked", "no lock_claim was ever posted");
    // After t1c the maker takes the refund path.
    let t1c = s.init_args().unwrap().t1c;
    w.chain.borrow_mut().warp(t1c);
    for _ in 0..5 {
        w.maker.tick().unwrap();
    }
    assert_eq!(w.maker.swap(&w.taker.swap_id).unwrap().phase, Phase::Refunded);
    let _ = std::fs::remove_file(&w.journal_path);
}

#[test]
fn dry_run_chain_never_broadcasts() {
    let kp = Keypair::new();
    let chain = maker_daemon::chain::JsonRpcChain::new("http://127.0.0.1:1", true);
    let ix = maker_daemon::escrow::op_ix(&Address::new_from_array([1; 32]), tag::CLOSE_ESCROW, &kp.pubkey(), &Address::new_from_array([2; 32]), None);
    let tx = maker_daemon::escrow::signed_tx(ix, &kp, Hash::new_from_array([0; 32]));
    assert!(matches!(chain.send_transaction(&tx), Err(Error::DryRun(_))));
    let _ = KeypairSigner(&kp);
}
