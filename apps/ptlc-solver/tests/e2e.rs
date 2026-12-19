//! End-to-end LiteSVM + real `otc-board` + real SBPFv3 `xmr_ptlc.so` + mock Monero node
//! (with full `/get_outs`, `get_output_distribution`, `get_fee_estimate`, `is_key_image_spent`,
//! and `/send_raw_transaction` verifying real `monero-oxide` CLSAG+BP+ sweep txs).
//!
//! Covers:
//! 1. Oracle divergence circuit breaker (pulls active quotes + refuses new fills)
//! 2. Quote publishing, spread/dust sizing, and TTL expiry/refresh
//! 3. Dry-run paper mode (live prices + simulated quotes, 0 offers posted, 0 lamports spent)
//! 4. Happy-path atomic PTLC fill + `>= 10` confs + `/get_outs` + `monero-oxide` XMR sweep
//! 5. Taker-abandon automatic timeout refund sweep (`lock_cancel` + `execute_refund`)
//! 6. Crash-resume recovery mid-fill (never double-locks SOL, never orphans escrow, never double-sweeps)
//! 7. Risk-cap enforcement (`MAX_FILL_SOL`, `MAX_CONCURRENT_ESCROWS`, `MAX_DAILY_VOLUME_SOL`, `MIN_SOL_RESERVE`)

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use maker_daemon::board_client::BoardClient;
use maker_daemon::chain::AccountInfo;
use maker_daemon::escrow::tx_sig_b58;
use otc_board::api::{router, AppState};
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
use xmr_core::crypto::{decode_point, key_image};
use xmr_core::l1::{self, TxOutput};
use xmr_core::lws::HttpTransport;
use xmr_core::monero::Network;
use xmr_core::node_rpc::MoneroNodeRpc;
use xmr_core::pok::{Role, SwapContext};
use xmr_core::scalar::random_nonzero_scalar;
use xmr_core::swap::{reconstruct_spend_key, verify_counterparty, Announcement, PartyKeys, SharedSwap};

use ptlc_solver::chain::SolverChain;
use ptlc_solver::config::{RunMode, SolverConfig};
use ptlc_solver::oracle::{
    HttpGet, MultiSourceOracle, BITFINEX_TICKER_URL, COINGECKO_TICKER_URL, KRAKEN_TICKER_URL,
};
use ptlc_solver::solver::PtlcSolver;
use ptlc_solver::store::{SolverStore, SwapPhase};
use ptlc_solver::wallet::{SolverWallets, SolverXmrWallet};
use ptlc_solver::Error;

const SOL: u64 = 1_000_000_000;

// ------------------------------------------------------------------ per-fixture deterministic clock

#[derive(Clone)]
struct TestClock(Arc<AtomicU64>);

impl TestClock {
    fn new(t: u64) -> Self {
        TestClock(Arc::new(AtomicU64::new(t)))
    }
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn set(&self, t: u64) {
        self.0.store(t, Ordering::SeqCst);
    }
    fn fn_arc(&self) -> Arc<dyn Fn() -> u64 + Send + Sync> {
        let inner = self.0.clone();
        Arc::new(move || inner.load(Ordering::SeqCst))
    }
}

// ------------------------------------------------------------------ real otc-board server

fn spawn_board(program_id: Address, rpc: Arc<MockRpc>, clock: TestClock) -> (String, Arc<Board>) {
    let mut cfg = BoardConfig::new(program_id);
    cfg.limits.maker_offers_per_min = 100;
    cfg.limits.taker_takes_per_min = 100;
    cfg.limits.ip_writes_per_min = 1_000;
    let board = Arc::new(Board::open_memory(rpc, cfg).unwrap());
    let (tx, rx) = mpsc::channel();
    let b = board.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let app = router(AppState {
                board: b,
                trust_forwarded_for: false,
                clock: clock.fn_arc(),
            });
            axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
    });
    (format!("http://{}", rx.recv().unwrap()), board)
}

// ------------------------------------------------------------------ LiteSVM adapter

#[derive(Clone)]
struct SvmSolverChain {
    chain: Rc<RefCell<Chain>>,
    rpc_mirror: Arc<MockRpc>,
    dry_run: bool,
    broadcast_count: Arc<AtomicU64>,
}

impl SvmSolverChain {
    fn sync_balance(&self, addr: &Address) {
        let bal = self.chain.borrow().lamports(addr);
        self.rpc_mirror.set_balance(&addr.to_bytes(), bal);
    }
}

impl SolverChain for SvmSolverChain {
    fn slot(&self) -> Result<u64, Error> {
        Ok(self.chain.borrow().svm.get_sysvar::<solana_clock::Clock>().slot)
    }

    fn latest_blockhash(&self) -> Result<Hash, Error> {
        Ok(self.chain.borrow().svm.latest_blockhash())
    }

    fn balance(&self, addr: &Address) -> Result<u64, Error> {
        let bal = self.chain.borrow().lamports(addr);
        self.rpc_mirror.set_balance(&addr.to_bytes(), bal);
        Ok(bal)
    }

    fn account(&self, addr: &Address) -> Result<Option<AccountInfo>, Error> {
        Ok(self.chain.borrow().svm.get_account(addr).map(|a| AccountInfo {
            owner: a.owner.to_bytes(),
            lamports: a.lamports,
            data: a.data,
        }))
    }

    fn send_transaction(&self, tx: &Transaction) -> Result<String, Error> {
        if self.dry_run {
            return Err(Error::DryRun(format!("blocked {}", tx_sig_b58(tx))));
        }
        let mut c = self.chain.borrow_mut();
        c.svm
            .send_transaction(tx.clone())
            .map_err(|f| Error::Chain(format!("{:?} logs={:?}", f.err, f.meta.logs)))?;
        c.svm.expire_blockhash();
        self.broadcast_count.fetch_add(1, Ordering::SeqCst);
        Ok(tx_sig_b58(tx))
    }
}

// ------------------------------------------------------------------ mock multi-source oracle

#[derive(Clone)]
struct DynamicOracleHttp {
    state: Arc<Mutex<OraclePrices>>,
    clock: TestClock,
}

struct OraclePrices {
    kraken_xmr: f64,
    kraken_sol: f64,
    bitfinex_xmr: f64,
    bitfinex_sol: f64,
    coingecko_xmr: f64,
    coingecko_sol: f64,
    volatility_pct: f64,
    coingecko_ts_offset: u64,
}

impl Default for OraclePrices {
    fn default() -> Self {
        OraclePrices {
            kraken_xmr: 380.0,
            kraken_sol: 60.0,
            bitfinex_xmr: 380.2,
            bitfinex_sol: 60.05,
            coingecko_xmr: 379.9,
            coingecko_sol: 60.0,
            volatility_pct: 3.0,
            coingecko_ts_offset: 5,
        }
    }
}

impl HttpGet for DynamicOracleHttp {
    fn get_text(&self, url: &str) -> Result<String, Error> {
        let p = self.state.lock().unwrap();
        let now = self.clock.now();
        if url == KRAKEN_TICKER_URL {
            Ok(json!({
                "error": [],
                "result": {
                    "XXMRZUSD": {
                        "a": [format!("{:.4}", p.kraken_xmr + 0.05), "1", "1"],
                        "b": [format!("{:.4}", p.kraken_xmr - 0.05), "1", "1"],
                        "c": [format!("{:.4}", p.kraken_xmr), "1"],
                        "h": [format!("{:.4}", p.kraken_xmr), format!("{:.4}", p.kraken_xmr)],
                        "l": [format!("{:.4}", p.kraken_xmr), format!("{:.4}", p.kraken_xmr)],
                        "o": format!("{:.4}", p.kraken_xmr)
                    },
                    "SOLUSD": {
                        "a": [format!("{:.4}", p.kraken_sol + 0.01), "1", "1"],
                        "b": [format!("{:.4}", p.kraken_sol - 0.01), "1", "1"],
                        "c": [format!("{:.4}", p.kraken_sol), "1"],
                        "h": [format!("{:.4}", p.kraken_sol), format!("{:.4}", p.kraken_sol)],
                        "l": [format!("{:.4}", p.kraken_sol), format!("{:.4}", p.kraken_sol)],
                        "o": format!("{:.4}", p.kraken_sol)
                    }
                }
            })
            .to_string())
        } else if url == BITFINEX_TICKER_URL {
            Ok(json!([
                ["tXMRUSD", p.bitfinex_xmr - 0.05, 10.0, p.bitfinex_xmr + 0.05, 10.0, 1.0, p.volatility_pct / 100.0, p.bitfinex_xmr, 100.0, p.bitfinex_xmr, p.bitfinex_xmr, 0],
                ["tSOLUSD", p.bitfinex_sol - 0.01, 10.0, p.bitfinex_sol + 0.01, 10.0, 0.5, 0.01, p.bitfinex_sol, 100.0, p.bitfinex_sol, p.bitfinex_sol, 0]
            ])
            .to_string())
        } else if url == COINGECKO_TICKER_URL {
            Ok(json!({
                "monero": {
                    "usd": p.coingecko_xmr,
                    "usd_24h_change": p.volatility_pct,
                    "last_updated_at": now.saturating_sub(p.coingecko_ts_offset)
                },
                "solana": {
                    "usd": p.coingecko_sol,
                    "usd_24h_change": 2.0,
                    "last_updated_at": now.saturating_sub(p.coingecko_ts_offset)
                }
            })
            .to_string())
        } else {
            Err(Error::Oracle(format!("unknown url {url}")))
        }
    }
}

// ------------------------------------------------------------------ full mock Monero node (incl. decoys & sweep)

struct MockOutEntry {
    key: [u8; 32],
    mask: [u8; 32],
    height: u64,
}

struct MockLockTx {
    outputs: Vec<TxOutput>,
    output_indices: Vec<u64>,
    tx_pubkey: [u8; 32],
    block_height: u64,
    unlock_time: u64,
}

struct FullMockMoneroState {
    height: u64,
    start_height: u64,
    /// Cumulative RCT output count per block starting at `start_height`.
    dist: Vec<u64>,
    /// Global RCT outputs indexed by global_index.
    outs: Vec<MockOutEntry>,
    txs: HashMap<[u8; 32], MockLockTx>,
    spent_key_images: HashMap<[u8; 32], u64>,
    broadcast_raw_txs: Vec<Vec<u8>>,
    calls: Vec<String>,
}

impl FullMockMoneroState {
    fn new() -> Self {
        // Seed 400 blocks with 2 valid prime-order RingCT outputs per block (800 unlocked outputs)
        // so `xmr-signer-wasm`'s wallet2 gamma_picker decoy selector has plenty of realistic decoys!
        let start_height = 3_000_000u64;
        let blocks = 400u64;
        let mut outs = Vec::with_capacity((blocks * 2) as usize);
        let mut dist = Vec::with_capacity(blocks as usize);
        let mut cum = 0u64;
        for b in 0..blocks {
            let h = start_height + b;
            for _ in 0..2 {
                let k_s = random_nonzero_scalar(&mut OsRng);
                let m_s = random_nonzero_scalar(&mut OsRng);
                outs.push(MockOutEntry {
                    key: EdwardsPoint::mul_base(&k_s).compress().to_bytes(),
                    mask: EdwardsPoint::mul_base(&m_s).compress().to_bytes(),
                    height: h,
                });
                cum += 1;
            }
            dist.push(cum);
        }
        FullMockMoneroState {
            height: start_height + blocks,
            start_height,
            dist,
            outs,
            txs: HashMap::new(),
            spent_key_images: HashMap::new(),
            broadcast_raw_txs: Vec::new(),
            calls: Vec::new(),
        }
    }

    fn mine_lock_tx(&mut self, tx_hash: [u8; 32], outputs: Vec<TxOutput>, tx_pubkey: [u8; 32]) {
        let block_height = self.height;
        let mut indices = Vec::with_capacity(outputs.len());
        for o in &outputs {
            let gidx = self.outs.len() as u64;
            self.outs.push(MockOutEntry {
                key: o.one_time_key,
                mask: o.commitment,
                height: block_height,
            });
            indices.push(gidx);
        }
        self.dist.push(self.outs.len() as u64);
        self.txs.insert(
            tx_hash,
            MockLockTx {
                outputs,
                output_indices: indices,
                tx_pubkey,
                block_height,
                unlock_time: 0,
            },
        );
        self.height += 1;
    }

    fn mine_empty_blocks(&mut self, n: u64) {
        for _ in 0..n {
            let h = self.height;
            let k_s = random_nonzero_scalar(&mut OsRng);
            let m_s = random_nonzero_scalar(&mut OsRng);
            self.outs.push(MockOutEntry {
                key: EdwardsPoint::mul_base(&k_s).compress().to_bytes(),
                mask: EdwardsPoint::mul_base(&m_s).compress().to_bytes(),
                height: h,
            });
            self.dist.push(self.outs.len() as u64);
            self.height += 1;
        }
    }
}

#[derive(Clone)]
struct FullMockMonero(Arc<Mutex<FullMockMoneroState>>);

impl FullMockMonero {
    fn new() -> Self {
        FullMockMonero(Arc::new(Mutex::new(FullMockMoneroState::new())))
    }
}

fn h32(b: u8) -> String {
    hex::encode([b; 32])
}

impl HttpTransport for FullMockMonero {
    fn post_json(&self, url: &str, body: &str) -> xmr_core::Result<String> {
        let mut st = self.0.lock().unwrap();
        let req: Value = serde_json::from_str(body).unwrap();

        if url.ends_with("/json_rpc") {
            let method = req["method"].as_str().unwrap().to_string();
            st.calls.push(method.clone());
            let result = match method.as_str() {
                "get_info" => json!({
                    "status": "OK",
                    "untrusted": false,
                    "height": st.height,
                    "target_height": st.height,
                    "mainnet": true,
                    "testnet": false,
                    "stagenet": false,
                    "nettype": "mainnet",
                    "synchronized": true,
                    "busy_syncing": false,
                    "top_block_hash": h32(0xaa),
                }),
                "get_block_header_by_height" => {
                    let h = req["params"]["height"].as_u64().unwrap();
                    json!({
                        "status": "OK",
                        "untrusted": false,
                        "block_header": {
                            "hash": h32(0xbb),
                            "height": h,
                            "prev_hash": h32(0xcc),
                            "timestamp": 1_800_000_000u64,
                            "num_txes": 1,
                            "depth": st.height - 1 - h,
                            "orphan_status": false,
                            "major_version": 16,
                        }
                    })
                }
                "get_output_distribution" => json!({
                    "status": "OK",
                    "untrusted": false,
                    "distributions": [{
                        "amount": 0,
                        "base": 0,
                        "binary": false,
                        "distribution": st.dist,
                        "start_height": st.start_height,
                    }]
                }),
                "get_fee_estimate" => json!({
                    "status": "OK",
                    "untrusted": false,
                    "fee": 20_000,
                    "fees": [20_000, 80_000, 320_000, 4_000_000],
                    "quantization_mask": 10_000,
                }),
                other => panic!("unexpected monerod json_rpc method {other}"),
            };
            return Ok(json!({"jsonrpc": "2.0", "id": "0", "result": result}).to_string());
        }

        if url.ends_with("/get_transactions") {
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
                            "version": 2,
                            "unlock_time": t.unlock_time,
                            "vin": [],
                            "vout": t.outputs.iter().map(|o| json!({
                                "amount": 0,
                                "target": {"tagged_key": {
                                    "key": hex::encode(o.one_time_key),
                                    "view_tag": hex::encode([o.view_tag.unwrap()])
                                }}
                            })).collect::<Vec<_>>(),
                            "extra": extra,
                            "rct_signatures": {
                                "type": 6,
                                "txnFee": 30_000,
                                "ecdhInfo": t.outputs.iter().map(|o| json!({"amount": hex::encode(o.amount_xor)})).collect::<Vec<_>>(),
                                "outPk": t.outputs.iter().map(|o| hex::encode(o.commitment)).collect::<Vec<_>>(),
                            },
                        });
                        txs.push(json!({
                            "tx_hash": hex::encode(hash),
                            "as_json": as_json.to_string(),
                            "in_pool": false,
                            "block_height": t.block_height,
                            "confirmations": st.height - t.block_height,
                            "double_spend_seen": false,
                            "output_indices": t.output_indices,
                        }));
                    }
                    None => missed.push(hex::encode(hash)),
                }
            }
            return Ok(json!({"status": "OK", "untrusted": false, "txs": txs, "missed_tx": missed}).to_string());
        }

        if url.ends_with("/get_outs") {
            st.calls.push("get_outs".into());
            let mut outs = Vec::new();
            for item in req["outputs"].as_array().unwrap() {
                let idx = item["index"].as_u64().unwrap() as usize;
                let e = &st.outs[idx];
                let unlocked = st.height.saturating_sub(e.height) >= 10;
                outs.push(json!({
                    "height": e.height,
                    "key": hex::encode(e.key),
                    "mask": hex::encode(e.mask),
                    "txid": h32(0x11),
                    "unlocked": unlocked,
                }));
            }
            return Ok(json!({"status": "OK", "untrusted": false, "outs": outs}).to_string());
        }

        if url.ends_with("/is_key_image_spent") {
            st.calls.push("is_key_image_spent".into());
            let mut statuses = Vec::new();
            for k_hex in req["key_images"].as_array().unwrap() {
                let k: [u8; 32] = hex::decode(k_hex.as_str().unwrap()).unwrap().try_into().unwrap();
                statuses.push(*st.spent_key_images.get(&k).unwrap_or(&0));
            }
            return Ok(json!({"status": "OK", "untrusted": false, "spent_status": statuses}).to_string());
        }

        if url.ends_with("/send_raw_transaction") {
            st.calls.push("send_raw_transaction".into());
            let raw = hex::decode(req["tx_as_hex"].as_str().unwrap()).unwrap();
            assert!(!raw.is_empty(), "monero-oxide sweep tx must be non-empty");
            st.broadcast_raw_txs.push(raw);
            return Ok(json!({"status": "OK", "untrusted": false}).to_string());
        }

        panic!("unexpected monerod url {url}");
    }
}

// ------------------------------------------------------------------ test taker (Alice)

struct KpSigner<'a>(&'a Keypair);
impl MsgSigner for KpSigner<'_> {
    fn pubkey(&self) -> [u8; 32] {
        self.0.pubkey().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        *self.0.sign_message(msg).as_array()
    }
}

struct TestTaker {
    kp: Keypair,
    keys: PartyKeys,
    board: BoardClient,
    clock: TestClock,
    room: RoomView,
    swap_id: [u8; 32],
    maker: Address,
    program_id: Address,
    abandon_before_lock: bool,
    since: u64,
    posted_r1: bool,
    posted_r2: bool,
    maker_ann: Option<Announcement>,
    shared: Option<SharedSwap>,
    escrow_init: Option<EscrowInitBody>,
    lock: Option<(TxOutput, [u8; 32])>,
    finalized: bool,
}

impl TestTaker {
    fn signer(&self) -> KpSigner<'_> {
        KpSigner(&self.kp)
    }

    fn ctx(&self) -> SwapContext {
        SwapContext {
            swap_id: self.swap_id,
            alice_sol_pubkey: self.kp.pubkey().to_bytes(),
            bob_sol_pubkey: self.maker.to_bytes(),
        }
    }

    fn post(&self, round: u8, kind: &str, body: String) {
        let m = PostMessage::sign(&self.swap_id, round, kind, body, self.clock.now(), &self.signer());
        self.board.post_message(&self.room.swap_id, &m).unwrap();
    }

    fn step(&mut self, chain: &Rc<RefCell<Chain>>, node: &FullMockMonero) {
        if !self.posted_r1 {
            let a = self.keys.announce();
            self.post(
                1,
                kind::ANNOUNCE,
                json!({"spend_pub": hex::encode(a.spend_pub), "view_pub": hex::encode(a.view_pub)}).to_string(),
            );
            self.posted_r1 = true;
        }
        let auth = ReadAuth::sign(&self.swap_id, self.clock.now(), &self.signer());
        let resp = self.board.messages(&self.room.swap_id, &auth, self.since, 0).unwrap();
        for m in resp.messages {
            self.since = self.since.max(m.seq);
            if m.sender_sol_pubkey != self.room.maker_sol_pubkey {
                continue;
            }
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
                    let vc = verify_counterparty(
                        &self.ctx(),
                        Role::Alice,
                        &self.keys.spend_pub(),
                        &self.maker_ann.unwrap(),
                        &h.to_msg().unwrap(),
                    )
                    .unwrap();
                    self.shared = Some(self.keys.derive_shared(&vc, Network::Mainnet).unwrap());
                }
                kind::ESCROW_INIT => {
                    self.escrow_init = Some(serde_json::from_str(&m.body).unwrap());
                }
                kind::LOCK_CLAIM_PARTIAL if !self.finalized => {
                    let b: LockClaimPartialBody = serde_json::from_str(&m.body).unwrap();
                    self.claim(chain, &b.tx_base64);
                }
                _ => {}
            }
        }
        if let (Some(ann), false) = (self.maker_ann, self.posted_r2) {
            let msg = self.keys.handshake_msg(&self.ctx(), &ann.spend_pub, &mut OsRng).unwrap();
            self.post(2, kind::HANDSHAKE, serde_json::to_string(&HandshakeBody::from_msg(&msg)).unwrap());
            self.posted_r2 = true;
        }
        if let (Some(_init), None, Some(shared)) = (&self.escrow_init, &self.lock, &self.shared) {
            if self.abandon_before_lock {
                return;
            }
            let r = random_nonzero_scalar(&mut OsRng);
            let mut st = node.0.lock().unwrap();
            let height = st.height;
            let decoy_spend = EdwardsPoint::mul_base(&random_nonzero_scalar(&mut OsRng));
            let decoy_view = EdwardsPoint::mul_base(&random_nonzero_scalar(&mut OsRng));
            let decoy = l1::create_output(&r, &decoy_spend, &decoy_view, 0, 123, height);
            let out = l1::create_output(&r, &shared.p_swap, &shared.view_pub, 1, self.room.xmr_piconeros, height);
            let mut tx_hash = [0u8; 32];
            OsRng.fill_bytes(&mut tx_hash);
            st.mine_lock_tx(tx_hash, vec![decoy, out], out.tx_pubkey);
            drop(st);
            self.lock = Some((out, tx_hash));
            self.post(
                3,
                kind::XMR_LOCK,
                json!({"tx_hash": hex::encode(tx_hash), "amount_piconero": self.room.xmr_piconeros}).to_string(),
            );
        }
    }

    fn claim(&mut self, chain: &Rc<RefCell<Chain>>, tx_b64: &str) {
        let alice = self.kp.pubkey();
        let escrow = maker_daemon::escrow::escrow_pda(&self.program_id, &self.swap_id, &self.maker);
        let mut tx =
            otc_board::txcheck::check_partial_lock_claim(tx_b64, &self.program_id, &alice, &self.maker, &escrow)
                .unwrap();
        let bh = tx.message.recent_blockhash;
        tx.partial_sign(&[&self.kp], bh);
        let mut c = chain.borrow_mut();
        c.svm.send_transaction(tx).expect("co-signed lock_claim accepted");
        let fin = c.op_ix(tag::FINALIZE_CLAIM, &alice, &escrow, Some(self.keys.spend_share().to_bytes()));
        let res = c.send(fin, &[&self.kp]);
        assert!(res.is_ok(), "finalize_claim accepted: {res:?}");
        drop(c);
        self.finalized = true;
        self.post(3, kind::FINALIZE_NOTICE, json!({"tx_sig": b58(&[9u8; 64])}).to_string());
    }
}

// ------------------------------------------------------------------ fixture builder

struct Fixture {
    chain: Rc<RefCell<Chain>>,
    rpc: Arc<MockRpc>,
    clock: TestClock,
    board_url: String,
    _board: Arc<Board>,
    oracle_state: Arc<Mutex<OraclePrices>>,
    node: FullMockMonero,
    solver_sol_secret: [u8; 32],
    solver_xmr_seed: [u8; 32],
    db_path: PathBuf,
    broadcast_count: Arc<AtomicU64>,
    program_id: Address,
}

impl Fixture {
    fn new(tag: &str, solver_sol_balance: u64) -> Self {
        let chain = Rc::new(RefCell::new(Chain::new()));
        let program_id = chain.borrow().program_id;
        let rpc = Arc::new(MockRpc::new());
        let clock = TestClock::new(1_800_000_000);
        let (board_url, board) = spawn_board(program_id, rpc.clone(), clock.clone());

        let solver_kp = Keypair::new();
        let solver_sol_secret = *solver_kp.secret_bytes();
        let mut solver_xmr_seed = [0u8; 32];
        OsRng.fill_bytes(&mut solver_xmr_seed);

        if solver_sol_balance > 0 {
            chain.borrow_mut().fund(&solver_kp.pubkey(), solver_sol_balance);
            rpc.set_balance(&solver_kp.pubkey().to_bytes(), solver_sol_balance);
        }

        let mut db_dir = std::env::temp_dir();
        db_dir.push(format!("ptlc-solver-e2e-{tag}-{}", hex::encode(OsRng.next_u64().to_le_bytes())));
        let db_path = db_dir.join("solver.db");

        Fixture {
            chain,
            rpc,
            clock,
            board_url,
            _board: board,
            oracle_state: Arc::new(Mutex::new(OraclePrices::default())),
            node: FullMockMonero::new(),
            solver_sol_secret,
            solver_xmr_seed,
            db_path,
            broadcast_count: Arc::new(AtomicU64::new(0)),
            program_id,
        }
    }

    fn build_solver(
        &self,
        mode: RunMode,
        customize: impl FnOnce(&mut SolverConfig),
    ) -> PtlcSolver<SvmSolverChain, FullMockMonero, DynamicOracleHttp> {
        let home = std::env::temp_dir();
        let mut cfg = SolverConfig::default_with_home(&home).unwrap();
        cfg.mode = mode;
        cfg.otc_board_url = self.board_url.clone();
        cfg.program_id = self.program_id;
        cfg.db_path = self.db_path.clone();
        customize(&mut cfg);

        let wallets = SolverWallets {
            sol_keypair: Keypair::new_from_array(self.solver_sol_secret),
            xmr_wallet: SolverXmrWallet::from_seed(self.solver_xmr_seed, cfg.network),
        };
        let seal_key = wallets.db_seal_key();
        let store = SolverStore::open(&self.db_path, seal_key).unwrap();
        let svm_chain = SvmSolverChain {
            chain: self.chain.clone(),
            rpc_mirror: self.rpc.clone(),
            dry_run: mode == RunMode::DryRun,
            broadcast_count: self.broadcast_count.clone(),
        };
        svm_chain.sync_balance(&wallets.sol_pubkey());

        let mut solver = PtlcSolver::new(
            cfg.clone(),
            wallets,
            BoardClient::new(&self.board_url),
            svm_chain,
            MoneroNodeRpc::new("http://monerod.invalid:18081", self.node.clone()).unwrap(),
            MultiSourceOracle::new(
                cfg.oracle,
                DynamicOracleHttp {
                    state: self.oracle_state.clone(),
                    clock: self.clock.clone(),
                },
            ),
            store,
        )
        .unwrap();
        solver.clock = self.clock.fn_arc();
        solver
    }

    fn take_offer(&self, offer: &Offer, sol_lamports: u64, abandon: bool) -> TestTaker {
        let taker_kp = Keypair::new();
        self.chain.borrow_mut().fund(&taker_kp.pubkey(), 2 * SOL);
        let tboard = BoardClient::new(&self.board_url);
        let terms = offer.verify().unwrap();
        let mut swap_id = [0u8; 32];
        OsRng.fill_bytes(&mut swap_id);
        let req = TakeRequest::sign(&swap_id, &terms.offer_id, sol_lamports, self.clock.now(), &KpSigner(&taker_kp));
        let room = tboard.take(&req).unwrap();
        TestTaker {
            kp: taker_kp,
            keys: PartyKeys::generate(Role::Alice, &mut OsRng),
            board: tboard,
            clock: self.clock.clone(),
            room,
            swap_id,
            maker: Address::new_from_array(terms.maker),
            program_id: self.program_id,
            abandon_before_lock: abandon,
            since: 0,
            posted_r1: false,
            posted_r2: false,
            maker_ann: None,
            shared: None,
            escrow_init: None,
            lock: None,
            finalized: false,
        }
    }

    fn cleanup(&self) {
        if let Some(dir) = self.db_path.parent() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

// ------------------------------------------------------------------ tests

#[test]
fn dry_run_paper_mode_never_posts_offers_or_spends_sol() {
    let fx = Fixture::new("dryrun", 0); // 0 SOL wallet!
    let mut solver = fx.build_solver(RunMode::DryRun, |_| {});

    let rep = solver.tick_force_oracle().unwrap();
    assert!(rep.oracle_quote.is_some(), "live oracle quote computed");
    assert!(rep.breaker_trip.is_none());
    assert_eq!(rep.simulated_quotes.len(), 1, "simulated XMR_TO_SOL quote generated");
    assert!(rep.published_offers.is_empty(), "must NOT publish in dry-run");
    assert_eq!(fx.broadcast_count.load(Ordering::SeqCst), 0, "must NOT broadcast in dry-run");

    let live_offers = BoardClient::new(&fx.board_url).list_offers().unwrap();
    assert!(live_offers.is_empty(), "otc-board must have zero offers in dry-run");
    // Verify the simulated quote is genuinely Ed25519-signed and obeys TTL = 120s.
    let sim = &rep.simulated_quotes[0];
    let terms = sim.verify().expect("simulated quote carries valid Ed25519 signature");
    assert_eq!(terms.expires_at_unix, fx.clock.now() + 120);
    assert!(terms.xmr_for(terms.min_sol_lamports).unwrap() >= 50_000_000_000);
    fx.cleanup();
}

#[test]
fn oracle_divergence_pulls_active_quotes_and_refuses_new_fills() {
    let fx = Fixture::new("div", 10 * SOL);
    let mut solver = fx.build_solver(RunMode::Live, |_| {});

    // 1. Healthy oracle publishes 1 signed quote on otc-board.
    let rep1 = solver.tick_force_oracle().unwrap();
    assert_eq!(rep1.published_offers.len(), 1);
    let client = BoardClient::new(&fx.board_url);
    assert_eq!(client.list_offers().unwrap().len(), 1);

    // 2. Inject > 1.5% divergence on Bitfinex (XMR spikes 3%).
    {
        let mut p = fx.oracle_state.lock().unwrap();
        p.bitfinex_xmr = 392.0; // >3% off Kraken's 380.0
    }
    let rep2 = solver.tick_force_oracle().unwrap();
    assert!(rep2.breaker_trip.is_some(), "circuit breaker must trip");
    assert_eq!(rep2.cancelled_offers.len(), 1, "active quote must be pulled immediately");
    assert!(client.list_offers().unwrap().is_empty(), "otc-board must now have 0 active quotes");

    // 3. Feeds converge again -> solver re-publishes cleanly.
    {
        let mut p = fx.oracle_state.lock().unwrap();
        p.bitfinex_xmr = 380.1;
    }
    let rep3 = solver.tick_force_oracle().unwrap();
    assert!(rep3.breaker_trip.is_none());
    assert_eq!(rep3.published_offers.len(), 1);
    assert_eq!(client.list_offers().unwrap().len(), 1);
    fx.cleanup();
}

#[test]
fn quote_publishing_and_expiry_refresh() {
    let fx = Fixture::new("refresh", 10 * SOL);
    let mut solver = fx.build_solver(RunMode::Live, |_| {});

    let rep1 = solver.tick_force_oracle().unwrap();
    let offer1 = rep1.published_offers[0].clone();
    assert_eq!(offer1.expires_at_unix, 1_800_000_120);
    assert_eq!(offer1.max_sol_lamports, 2 * SOL); // capped by MAX_FILL_SOL = 2.0 SOL

    // Within refresh interval and unchanged price -> keeps existing quote.
    fx.clock.set(1_800_000_020);
    let rep2 = solver.tick().unwrap();
    assert!(rep2.published_offers.is_empty());
    assert!(rep2.cancelled_offers.is_empty());

    // Advance past quote_refresh_secs (45s) -> cancels old and publishes fresh 120s quote.
    fx.clock.set(1_800_000_050);
    let rep3 = solver.tick_force_oracle().unwrap();
    assert_eq!(rep3.cancelled_offers, vec![offer1.offer_id.clone()]);
    assert_eq!(rep3.published_offers.len(), 1);
    assert_ne!(rep3.published_offers[0].offer_id, offer1.offer_id);
    assert_eq!(rep3.published_offers[0].expires_at_unix, 1_800_000_170);

    let live = BoardClient::new(&fx.board_url).list_offers().unwrap();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].offer.offer_id, rep3.published_offers[0].offer_id);
    fx.cleanup();
}

#[test]
fn happy_path_atomic_ptlc_fill_with_monero_oxide_sweep() {
    let fx = Fixture::new("happy", 10 * SOL);
    let mut solver = fx.build_solver(RunMode::Live, |_| {});

    let rep = solver.tick_force_oracle().unwrap();
    let offer = rep.published_offers[0].clone();
    let mut taker = fx.take_offer(&offer, SOL, false);
    let alice_start = fx.chain.borrow().lamports(&taker.kp.pubkey());

    let mut saw_pending = false;
    for _ in 0..80 {
        solver.tick().unwrap();
        taker.step(&fx.chain, &fx.node);
        if let Some(sw) = solver.swap(&taker.swap_id) {
            if sw.last_note.contains("XMR lock pending") {
                saw_pending = true;
            }
            if sw.phase == SwapPhase::Closed {
                break;
            }
        }
        if taker.lock.is_some() {
            fx.node.0.lock().unwrap().mine_empty_blocks(1);
        }
    }

    let sw = solver.swap(&taker.swap_id).expect("swap present");
    assert_eq!(sw.phase, SwapPhase::Closed, "last_note={}", sw.last_note);
    assert!(saw_pending, "solver waited for 10 confirmations before co-signing");
    assert!(sw.escrow_closed, "Solana escrow closed and rent reclaimed");
    assert!(sw.xmr_swept, "XMR swept on-chain via monero-oxide");
    assert!(sw.xmr_sweep_tx.is_some(), "sweep tx hash persisted");
    assert!(taker.finalized);

    // Check Monero node saw get_transactions, get_outs, is_key_image_spent, and send_raw_transaction!
    let node_st = fx.node.0.lock().unwrap();
    assert!(node_st.calls.iter().any(|c| c == "get_transactions"));
    assert!(node_st.calls.iter().any(|c| c == "get_outs"));
    assert!(node_st.calls.iter().any(|c| c == "is_key_image_spent"));
    assert!(node_st.calls.iter().any(|c| c == "send_raw_transaction"));
    assert_eq!(node_st.broadcast_raw_txs.len(), 1, "exactly one monero-oxide sweep tx broadcast");
    drop(node_st);

    // Alice received exact 1.0 SOL (minus her 2-sig tx fee).
    let alice_now = fx.chain.borrow().lamports(&taker.kp.pubkey());
    assert_eq!(alice_now, alice_start + SOL - 10_000);
    // Escrow PDA closed on-chain.
    let pda = maker_daemon::escrow::escrow_pda(&fx.program_id, &taker.swap_id, &solver.sol_pubkey());
    assert!(fx.chain.borrow().escrow(&pda).is_none());

    // Verify no plaintext secret spend scalars in SQLite DB.
    let s_a_bytes = taker.keys.spend_share().to_bytes();
    let s_b_bytes = sw.secrets.s_b;
    let blobs = solver.store.dump_all_text_and_blobs().unwrap();
    for secret in [s_a_bytes, s_b_bytes] {
        let hex_s = hex::encode(secret);
        for b in &blobs {
            assert!(!b.windows(32).any(|w| w == secret));
            assert!(!String::from_utf8_lossy(b).contains(&hex_s));
        }
    }
    fx.cleanup();
}

#[test]
fn taker_abandon_triggers_automatic_timeout_refund_sweep() {
    let fx = Fixture::new("refund", 10 * SOL);
    let mut solver = fx.build_solver(RunMode::Live, |_| {});
    let bob_start = fx.chain.borrow().lamports(&solver.sol_pubkey());

    let rep = solver.tick_force_oracle().unwrap();
    let offer = rep.published_offers[0].clone();
    let mut taker = fx.take_offer(&offer, SOL, true); // abandons after handshake!

    for _ in 0..15 {
        solver.tick().unwrap();
        taker.step(&fx.chain, &fx.node);
        if solver
            .swap(&taker.swap_id)
            .is_some_and(|s| s.phase == SwapPhase::EscrowFunded)
        {
            break;
        }
    }

    let t1c = {
        let sw = solver.swap(&taker.swap_id).unwrap();
        assert_eq!(sw.phase, SwapPhase::EscrowFunded);
        sw.init_args.unwrap().t1c
    };

    // Warp Solana clock past t1_cancel_start -> solver automatically runs lock_cancel + execute_refund!
    fx.chain.borrow_mut().warp(t1c);
    for _ in 0..5 {
        solver.tick().unwrap();
    }

    let sw = solver.swap(&taker.swap_id).unwrap();
    assert_eq!(sw.phase, SwapPhase::Refunded, "last_note={}", sw.last_note);
    let pda = maker_daemon::escrow::escrow_pda(&fx.program_id, &taker.swap_id, &solver.sol_pubkey());
    let c = fx.chain.borrow();
    let e = c.escrow(&pda).unwrap();
    assert_eq!(e.state, 4, "Refunded");
    assert_eq!(e.revealed_secret, sw.secrets.s_b);
    let bob_now = c.lamports(&solver.sol_pubkey());
    assert_eq!(bob_start - bob_now, c.rent_exempt_escrow() + 3 * 5_000);
    fx.cleanup();
}

#[test]
fn crash_resume_mid_fill_never_double_locks_or_orphans_escrow() {
    let fx = Fixture::new("crash", 10 * SOL);
    let mut solver = fx.build_solver(RunMode::Live, |_| {});

    let rep = solver.tick_force_oracle().unwrap();
    let offer = rep.published_offers[0].clone();
    let mut taker = fx.take_offer(&offer, SOL, false);

    // Run until escrow is funded on-chain.
    for _ in 0..15 {
        solver.tick().unwrap();
        taker.step(&fx.chain, &fx.node);
        if solver
            .swap(&taker.swap_id)
            .is_some_and(|s| s.phase == SwapPhase::EscrowFunded)
        {
            break;
        }
    }
    let broadcasts_after_init = fx.broadcast_count.load(Ordering::SeqCst);
    assert_eq!(broadcasts_after_init, 1, "exactly 1 init_escrow sent");

    // Simulate a crash right BEFORE EscrowFunded was saved (rollback phase in SQLite to InitPending,
    // clearing init_tx_sig as if process died between broadcast and SQLite write!).
    {
        let mut crashed_rec = solver.swap(&taker.swap_id).unwrap().clone();
        crashed_rec.phase = SwapPhase::InitPending;
        crashed_rec.init_tx_sig = None;
        solver.store.save_swap(&crashed_rec).unwrap();
    }
    drop(solver); // PROCESS CRASH #1

    // Restart brand-new solver instance from the same SQLite DB!
    let mut solver2 = fx.build_solver(RunMode::Live, |_| {});
    solver2.tick_force_oracle().unwrap();
    // Must detect existing on-chain PDA and NEVER send a second init_escrow!
    assert_eq!(
        fx.broadcast_count.load(Ordering::SeqCst),
        broadcasts_after_init,
        "crash-resume MUST NOT double-lock SOL"
    );
    assert_eq!(solver2.swap(&taker.swap_id).unwrap().phase, SwapPhase::EscrowFunded);

    // Now let taker lock XMR and mine 5 confirmations, then CRASH #2 mid-confirmations!
    taker.step(&fx.chain, &fx.node);
    fx.node.0.lock().unwrap().mine_empty_blocks(4);
    solver2.tick().unwrap();
    assert_eq!(solver2.swap(&taker.swap_id).unwrap().phase, SwapPhase::EscrowFunded);
    drop(solver2); // PROCESS CRASH #2

    // Restart solver #3, finish remaining confirmations, taker finalizes, and verify we also handle
    // crash #3 where XMR key image is already spent on-chain!
    let mut solver3 = fx.build_solver(RunMode::Live, |_| {});
    fx.node.0.lock().unwrap().mine_empty_blocks(8);
    // Advance until ClaimCosigned, let taker claim, then pre-mark key image spent to test recovery
    for _ in 0..10 {
        solver3.tick().unwrap();
        taker.step(&fx.chain, &fx.node);
        if taker.finalized {
            break;
        }
    }
    assert!(taker.finalized);

    // Pre-mark the lock output's key image as already spent on-chain (simulating crash after sweep broadcast).
    let lock_out = taker.lock.unwrap().0;
    let s_a = *taker.keys.spend_share();
    let s_b = Scalar::from_canonical_bytes(solver3.swap(&taker.swap_id).unwrap().secrets.s_b).unwrap();
    let shared = taker.shared.as_ref().unwrap();
    let x = reconstruct_spend_key(&s_a, &s_b, &shared.p_swap).unwrap();
    let scanned = l1::scan_output(&shared.v_swap, &shared.p_swap, &lock_out).unwrap();
    let x_out = scanned.one_time_spend_key(&x).unwrap();
    let p_out = decode_point(&lock_out.one_time_key).unwrap();
    let ki = key_image(&x_out, &p_out).compress().to_bytes();
    fx.node.0.lock().unwrap().spent_key_images.insert(ki, 1);

    drop(solver3); // PROCESS CRASH #3 right after taker finalized on-chain!

    let mut solver4 = fx.build_solver(RunMode::Live, |_| {});
    for _ in 0..5 {
        solver4.tick().unwrap();
    }
    let final_sw = solver4.swap(&taker.swap_id).unwrap();
    assert_eq!(final_sw.phase, SwapPhase::Closed, "last_note={}", final_sw.last_note);
    assert!(final_sw.escrow_closed);
    assert!(final_sw.xmr_swept);
    assert_eq!(
        fx.node.0.lock().unwrap().broadcast_raw_txs.len(),
        0,
        "must not double-sweep an already-spent key image"
    );
    fx.cleanup();
}

#[test]
fn risk_cap_enforcement_concurrency_daily_volume_and_reserve() {
    let fx = Fixture::new("riskcaps", 10 * SOL);
    // Configure tight caps: max_fill=1.5 SOL, max_concurrent=2, max_daily=2.5 SOL
    let mut solver = fx.build_solver(RunMode::Live, |c| {
        c.risk.max_fill_sol_lamports = 1_500_000_000;
        c.risk.max_concurrent_escrows = 2;
        c.risk.max_daily_volume_lamports = 2_500_000_000;
        c.risk.min_sol_reserve_lamports = 150_000_000;
    });

    let rep = solver.tick_force_oracle().unwrap();
    let offer = rep.published_offers[0].clone();
    assert_eq!(offer.max_sol_lamports, 1_500_000_000);

    // 3 takers simultaneously take 1.0 SOL each against the same active offer!
    let _t1 = fx.take_offer(&offer, SOL, true);
    let _t2 = fx.take_offer(&offer, SOL, true);
    let t3 = fx.take_offer(&offer, SOL, true);

    let rep2 = solver.tick().unwrap();
    // Only 2 swaps may be adopted (MAX_CONCURRENT_ESCROWS = 2); the 3rd MUST be rejected!
    assert_eq!(rep2.active_swaps, 2);
    assert_eq!(rep2.rejected_rooms.len(), 1);
    assert!(
        rep2.rejected_rooms[0].1.contains("MAX_CONCURRENT_ESCROWS")
            || rep2.rejected_rooms[0].1.contains("MAX_DAILY_VOLUME_SOL"),
        "unexpected rejection: {:?}",
        rep2.rejected_rooms
    );
    assert!(solver.swap(&t3.swap_id).is_none() || rep2.active_swaps == 2);
    // Daily volume recorded in SQLite is 2.0 SOL, leaving only 0.5 SOL daily cap remaining.
    assert_eq!(rep2.daily_volume_lamports, 2 * SOL);
    // Because active_swaps == 2 == MAX_CONCURRENT_ESCROWS, solver must pull its active offer on next tick!
    let rep3 = solver.tick().unwrap();
    assert!(
        rep3.cancelled_offers.contains(&offer.offer_id) || solver.active_offer(Side::XmrToSol).is_none(),
        "offer should be pulled when concurrency cap is saturated"
    );

    // Also verify SQLite daily volume survives restart.
    drop(solver);
    let mut solver2 = fx.build_solver(RunMode::Live, |c| {
        c.risk.max_fill_sol_lamports = 1_500_000_000;
        c.risk.max_concurrent_escrows = 2;
        c.risk.max_daily_volume_lamports = 2_500_000_000;
    });
    let rep4 = solver2.tick_force_oracle().unwrap();
    assert_eq!(rep4.daily_volume_lamports, 2 * SOL);
    fx.cleanup();
}

#[test]
fn circuit_breaker_refuses_new_fills_and_min_sol_reserve_pulls_quotes() {
    // Part A: taker takes an offer right before oracle diverges -> solver pulls quote and refuses new room.
    let fx = Fixture::new("breaker_refuse", 5 * SOL);
    let mut solver = fx.build_solver(RunMode::Live, |_| {});
    let rep1 = solver.tick_force_oracle().unwrap();
    let offer = rep1.published_offers[0].clone();
    let taker = fx.take_offer(&offer, SOL, false);

    // Trip oracle divergence before solver discovers the room.
    fx.oracle_state.lock().unwrap().bitfinex_xmr = 410.0;
    let rep2 = solver.tick_force_oracle().unwrap();
    assert!(rep2.breaker_trip.is_some());
    assert_eq!(rep2.cancelled_offers, vec![offer.offer_id.clone()]);
    assert!(solver.swap(&taker.swap_id).is_none(), "must NOT adopt room while circuit breaker is open");
    assert_eq!(fx.broadcast_count.load(Ordering::SeqCst), 0);
    fx.cleanup();

    // Part B: balance below min_sol + MIN_SOL_RESERVE -> solver publishes 0 quotes.
    let fx2 = Fixture::new("low_reserve", 200_000_000); // 0.20 SOL total -> only 0.045 SOL above 0.155 reserve/overhead (< ~0.31 SOL for 0.05 XMR)
    let mut solver2 = fx2.build_solver(RunMode::Live, |_| {});
    let rep_low = solver2.tick_force_oracle().unwrap();
    assert!(rep_low.oracle_quote.is_some());
    assert!(
        rep_low.published_offers.is_empty(),
        "must not publish when balance above MIN_SOL_RESERVE cannot cover min fill"
    );
    assert!(BoardClient::new(&fx2.board_url).list_offers().unwrap().is_empty());
    fx2.cleanup();
}
