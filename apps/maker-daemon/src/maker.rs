//! Maker (XMR_TO_SOL, maker = Bob) state machine.
//!
//! Per room: announce `(S_b, V_b)` → PoK handshake (verify the taker with
//! `verify_counterparty`, derive the shared address) → journal secrets → `init_escrow` →
//! wait for the taker's XMR lock and verify it on OUR monerod with the shared view key →
//! post a `lock_claim` signed only by us → watch for `finalize_claim`, read `s_a` from the
//! escrow, reconstruct the one-time sweep key → `close_escrow`. If the taker stalls, the
//! refund path (`lock_cancel` / `expire_claim_lock` → `execute_refund`) runs instead.
//!
//! The board is untrusted: every message is re-verified against the taker's key, and the
//! room's terms are re-derived from our own offer.

use std::collections::{HashMap, HashSet};

use curve25519_dalek::scalar::Scalar;
use otc_board::wire::*;
use rand_core::OsRng;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use xmr_core::journal::{Entry, PtlcEntry, SwapStatus};
use xmr_core::l1::ScannedOutput;
use xmr_core::lws::HttpTransport;
use xmr_core::monero::Network;
use xmr_core::node_rpc::MoneroNodeRpc;
use xmr_core::pok::{Role, SwapContext};
use xmr_core::swap::{reconstruct_spend_key, verify_counterparty, Announcement, PartyKeys, SharedSwap};
use zeroize::Zeroizing;

use crate::board_client::BoardClient;
use crate::chain::SolanaChain;
use crate::escrow::{self, state, tag, Escrow, InitArgs};
use crate::keys::{JournalStore, KeypairSigner};
use crate::monero::{verify_xmr_lock, LockStatus};
use crate::Error;

#[derive(Debug, Clone)]
pub struct MakerConfig {
    pub program_id: Address,
    pub network: Network,
    /// Solana slots per Monero confirmation used to size the lock phase (~2 min / 0.4 s).
    pub slots_per_conf: u64,
    /// Extra slots on top of `confs * slots_per_conf` before `t1_cancel_start`.
    pub lock_phase_margin_slots: u64,
    /// Never co-sign `lock_claim` with fewer than this many slots left before t1c.
    pub cosign_margin_slots: u64,
    /// Re-sign the partial `lock_claim` (fresh blockhash) after this many slots unused.
    pub resign_after_slots: u64,
    /// Long-poll wait when reading room messages.
    pub long_poll_ms: u64,
}

impl MakerConfig {
    pub fn new(program_id: Address, network: Network) -> Self {
        MakerConfig {
            program_id,
            network,
            slots_per_conf: 300,
            lock_phase_margin_slots: 1_200,
            cosign_margin_slots: 150,
            resign_after_slots: 120,
            long_poll_ms: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    Handshake,
    InitSent,
    EscrowFunded,
    ClaimCosigned,
    Closed,
    Refunded,
}

impl Phase {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Phase::Closed | Phase::Refunded)
    }
}

pub struct MakerSwap {
    pub room: RoomView,
    pub swap_id: [u8; 32],
    pub alice: Address,
    pub escrow: Address,
    pub terms: OfferTerms,
    keys: PartyKeys,
    since: u64,
    posted_r1: bool,
    posted_r2: bool,
    taker_ann: Option<Announcement>,
    shared: Option<SharedSwap>,
    init: Option<InitArgs>,
    init_sig: Option<String>,
    xmr_lock_tx: Option<[u8; 32]>,
    lock_rejected: Option<String>,
    scanned: Option<ScannedOutput>,
    cosigned_at_slot: u64,
    sweep_key: Option<Zeroizing<Scalar>>,
    pub phase: Phase,
    pub last_note: String,
}

impl MakerSwap {
    pub fn shared(&self) -> Option<&SharedSwap> {
        self.shared.as_ref()
    }
    /// The verified lock output (after co-signing).
    pub fn lock_output(&self) -> Option<&ScannedOutput> {
        self.scanned.as_ref()
    }
    /// One-time spend key of the locked XMR output (after the claim).
    pub fn sweep_key(&self) -> Option<&Scalar> {
        self.sweep_key.as_deref()
    }
    pub fn init_args(&self) -> Option<&InitArgs> {
        self.init.as_ref()
    }
}

pub type Clock = fn() -> u64;

pub fn system_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub struct Maker<S: SolanaChain, T: HttpTransport> {
    pub cfg: MakerConfig,
    keypair: Keypair,
    pub board: BoardClient,
    pub chain: S,
    pub node: MoneroNodeRpc<T>,
    pub journal: JournalStore,
    offers: HashMap<String, OfferTerms>,
    swaps: HashMap<[u8; 32], MakerSwap>,
    ignored: HashSet<[u8; 32]>,
    pub clock: Clock,
}

fn proto(s: impl Into<String>) -> Error {
    Error::Protocol(s.into())
}

impl<S: SolanaChain, T: HttpTransport> Maker<S, T> {
    pub fn new(cfg: MakerConfig, keypair: Keypair, board: BoardClient, chain: S, node: MoneroNodeRpc<T>, journal: JournalStore) -> Self {
        Maker {
            cfg,
            keypair,
            board,
            chain,
            node,
            journal,
            offers: HashMap::new(),
            swaps: HashMap::new(),
            ignored: HashSet::new(),
            clock: system_now,
        }
    }

    pub fn pubkey(&self) -> Address {
        self.keypair.pubkey()
    }

    fn signer(&self) -> KeypairSigner<'_> {
        KeypairSigner(&self.keypair)
    }

    pub fn swap(&self, swap_id: &[u8; 32]) -> Option<&MakerSwap> {
        self.swaps.get(swap_id)
    }

    pub fn swaps(&self) -> impl Iterator<Item = &MakerSwap> {
        self.swaps.values()
    }

    /// Signs and posts an offer (only XMR_TO_SOL is supported by this daemon).
    pub fn post_offer(&mut self, terms: OfferTerms) -> Result<Offer, Error> {
        if terms.side != Side::XmrToSol {
            return Err(Error::Config("this daemon only makes XMR_TO_SOL offers (maker = Bob)".into()));
        }
        if terms.maker != self.keypair.pubkey().to_bytes() {
            return Err(Error::Config("offer maker must be the daemon keypair".into()));
        }
        let offer = terms.sign(&self.signer());
        self.board.post_offer(&offer)?;
        self.offers.insert(offer.offer_id.clone(), terms);
        Ok(offer)
    }

    /// Adopt an offer already on the board (e.g. after a restart).
    pub fn track_offer(&mut self, terms: OfferTerms) {
        self.offers.insert(hex::encode(terms.offer_id), terms);
    }

    /// One pass: discover new rooms, then advance every live swap. Per-swap errors are
    /// recorded in `last_note` and do not stop other swaps.
    pub fn tick(&mut self) -> Result<(), Error> {
        let me = self.keypair.pubkey().to_string();
        for room in self.board.list_swaps(&me)? {
            let Ok(sid) = parse_hex32(&room.swap_id, "swap_id") else { continue };
            if self.swaps.contains_key(&sid) || self.ignored.contains(&sid) {
                continue;
            }
            match self.adopt_room(room, sid) {
                Ok(s) => {
                    self.swaps.insert(sid, s);
                }
                Err(_) => {
                    self.ignored.insert(sid);
                }
            }
        }
        let ids: Vec<[u8; 32]> = self.swaps.keys().copied().collect();
        for id in ids {
            let mut s = self.swaps.remove(&id).expect("present");
            if !s.phase.is_terminal() {
                if let Err(e) = self.step(&mut s) {
                    s.last_note = e.to_string();
                }
            }
            self.swaps.insert(id, s);
        }
        Ok(())
    }

    /// Validates a room against OUR offer (never trusting board-computed terms).
    fn adopt_room(&self, room: RoomView, swap_id: [u8; 32]) -> Result<MakerSwap, Error> {
        let terms = *self.offers.get(&room.offer_id).ok_or_else(|| proto("room for an unknown offer"))?;
        let me = self.keypair.pubkey().to_string();
        if room.side != Side::XmrToSol || room.maker_sol_pubkey != me || room.bob_sol_pubkey != me {
            return Err(proto("room roles do not match our XMR_TO_SOL offer"));
        }
        if room.alice_sol_pubkey != room.taker_sol_pubkey || room.taker_sol_pubkey == me {
            return Err(proto("bad taker"));
        }
        if room.sol_lamports < terms.min_sol_lamports || room.sol_lamports > terms.max_sol_lamports {
            return Err(proto("amount outside our offer"));
        }
        if Some(room.xmr_piconeros) != terms.xmr_for(room.sol_lamports)
            || room.required_xmr_confs != terms.required_xmr_confs
            || room.t1_window_slots != terms.t1_window_slots
            || room.t2_window_slots != terms.t2_window_slots
        {
            return Err(proto("room terms differ from our signed offer"));
        }
        if self.journal.journal.get(&format!("ptlc:{}", hex::encode(swap_id))).is_some() {
            return Err(proto("swap id already used"));
        }
        let alice = Address::new_from_array(parse_pubkey(&room.alice_sol_pubkey)?);
        Ok(MakerSwap {
            escrow: escrow::escrow_pda(&self.cfg.program_id, &swap_id, &self.keypair.pubkey()),
            room,
            swap_id,
            alice,
            terms,
            keys: PartyKeys::generate(Role::Bob, &mut OsRng),
            since: 0,
            posted_r1: false,
            posted_r2: false,
            taker_ann: None,
            shared: None,
            init: None,
            init_sig: None,
            xmr_lock_tx: None,
            lock_rejected: None,
            scanned: None,
            cosigned_at_slot: 0,
            sweep_key: None,
            phase: Phase::Handshake,
            last_note: String::new(),
        })
    }

    fn ctx(&self, s: &MakerSwap) -> SwapContext {
        SwapContext { swap_id: s.swap_id, alice_sol_pubkey: s.alice.to_bytes(), bob_sol_pubkey: self.keypair.pubkey().to_bytes() }
    }

    fn post(&self, s: &MakerSwap, round: u8, kind: &str, body: String) -> Result<(), Error> {
        let m = PostMessage::sign(&s.swap_id, round, kind, body, (self.clock)(), &self.signer());
        self.board.post_message(&s.room.swap_id, &m)?;
        Ok(())
    }

    fn journal_entry(&self, s: &MakerSwap, status: SwapStatus) -> Result<Entry, Error> {
        let init = s.init.ok_or_else(|| proto("no escrow parameters"))?;
        Ok(Entry::Ptlc(PtlcEntry {
            swap_id: s.swap_id,
            role: "bob".into(),
            s_local: s.keys.spend_share().to_bytes(),
            v_local: s.keys.view_share().to_bytes(),
            pda: s.escrow.to_string(),
            counterparty_sol: s.alice.to_string(),
            t1_cancel_start: init.t1c,
            t1_claim_reveal_end: init.t1r,
            t2_slash_start: init.t2,
            status,
            resume: Default::default(),
        }))
    }

    fn send(&self, ix: solana_instruction::Instruction) -> Result<String, Error> {
        let bh = self.chain.latest_blockhash()?;
        let tx = escrow::signed_tx(ix, &self.keypair, bh);
        self.chain.send_transaction(&tx)
    }

    fn read_escrow(&self, s: &MakerSwap) -> Result<Option<Escrow>, Error> {
        Ok(self
            .chain
            .account(&s.escrow)?
            .filter(|a| a.owner == self.cfg.program_id.to_bytes() && a.lamports > 0)
            .and_then(|a| Escrow::decode(&a.data)))
    }

    fn pull_messages(&self, s: &mut MakerSwap) -> Result<(), Error> {
        let auth = ReadAuth::sign(&s.swap_id, (self.clock)(), &self.signer());
        let resp = self.board.messages(&s.room.swap_id, &auth, s.since, self.cfg.long_poll_ms)?;
        let taker = parse_pubkey(&s.room.taker_sol_pubkey)?;
        for m in resp.messages {
            s.since = s.since.max(m.seq);
            if m.sender_sol_pubkey != s.room.taker_sol_pubkey {
                continue;
            }
            // Re-verify: the board is not trusted to authenticate the taker.
            let Ok(sig) = parse_sig(&m.signature) else { continue };
            if !verify_sig(&taker, &msg_signing_bytes(&s.swap_id, &taker, m.round, &m.kind, &m.body, m.timestamp), &sig) {
                continue;
            }
            match (m.round, m.kind.as_str()) {
                (ROUND_ANNOUNCE, kind::ANNOUNCE) if s.taker_ann.is_none() => {
                    let a: AnnounceBody = serde_json::from_str(&m.body).map_err(|e| proto(e.to_string()))?;
                    s.taker_ann = Some(Announcement {
                        spend_pub: parse_hex32(&a.spend_pub, "spend_pub")?,
                        view_pub: parse_hex32(&a.view_pub, "view_pub")?,
                    });
                }
                (ROUND_HANDSHAKE, kind::HANDSHAKE) if s.shared.is_none() => {
                    let ann = s.taker_ann.ok_or_else(|| proto("handshake before announcement"))?;
                    let h: HandshakeBody = serde_json::from_str(&m.body).map_err(|e| proto(e.to_string()))?;
                    let msg = h.to_msg()?;
                    let vc = verify_counterparty(&self.ctx(s), Role::Bob, &s.keys.spend_pub(), &ann, &msg)
                        .map_err(|e| proto(format!("taker handshake rejected: {e}")))?;
                    s.shared = Some(s.keys.derive_shared(&vc, self.cfg.network).map_err(|e| proto(e.to_string()))?);
                }
                (ROUND_COORDINATION, kind::XMR_LOCK) if s.xmr_lock_tx.is_none() => {
                    let b: XmrLockBody = serde_json::from_str(&m.body).map_err(|e| proto(e.to_string()))?;
                    s.xmr_lock_tx = Some(parse_hex32(&b.tx_hash, "tx_hash")?);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn step(&mut self, s: &mut MakerSwap) -> Result<(), Error> {
        if !s.posted_r1 {
            let a = s.keys.announce();
            let body = AnnounceBody { spend_pub: hex::encode(a.spend_pub), view_pub: hex::encode(a.view_pub), commitment: None };
            self.post(s, ROUND_ANNOUNCE, kind::ANNOUNCE, serde_json::to_string(&body).expect("json"))?;
            s.posted_r1 = true;
        }
        self.pull_messages(s)?;
        match s.phase {
            Phase::Handshake => self.step_handshake(s),
            Phase::InitSent => self.step_init_sent(s),
            Phase::EscrowFunded => self.step_funded(s),
            Phase::ClaimCosigned => self.step_cosigned(s),
            Phase::Closed | Phase::Refunded => Ok(()),
        }
    }

    fn step_handshake(&mut self, s: &mut MakerSwap) -> Result<(), Error> {
        if let (Some(ann), false) = (s.taker_ann, s.posted_r2) {
            let msg = s.keys.handshake_msg(&self.ctx(s), &ann.spend_pub, &mut OsRng).map_err(|e| proto(e.to_string()))?;
            self.post(s, ROUND_HANDSHAKE, kind::HANDSHAKE, serde_json::to_string(&HandshakeBody::from_msg(&msg)).expect("json"))?;
            s.posted_r2 = true;
        }
        if s.shared.is_none() || !s.posted_r2 {
            return Ok(());
        }
        let ann = s.taker_ann.expect("verified handshake implies announcement");
        let slot = self.chain.slot()?;
        let t1c = slot + u64::from(s.terms.required_xmr_confs) * self.cfg.slots_per_conf + self.cfg.lock_phase_margin_slots;
        let t1r = t1c + s.terms.t1_window_slots.max(CLAIM_WINDOW_MIN);
        let t2 = t1r + s.terms.t2_window_slots.max(SLASH_GAP_MIN);
        s.init = Some(InitArgs {
            swap_id: s.swap_id,
            alice: s.alice,
            s_a: ann.spend_pub,
            s_b: s.keys.spend_pub(),
            amount: s.room.sol_lamports,
            t1c,
            t1r,
            t2,
        });
        // Secrets are sealed to disk before anything is broadcast.
        self.journal.record(self.journal_entry(s, SwapStatus::Prepared)?)?;
        let ix = escrow::init_ix(&self.cfg.program_id, &self.keypair.pubkey(), s.init.as_ref().expect("set"));
        let sig = self.send(ix)?;
        self.journal.record(self.journal_entry(s, SwapStatus::Broadcast)?)?;
        s.init_sig = Some(sig);
        s.phase = Phase::InitSent;
        self.step_init_sent(s)
    }

    fn step_init_sent(&mut self, s: &mut MakerSwap) -> Result<(), Error> {
        let Some(e) = self.read_escrow(s)? else {
            s.last_note = "waiting for init_escrow confirmation".into();
            return Ok(());
        };
        let init = s.init.expect("init args");
        if e.state != state::OPEN || e.s_a_point != init.s_a || e.s_b_point != init.s_b || e.amount != init.amount || e.t1c != init.t1c {
            return Err(proto("on-chain escrow differs from what we initialised"));
        }
        let body = EscrowInitBody {
            escrow_pda: s.escrow.to_string(),
            init_tx_sig: s.init_sig.clone().unwrap_or_default(),
            amount_lamports: init.amount,
            t1_cancel_start: init.t1c,
            t1_claim_reveal_end: init.t1r,
            t2_slash_start: init.t2,
        };
        self.post(s, ROUND_COORDINATION, kind::ESCROW_INIT, serde_json::to_string(&body).expect("json"))?;
        s.phase = Phase::EscrowFunded;
        Ok(())
    }

    fn step_funded(&mut self, s: &mut MakerSwap) -> Result<(), Error> {
        let init = s.init.expect("init args");
        let slot = self.chain.slot()?;
        if slot >= init.t1c {
            return self.settle(s);
        }
        if let Some(r) = &s.lock_rejected {
            s.last_note = format!("XMR lock rejected ({r}); refund after t1_cancel_start");
            return Ok(());
        }
        let Some(tx_hash) = s.xmr_lock_tx else {
            s.last_note = "waiting for the taker's XMR lock".into();
            return Ok(());
        };
        let shared = s.shared.as_ref().expect("shared keys");
        match verify_xmr_lock(&self.node, self.cfg.network, &tx_hash, shared, s.room.xmr_piconeros, u64::from(s.terms.required_xmr_confs)) {
            Err(e) => {
                // Invalid for good: never co-sign; refund after t1c.
                s.lock_rejected = Some(e.to_string());
                Err(e)
            }
            Ok(LockStatus::Pending { reason, .. }) => {
                s.last_note = format!("XMR lock pending: {reason}");
                Ok(())
            }
            Ok(LockStatus::Final { scanned, .. }) => {
                if slot + self.cfg.cosign_margin_slots >= init.t1c {
                    s.last_note = "too close to t1_cancel_start to co-sign; will refund".into();
                    return Ok(());
                }
                s.scanned = Some(*scanned);
                self.post_partial_lock_claim(s, slot)?;
                s.phase = Phase::ClaimCosigned;
                Ok(())
            }
        }
    }

    fn post_partial_lock_claim(&self, s: &mut MakerSwap, slot: u64) -> Result<(), Error> {
        let bh = self.chain.latest_blockhash()?;
        let tx = escrow::partial_lock_claim_tx(&self.cfg.program_id, &s.alice, &s.escrow, &self.keypair, bh);
        let raw = bincode::serialize(&tx).map_err(|e| proto(e.to_string()))?;
        use base64::Engine as _;
        let body = LockClaimPartialBody { tx_base64: base64::engine::general_purpose::STANDARD.encode(raw) };
        self.post(s, ROUND_COORDINATION, kind::LOCK_CLAIM_PARTIAL, serde_json::to_string(&body).expect("json"))?;
        s.cosigned_at_slot = slot;
        Ok(())
    }

    fn step_cosigned(&mut self, s: &mut MakerSwap) -> Result<(), Error> {
        let init = s.init.expect("init args");
        let slot = self.chain.slot()?;
        let e = self.read_escrow(s)?.ok_or_else(|| proto("escrow account vanished"))?;
        if e.state == state::OPEN && slot < init.t1c && slot >= s.cosigned_at_slot + self.cfg.resign_after_slots {
            if slot + self.cfg.cosign_margin_slots < init.t1c {
                // The blockhash in the previous partial tx has likely expired.
                self.post_partial_lock_claim(s, slot)?;
            }
            return Ok(());
        }
        self.settle(s)
    }

    /// Moves the escrow towards a terminal state from whatever it is now.
    fn settle(&mut self, s: &mut MakerSwap) -> Result<(), Error> {
        let init = s.init.expect("init args");
        let slot = self.chain.slot()?;
        let me = self.keypair.pubkey();
        let Some(e) = self.read_escrow(s)? else {
            return Err(proto("escrow account not found"));
        };
        match e.state {
            state::CLAIMED => self.sweep_and_close(s, &e),
            state::OPEN if slot >= init.t1c && slot < init.t2 => {
                self.send(escrow::op_ix(&self.cfg.program_id, tag::LOCK_CANCEL, &me, &s.escrow, None))?;
                s.last_note = "lock_cancel sent".into();
                Ok(())
            }
            state::CLAIM_LOCKED if slot >= init.t1r => {
                self.send(escrow::op_ix(&self.cfg.program_id, tag::EXPIRE_CLAIM_LOCK, &me, &s.escrow, None))?;
                s.last_note = "expire_claim_lock sent".into();
                Ok(())
            }
            state::CANCEL_LOCKED if slot < init.t2 => {
                let s_b = s.keys.spend_share().to_bytes();
                self.send(escrow::op_ix(&self.cfg.program_id, tag::EXECUTE_REFUND, &me, &s.escrow, Some(&s_b)))?;
                s.last_note = "execute_refund sent".into();
                Ok(())
            }
            state::REFUNDED => {
                self.journal.record(self.journal_entry(s, SwapStatus::Settled)?)?;
                s.phase = Phase::Refunded;
                Ok(())
            }
            other => {
                s.last_note = format!("waiting (escrow state {other})");
                Ok(())
            }
        }
    }

    fn sweep_and_close(&mut self, s: &mut MakerSwap, e: &Escrow) -> Result<(), Error> {
        let s_a = Zeroizing::new(
            Option::<Scalar>::from(Scalar::from_canonical_bytes(e.revealed_secret)).ok_or_else(|| proto("non-canonical s_a"))?,
        );
        let shared = s.shared.as_ref().expect("shared keys");
        let x = reconstruct_spend_key(&s_a, &s.keys.spend_share(), &shared.p_swap).map_err(|e| proto(e.to_string()))?;
        let scanned = s.scanned.as_ref().ok_or_else(|| proto("claim without a verified lock output"))?;
        let x_out = scanned.one_time_spend_key(&x).map_err(|e| proto(e.to_string()))?;
        s.sweep_key = Some(x_out);
        self.journal.record(self.journal_entry(s, SwapStatus::Settled)?)?;
        let me = self.keypair.pubkey();
        let sig = self.send(escrow::op_ix(&self.cfg.program_id, tag::CLOSE_ESCROW, &me, &s.escrow, None))?;
        let _ = self.post(s, ROUND_COORDINATION, kind::CLOSE_NOTICE, serde_json::to_string(&TxNoticeBody { tx_sig: sig }).expect("json"));
        s.phase = Phase::Closed;
        s.last_note = "claimed by taker; sweep key reconstructed; escrow closed".into();
        Ok(())
    }
}
