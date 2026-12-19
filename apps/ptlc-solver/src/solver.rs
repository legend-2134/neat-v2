//! Automated `xmr-ptlc` Liquidity Solver engine.
//!
//! Combines:
//! - Multi-source XMR/SOL oracle + fail-closed circuit breaker
//! - Automated signed quote publishing & cancellation against `neat-otc-board`
//! - Hard config-enforced risk caps (`MAX_FILL_SOL`, `MAX_CONCURRENT_ESCROWS`, `MAX_DAILY_VOLUME_SOL`, `MIN_SOL_RESERVE`)
//! - Crash-safe SQLite WAL state journal (never double-locks SOL, never orphans escrows)
//! - Complete atomic PTLC maker state machine matching `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`
//! - Automatic timeout refund sweep (`lock_cancel` / `expire_claim_lock` / `execute_refund`)
//! - On-chain XMR claiming/sweeping via `monero-oxide` (`xmr-signer-wasm`)

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use curve25519_dalek::scalar::Scalar;
use maker_daemon::board_client::BoardClient;
use maker_daemon::escrow::{self, state, tag, Escrow, InitArgs};
use maker_daemon::keys::KeypairSigner;
use otc_board::wire::*;
use rand_core::{OsRng, RngCore};
use solana_address::Address;
use xmr_core::l1::scan_output;
use xmr_core::lws::HttpTransport;
use xmr_core::node_rpc::MoneroNodeRpc;
use xmr_core::pok::{Role, SwapContext};
use xmr_core::scalar::{canonical_nonzero, decode_prime_order_point};
use xmr_core::swap::{reconstruct_spend_key, verify_counterparty, Announcement, PartyKeys, SharedSwap};
use zeroize::Zeroizing;

use crate::chain::SolverChain;
use crate::config::{RunMode, SolverConfig};
use crate::monero::{sweep_claimed_xmr, verify_xmr_lock_full, LockVerifyStatus, SweepOutcome};
use crate::oracle::{
    min_sol_lamports_for_xmr, quoted_rate_piconeros_per_sol, rate_drift_bps, BreakerTrip, HttpGet,
    MultiSourceOracle, OracleDecision, OracleQuote,
};
use crate::risk::{utc_date_key, RiskSnapshot};
use crate::store::{SolverStore, StoredLockOutput, SwapPhase, SwapRecord, SwapSecrets};
use crate::wallet::SolverWallets;
use crate::Error;

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn system_clock() -> Clock {
    Arc::new(system_now)
}

/// Summary of one solver tick (for structured logging and tests).
#[derive(Debug, Clone)]
pub struct TickReport {
    pub now_unix: u64,
    pub mode: RunMode,
    pub wallet_balance_lamports: u64,
    pub oracle_quote: Option<OracleQuote>,
    pub breaker_trip: Option<BreakerTrip>,
    pub cancelled_offers: Vec<String>,
    pub published_offers: Vec<Offer>,
    pub simulated_quotes: Vec<Offer>,
    pub rejected_rooms: Vec<(String, String)>,
    pub active_swaps: usize,
    pub daily_volume_lamports: u64,
}

#[derive(Debug, Clone)]
struct ActiveOfferState {
    offer_id: String,
    terms: OfferTerms,
    posted_at: u64,
    mid_rate_at_post: u64,
}

pub struct PtlcSolver<C: SolverChain, M: HttpTransport, P: HttpGet> {
    pub cfg: SolverConfig,
    pub wallets: SolverWallets,
    pub board: BoardClient,
    pub chain: C,
    pub node: MoneroNodeRpc<M>,
    pub oracle: MultiSourceOracle<P>,
    pub store: SolverStore,
    pub clock: Clock,
    active_offers: HashMap<u8, ActiveOfferState>,
    swaps: HashMap<[u8; 32], SwapRecord>,
    ignored_rooms: HashSet<[u8; 32]>,
}

impl<C: SolverChain, M: HttpTransport, P: HttpGet> PtlcSolver<C, M, P> {
    /// Constructs the solver and reloads all active offers and swaps from the SQLite journal
    /// so restarts resume seamlessly without double-locking SOL or orphaning escrows.
    pub fn new(
        cfg: SolverConfig,
        wallets: SolverWallets,
        board: BoardClient,
        chain: C,
        node: MoneroNodeRpc<M>,
        oracle: MultiSourceOracle<P>,
        store: SolverStore,
    ) -> Result<Self, Error> {
        cfg.validate()?;
        let now = system_now();
        let mut active_offers = HashMap::new();
        for po in store.active_offers(now)? {
            active_offers.entry(po.terms.side.byte()).or_insert(ActiveOfferState {
                offer_id: po.offer_id,
                terms: po.terms,
                posted_at: po.posted_at,
                mid_rate_at_post: po.terms.rate_piconeros_per_sol,
            });
        }
        let mut swaps = HashMap::new();
        for rec in store.load_all_swaps()? {
            swaps.insert(rec.swap_id, rec);
        }
        Ok(PtlcSolver {
            cfg,
            wallets,
            board,
            chain,
            node,
            oracle,
            store,
            clock: system_clock(),
            active_offers,
            swaps,
            ignored_rooms: HashSet::new(),
        })
    }

    pub fn sol_pubkey(&self) -> Address {
        self.wallets.sol_pubkey()
    }

    fn signer(&self) -> KeypairSigner<'_> {
        KeypairSigner(&self.wallets.sol_keypair)
    }

    pub fn swap(&self, swap_id: &[u8; 32]) -> Option<&SwapRecord> {
        self.swaps.get(swap_id)
    }

    pub fn swaps(&self) -> impl Iterator<Item = &SwapRecord> {
        self.swaps.values()
    }

    pub fn active_offer(&self, side: Side) -> Option<&OfferTerms> {
        self.active_offers.get(&side.byte()).map(|a| &a.terms)
    }

    /// Forces an oracle refresh on the next tick and executes one full solver cycle.
    pub fn tick_force_oracle(&mut self) -> Result<TickReport, Error> {
        self.tick_inner(true)
    }

    /// Executes one full solver cycle: oracle check -> quote publish/pull -> room adoption -> swap stepping.
    pub fn tick(&mut self) -> Result<TickReport, Error> {
        self.tick_inner(false)
    }

    fn tick_inner(&mut self, force_oracle: bool) -> Result<TickReport, Error> {
        let now = (self.clock)();
        let utc_day = utc_date_key(now);
        let daily_volume = self.store.daily_volume_lamports(&utc_day)?;
        let wallet_balance = self.chain.balance(&self.wallets.sol_pubkey())?;

        let decision = self.oracle.evaluate(now, force_oracle);
        let (oracle_quote, breaker_trip) = match decision {
            OracleDecision::Healthy(q) => (Some(q), None),
            OracleDecision::CircuitOpen(trip) => (None, Some(trip)),
        };

        let mut report = TickReport {
            now_unix: now,
            mode: self.cfg.mode,
            wallet_balance_lamports: wallet_balance,
            oracle_quote: oracle_quote.clone(),
            breaker_trip: breaker_trip.clone(),
            cancelled_offers: Vec::new(),
            published_offers: Vec::new(),
            simulated_quotes: Vec::new(),
            rejected_rooms: Vec::new(),
            active_swaps: 0,
            daily_volume_lamports: daily_volume,
        };

        // 1. Quote lifecycle (pull immediately on circuit breaker trip; publish/simulate when healthy).
        if let Some(trip) = &breaker_trip {
            let _ = self.store.log_event(now, "circuit_breaker_open", &trip.to_string());
            if self.cfg.mode == RunMode::Live {
                report.cancelled_offers = self.pull_all_active_offers(now);
            }
        } else if let Some(quote) = &oracle_quote {
            let snap = self.risk_snapshot(false, wallet_balance, daily_volume);
            self.manage_quotes(quote, &snap, now, &mut report)?;
        }

        // 2. Live swap discovery & state-machine execution (never runs in DryRun).
        if self.cfg.mode == RunMode::Live {
            if breaker_trip.is_none() {
                self.discover_rooms(now, &utc_day, wallet_balance, &mut report)?;
            }
            let ids: Vec<[u8; 32]> = self.swaps.keys().copied().collect();
            for id in ids {
                let mut rec = self.swaps.remove(&id).expect("swap present");
                if !rec.phase.is_terminal() {
                    if let Err(e) = self.step_swap(&mut rec, now) {
                        rec.last_note = e.to_string();
                        rec.updated_at = now;
                        let _ = self.store.save_swap(&rec);
                    }
                }
                self.swaps.insert(id, rec);
            }
        }

        report.active_swaps = self
            .swaps
            .values()
            .filter(|s| s.phase.counts_as_active_escrow())
            .count();
        report.daily_volume_lamports = self.store.daily_volume_lamports(&utc_day)?;
        Ok(report)
    }

    fn risk_snapshot(
        &self,
        circuit_open: bool,
        wallet_balance_lamports: u64,
        daily_volume_lamports: u64,
    ) -> RiskSnapshot {
        let active_escrows = self
            .swaps
            .values()
            .filter(|s| s.phase.counts_as_active_escrow())
            .count();
        let pending_unfunded_lamports = self
            .swaps
            .values()
            .filter(|s| s.phase.is_pending_unfunded())
            .fold(0u64, |acc, s| acc.saturating_add(s.room.sol_lamports));
        RiskSnapshot {
            circuit_open,
            active_escrows,
            pending_unfunded_lamports,
            daily_volume_lamports,
            wallet_balance_lamports,
        }
    }

    /// Cancels every currently tracked active offer on `otc-board` (best-effort per offer)
    /// and marks it cancelled in SQLite.
    pub fn pull_all_active_offers(&mut self, now: u64) -> Vec<String> {
        let drained: Vec<(u8, ActiveOfferState)> = self.active_offers.drain().collect();
        let mut cancelled = Vec::new();
        for (_side, st) in drained {
            if st.terms.expires_at_unix > now {
                let req = CancelRequest::sign(&st.terms.offer_id, now, &self.signer());
                let _ = self.board.cancel_offer(&st.offer_id, &req);
            }
            let _ = self.store.mark_offer_cancelled(&st.offer_id, now);
            cancelled.push(st.offer_id);
        }
        cancelled
    }

    fn manage_quotes(
        &mut self,
        quote: &OracleQuote,
        snap: &RiskSnapshot,
        now: u64,
        report: &mut TickReport,
    ) -> Result<(), Error> {
        let mut sides = vec![Side::XmrToSol];
        if self.cfg.enable_sol_to_xmr {
            sides.push(Side::SolToXmr);
        }

        for side in sides {
            let rate = quoted_rate_piconeros_per_sol(
                quote.median_rate_piconeros_per_sol,
                self.cfg.spread_bps,
                side,
            )?;
            let min_sol = min_sol_lamports_for_xmr(self.cfg.min_fill_xmr_piconeros, rate)?;
            let effective_max = match side {
                Side::XmrToSol => self.cfg.risk.effective_max_fill_lamports(snap),
                Side::SolToXmr => {
                    if snap.wallet_balance_lamports < SOL_TO_XMR_MIN_MAKER_BALANCE
                        || snap.active_escrows >= self.cfg.risk.max_concurrent_escrows
                    {
                        0
                    } else {
                        self.cfg
                            .risk
                            .max_fill_sol_lamports
                            .min(self.cfg.risk.max_daily_volume_lamports.saturating_sub(snap.daily_volume_lamports))
                    }
                }
            };

            if self.cfg.mode == RunMode::DryRun {
                // Paper mode: always construct and locally sign a simulated quote for visibility
                // (never posted to otc-board and never spends a lamport).
                let sim_max = if effective_max >= min_sol {
                    effective_max
                } else {
                    self.cfg.risk.max_fill_sol_lamports.max(min_sol)
                };
                let terms = self.build_offer_terms(side, min_sol, sim_max, rate, now);
                report.simulated_quotes.push(terms.sign(&self.signer()));
                continue;
            }

            // Live mode: if capacity cannot satisfy min_sol, pull any active offer for this side.
            if effective_max < min_sol {
                if let Some(old) = self.active_offers.remove(&side.byte()) {
                    if old.terms.expires_at_unix > now {
                        let req = CancelRequest::sign(&old.terms.offer_id, now, &self.signer());
                        let _ = self.board.cancel_offer(&old.offer_id, &req);
                    }
                    let _ = self.store.mark_offer_cancelled(&old.offer_id, now);
                    report.cancelled_offers.push(old.offer_id);
                }
                continue;
            }

            let needs_refresh = match self.active_offers.get(&side.byte()) {
                None => true,
                Some(cur) => {
                    let age = now.saturating_sub(cur.posted_at);
                    let remaining = cur.terms.expires_at_unix.saturating_sub(now);
                    let drift = rate_drift_bps(cur.mid_rate_at_post, quote.median_rate_piconeros_per_sol);
                    let expired_or_stale =
                        age >= self.cfg.quote_refresh_secs || remaining <= (self.cfg.quote_ttl_secs / 4);
                    let moved_enough = age >= self.cfg.quote_min_cooldown_secs
                        && (drift >= self.cfg.quote_reprice_bps
                            || cur.terms.max_sol_lamports != effective_max);
                    expired_or_stale || moved_enough
                }
            };

            if !needs_refresh {
                continue;
            }

            // Cancel previous offer before posting replacement so board stays clean.
            if let Some(old) = self.active_offers.remove(&side.byte()) {
                if old.terms.expires_at_unix > now {
                    let req = CancelRequest::sign(&old.terms.offer_id, now, &self.signer());
                    let _ = self.board.cancel_offer(&old.offer_id, &req);
                }
                let _ = self.store.mark_offer_cancelled(&old.offer_id, now);
                report.cancelled_offers.push(old.offer_id);
            }

            let terms = self.build_offer_terms(side, min_sol, effective_max, rate, now);
            let signed = terms.sign(&self.signer());
            self.board.post_offer(&signed)?;
            self.store.record_offer(&terms, now)?;
            self.active_offers.insert(
                side.byte(),
                ActiveOfferState {
                    offer_id: signed.offer_id.clone(),
                    terms,
                    posted_at: now,
                    mid_rate_at_post: quote.median_rate_piconeros_per_sol,
                },
            );
            report.published_offers.push(signed);
        }

        Ok(())
    }

    fn build_offer_terms(
        &self,
        side: Side,
        min_sol_lamports: u64,
        max_sol_lamports: u64,
        rate_piconeros_per_sol: u64,
        now: u64,
    ) -> OfferTerms {
        let mut offer_id = [0u8; 16];
        OsRng.fill_bytes(&mut offer_id);
        OfferTerms {
            offer_id,
            maker: self.wallets.sol_pubkey().to_bytes(),
            side,
            min_sol_lamports,
            max_sol_lamports,
            rate_piconeros_per_sol,
            required_xmr_confs: self.cfg.required_xmr_confs,
            t1_window_slots: self.cfg.t1_window_slots,
            t2_window_slots: self.cfg.t2_window_slots,
            expires_at_unix: now + self.cfg.quote_ttl_secs,
        }
    }

    fn discover_rooms(
        &mut self,
        now: u64,
        utc_day: &str,
        wallet_balance: u64,
        report: &mut TickReport,
    ) -> Result<(), Error> {
        let me = self.wallets.sol_pubkey().to_string();
        let rooms = self.board.list_swaps(&me)?;
        for room in rooms {
            let Ok(sid) = parse_hex32(&room.swap_id, "swap_id") else {
                continue;
            };
            if self.swaps.contains_key(&sid) || self.ignored_rooms.contains(&sid) {
                continue;
            }
            if self.store.swap_exists(&sid)? {
                continue;
            }
            let daily_vol = self.store.daily_volume_lamports(utc_day)?;
            let snap = self.risk_snapshot(false, wallet_balance, daily_vol);
            match self.validate_and_adopt_room(&room, sid, &snap, now, utc_day) {
                Ok(rec) => {
                    self.swaps.insert(sid, rec);
                }
                Err(reason) => {
                    report.rejected_rooms.push((room.swap_id.clone(), reason.clone()));
                    let _ = self
                        .store
                        .log_event(now, "room_rejected", &format!("{}: {reason}", room.swap_id));
                    self.ignored_rooms.insert(sid);
                }
            }
        }
        Ok(())
    }

    fn validate_and_adopt_room(
        &mut self,
        room: &RoomView,
        swap_id: [u8; 32],
        snap: &RiskSnapshot,
        now: u64,
        utc_day: &str,
    ) -> Result<SwapRecord, String> {
        let Some(terms) = self
            .store
            .load_offer_terms(&room.offer_id)
            .map_err(|e| e.to_string())?
        else {
            return Err("room references unknown offer_id".into());
        };
        let me = self.wallets.sol_pubkey().to_string();
        if room.side != Side::XmrToSol || room.maker_sol_pubkey != me || room.bob_sol_pubkey != me {
            return Err("only XMR_TO_SOL maker (Bob) rooms are executed by this state machine".into());
        }
        if room.alice_sol_pubkey != room.taker_sol_pubkey || room.taker_sol_pubkey == me {
            return Err("invalid taker/alice pubkey".into());
        }
        if room.sol_lamports < terms.min_sol_lamports || room.sol_lamports > terms.max_sol_lamports {
            return Err("sol_lamports outside signed offer bounds".into());
        }
        if Some(room.xmr_piconeros) != terms.xmr_for(room.sol_lamports) {
            return Err("xmr_piconeros does not match signed offer rate".into());
        }
        if room.xmr_piconeros < self.cfg.min_fill_xmr_piconeros {
            return Err("xmr_piconeros below dust floor".into());
        }
        if room.required_xmr_confs != terms.required_xmr_confs
            || room.required_xmr_confs < self.cfg.required_xmr_confs
            || room.t1_window_slots != terms.t1_window_slots
            || room.t2_window_slots != terms.t2_window_slots
        {
            return Err("room confs/timelock windows differ from signed offer".into());
        }

        // Enforce hard risk caps BEFORE committing any swap state or funds.
        self.cfg
            .risk
            .check_new_fill(snap, room.sol_lamports)
            .map_err(|e| e.to_string())?;

        // Validate alice pubkey parses cleanly.
        let _alice = parse_pubkey(&room.alice_sol_pubkey).map_err(|e| e.to_string())?;
        let keys = PartyKeys::generate(Role::Bob, &mut OsRng);
        let pda = escrow::escrow_pda(&self.cfg.program_id, &swap_id, &self.wallets.sol_pubkey());

        let rec = SwapRecord {
            swap_id,
            offer_id: room.offer_id.clone(),
            room: room.clone(),
            terms,
            escrow_pda: pda.to_string(),
            phase: SwapPhase::Handshake,
            secrets: SwapSecrets {
                s_b: keys.spend_share().to_bytes(),
                v_b: keys.view_share().to_bytes(),
                v_a: None,
                s_a: None,
            },
            taker_ann: None,
            init_args: None,
            init_tx_sig: None,
            xmr_lock_tx: None,
            lock_output: None,
            xmr_sweep_tx: None,
            xmr_swept: false,
            escrow_closed: false,
            cosigned_at_slot: 0,
            board_since: 0,
            posted_r1: false,
            posted_r2: false,
            lock_rejected: None,
            last_note: "adopted room".into(),
            created_at: now,
            updated_at: now,
        };

        self.store
            .insert_swap_and_add_volume(&rec, utc_day, room.sol_lamports)
            .map_err(|e| e.to_string())?;
        Ok(rec)
    }

    // ------------------------------------------------------------- swap state machine

    fn party_keys(rec: &SwapRecord) -> Result<PartyKeys, Error> {
        PartyKeys::from_shares(Role::Bob, &rec.secrets.s_b, &rec.secrets.v_b)
            .map_err(|e| Error::Protocol(format!("rebuilding bob shares: {e}")))
    }

    fn shared_swap(&self, rec: &SwapRecord) -> Result<Option<SharedSwap>, Error> {
        let (Some(ann), Some(v_a_bytes)) = (rec.taker_ann, rec.secrets.v_a) else {
            return Ok(None);
        };
        let keys = Self::party_keys(rec)?;
        let s_a_pt = decode_prime_order_point(&ann.spend_pub)
            .map_err(|e| Error::Protocol(format!("stored s_a point: {e}")))?;
        let s_b_pt = decode_prime_order_point(&keys.spend_pub())
            .map_err(|e| Error::Protocol(format!("stored s_b point: {e}")))?;
        let v_a = canonical_nonzero(&v_a_bytes)
            .ok_or_else(|| Error::Protocol("stored v_a scalar invalid".into()))?;
        let v_swap = Zeroizing::new(*keys.view_share() + v_a);
        if *v_swap == Scalar::ZERO {
            return Err(Error::Protocol("degenerate v_swap == 0".into()));
        }
        Ok(Some(SharedSwap::new(s_a_pt + s_b_pt, v_swap, self.cfg.network)))
    }

    fn swap_ctx(&self, rec: &SwapRecord) -> Result<SwapContext, Error> {
        Ok(SwapContext {
            swap_id: rec.swap_id,
            alice_sol_pubkey: parse_pubkey(&rec.room.alice_sol_pubkey)?,
            bob_sol_pubkey: self.wallets.sol_pubkey().to_bytes(),
        })
    }

    fn escrow_addr(rec: &SwapRecord) -> Result<Address, Error> {
        rec.escrow_pda
            .parse::<Address>()
            .map_err(|e| Error::Protocol(format!("bad escrow pda: {e:?}")))
    }

    fn post_msg(&self, rec: &SwapRecord, round: u8, kind: &str, body: String, now: u64) -> Result<(), Error> {
        let m = PostMessage::sign(&rec.swap_id, round, kind, body, now, &self.signer());
        self.board.post_message(&rec.room.swap_id, &m)?;
        Ok(())
    }

    fn send_sol_ix(&self, ix: solana_instruction::Instruction) -> Result<String, Error> {
        let bh = self.chain.latest_blockhash()?;
        let tx = escrow::signed_tx(ix, &self.wallets.sol_keypair, bh);
        self.chain.send_transaction(&tx)
    }

    fn read_escrow(&self, pda: &Address) -> Result<Option<Escrow>, Error> {
        Ok(self
            .chain
            .account(pda)?
            .filter(|a| a.owner == self.cfg.program_id.to_bytes() && a.lamports > 0)
            .and_then(|a| Escrow::decode(&a.data)))
    }

    fn pull_messages(&self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let auth = ReadAuth::sign(&rec.swap_id, now, &self.signer());
        let resp = self.board.messages(&rec.room.swap_id, &auth, rec.board_since, 0)?;
        let taker = parse_pubkey(&rec.room.taker_sol_pubkey)?;
        let keys = Self::party_keys(rec)?;
        let ctx = self.swap_ctx(rec)?;
        let mut changed = false;

        for m in resp.messages {
            rec.board_since = rec.board_since.max(m.seq);
            changed = true;
            if m.sender_sol_pubkey != rec.room.taker_sol_pubkey {
                continue;
            }
            let Ok(sig) = parse_sig(&m.signature) else {
                continue;
            };
            if !verify_sig(
                &taker,
                &msg_signing_bytes(&rec.swap_id, &taker, m.round, &m.kind, &m.body, m.timestamp),
                &sig,
            ) {
                continue;
            }
            match (m.round, m.kind.as_str()) {
                (ROUND_ANNOUNCE, kind::ANNOUNCE) if rec.taker_ann.is_none() => {
                    let a: AnnounceBody = serde_json::from_str(&m.body)
                        .map_err(|e| Error::Protocol(format!("announce json: {e}")))?;
                    rec.taker_ann = Some(Announcement {
                        spend_pub: parse_hex32(&a.spend_pub, "spend_pub")?,
                        view_pub: parse_hex32(&a.view_pub, "view_pub")?,
                    });
                }
                (ROUND_HANDSHAKE, kind::HANDSHAKE) if rec.secrets.v_a.is_none() => {
                    let ann = rec
                        .taker_ann
                        .ok_or_else(|| Error::Protocol("handshake before announcement".into()))?;
                    let h: HandshakeBody = serde_json::from_str(&m.body)
                        .map_err(|e| Error::Protocol(format!("handshake json: {e}")))?;
                    let msg = h.to_msg()?;
                    // Verifies taker PoK + adaptor/spend point S_a + view share v_a*G == V_a.
                    let vc = verify_counterparty(&ctx, Role::Bob, &keys.spend_pub(), &ann, &msg)
                        .map_err(|e| Error::Protocol(format!("taker handshake rejected: {e}")))?;
                    let _shared = keys
                        .derive_shared(&vc, self.cfg.network)
                        .map_err(|e| Error::Protocol(format!("derive shared: {e}")))?;
                    rec.secrets.v_a = Some(*msg.view_share);
                }
                (ROUND_COORDINATION, kind::XMR_LOCK) if rec.xmr_lock_tx.is_none() => {
                    let b: XmrLockBody = serde_json::from_str(&m.body)
                        .map_err(|e| Error::Protocol(format!("xmr_lock json: {e}")))?;
                    rec.xmr_lock_tx = Some(parse_hex32(&b.tx_hash, "tx_hash")?);
                }
                _ => {}
            }
        }
        if changed {
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }
        Ok(())
    }

    fn step_swap(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        if !rec.posted_r1 {
            let keys = Self::party_keys(rec)?;
            let a = keys.announce();
            let body = AnnounceBody {
                spend_pub: hex::encode(a.spend_pub),
                view_pub: hex::encode(a.view_pub),
                commitment: None,
            };
            self.post_msg(
                rec,
                ROUND_ANNOUNCE,
                kind::ANNOUNCE,
                serde_json::to_string(&body).expect("json"),
                now,
            )?;
            rec.posted_r1 = true;
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }

        // Pull board messages when the room may still be relevant (ignore 404 after room expires post-escrow).
        if matches!(
            rec.phase,
            SwapPhase::Handshake | SwapPhase::InitPending | SwapPhase::EscrowFunded
        ) {
            let _ = self.pull_messages(rec, now);
        }

        match rec.phase {
            SwapPhase::Handshake => self.step_handshake(rec, now),
            SwapPhase::InitPending => self.step_init_pending(rec, now),
            SwapPhase::EscrowFunded => self.step_escrow_funded(rec, now),
            SwapPhase::ClaimCosigned => self.step_claim_cosigned(rec, now),
            SwapPhase::ClaimedPendingSweep => self.step_claimed_pending_sweep(rec, now),
            SwapPhase::Closed | SwapPhase::Refunded | SwapPhase::Slashed => Ok(()),
        }
    }

    fn step_handshake(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let keys = Self::party_keys(rec)?;
        if let (Some(ann), false) = (rec.taker_ann, rec.posted_r2) {
            let ctx = self.swap_ctx(rec)?;
            let msg = keys
                .handshake_msg(&ctx, &ann.spend_pub, &mut OsRng)
                .map_err(|e| Error::Protocol(e.to_string()))?;
            self.post_msg(
                rec,
                ROUND_HANDSHAKE,
                kind::HANDSHAKE,
                serde_json::to_string(&HandshakeBody::from_msg(&msg)).expect("json"),
                now,
            )?;
            rec.posted_r2 = true;
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }
        if rec.secrets.v_a.is_none() || !rec.posted_r2 {
            rec.last_note = "waiting for taker handshake".into();
            return Ok(());
        }

        let ann = rec.taker_ann.expect("taker announcement present");
        let alice = Address::new_from_array(parse_pubkey(&rec.room.alice_sol_pubkey)?);
        let slot = self.chain.slot()?;
        let lock_phase = u64::from(rec.terms.required_xmr_confs)
            .checked_mul(self.cfg.slots_per_conf)
            .and_then(|v| v.checked_add(self.cfg.lock_phase_margin_slots))
            .ok_or_else(|| Error::Protocol("lock phase overflow".into()))?;
        let t1c = slot
            .checked_add(lock_phase)
            .ok_or_else(|| Error::Protocol("t1c overflow".into()))?;
        let t1_window = rec.terms.t1_window_slots.max(CLAIM_WINDOW_MIN);
        let t2_window = rec.terms.t2_window_slots.max(SLASH_GAP_MIN);
        let t1r = t1c
            .checked_add(t1_window)
            .ok_or_else(|| Error::Protocol("t1r overflow".into()))?;
        let t2 = t1r
            .checked_add(t2_window)
            .ok_or_else(|| Error::Protocol("t2 overflow".into()))?;

        // Explicit timeout safety margin verification before locking SOL.
        let min_t1c = slot
            + u64::from(rec.terms.required_xmr_confs) * self.cfg.slots_per_conf
            + self.cfg.min_lock_margin_slots;
        if t1c < min_t1c || t1r.saturating_sub(t1c) < CLAIM_WINDOW_MIN || t2.saturating_sub(t1r) < SLASH_GAP_MIN {
            return Err(Error::Protocol("timelock safety margin check failed".into()));
        }

        rec.init_args = Some(InitArgs {
            swap_id: rec.swap_id,
            alice,
            s_a: ann.spend_pub,
            s_b: keys.spend_pub(),
            amount: rec.room.sol_lamports,
            t1c,
            t1r,
            t2,
        });
        rec.phase = SwapPhase::InitPending;
        rec.last_note = "init_args sealed to SQLite before broadcast".into();
        rec.updated_at = now;
        // CRITICAL: durable SQLite commit BEFORE broadcasting init_escrow!
        self.store.save_swap(rec)?;
        self.step_init_pending(rec, now)
    }

    fn step_init_pending(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let init = rec
            .init_args
            .ok_or_else(|| Error::Protocol("InitPending without init_args".into()))?;
        let pda = Self::escrow_addr(rec)?;

        // Crash-safe idempotency: check on-chain PDA FIRST before ever sending init_escrow.
        if let Some(e) = self.read_escrow(&pda)? {
            if e.s_a_point != init.s_a
                || e.s_b_point != init.s_b
                || e.amount != init.amount
                || e.t1c != init.t1c
                || e.t1r != init.t1r
                || e.t2 != init.t2
            {
                return Err(Error::Protocol(
                    "on-chain escrow parameters differ from journaled init_args".into(),
                ));
            }
            let body = EscrowInitBody {
                escrow_pda: pda.to_string(),
                init_tx_sig: rec
                    .init_tx_sig
                    .clone()
                    .unwrap_or_else(|| b58(&[1u8; 64])),
                amount_lamports: init.amount,
                t1_cancel_start: init.t1c,
                t1_claim_reveal_end: init.t1r,
                t2_slash_start: init.t2,
            };
            // Best-effort post in case we crashed after posting escrow_init but before saving EscrowFunded.
            let _ = self.post_msg(
                rec,
                ROUND_COORDINATION,
                kind::ESCROW_INIT,
                serde_json::to_string(&body).expect("json"),
                now,
            );
            rec.phase = SwapPhase::EscrowFunded;
            rec.last_note = "escrow confirmed on-chain".into();
            rec.updated_at = now;
            self.store.save_swap(rec)?;
            return Ok(());
        }

        // PDA not on-chain yet. If we have not broadcast init_escrow yet, check balance reserve & broadcast once.
        if rec.init_tx_sig.is_none() {
            let bal = self.chain.balance(&self.wallets.sol_pubkey())?;
            let needed = init
                .amount
                .saturating_add(self.cfg.risk.min_sol_reserve_lamports)
                .saturating_add(self.cfg.risk.escrow_overhead_lamports);
            if bal < needed {
                return Err(Error::Chain(format!(
                    "refusing init_escrow: balance {bal} < needed {needed}"
                )));
            }
            let ix = escrow::init_ix(&self.cfg.program_id, &self.wallets.sol_pubkey(), &init);
            let sig = self.send_sol_ix(ix)?;
            rec.init_tx_sig = Some(sig);
            rec.last_note = "init_escrow broadcast".into();
            rec.updated_at = now;
            self.store.save_swap(rec)?;

            // Immediately re-check on-chain (handles instant-confirm localnet / LiteSVM cleanly).
            if self.read_escrow(&pda)?.is_some() {
                return self.step_init_pending(rec, now);
            }
        } else {
            rec.last_note = "waiting for init_escrow confirmation".into();
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }
        Ok(())
    }

    fn step_escrow_funded(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let init = rec
            .init_args
            .ok_or_else(|| Error::Protocol("EscrowFunded without init_args".into()))?;
        let slot = self.chain.slot()?;
        if slot >= init.t1c {
            return self.settle_escrow(rec, now);
        }
        if let Some(reason) = &rec.lock_rejected {
            rec.last_note = format!("XMR lock rejected ({reason}); awaiting t1c refund");
            rec.updated_at = now;
            self.store.save_swap(rec)?;
            return Ok(());
        }
        let Some(tx_hash) = rec.xmr_lock_tx else {
            rec.last_note = "waiting for taker xmr_lock".into();
            return Ok(());
        };
        let shared = self
            .shared_swap(rec)?
            .ok_or_else(|| Error::Protocol("missing shared swap keys".into()))?;

        match verify_xmr_lock_full(
            &self.node,
            self.cfg.network,
            &tx_hash,
            &shared,
            rec.room.xmr_piconeros,
            u64::from(rec.terms.required_xmr_confs),
        ) {
            Err(e) => {
                rec.lock_rejected = Some(e.to_string());
                rec.last_note = format!("XMR lock rejected: {e}");
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Err(e)
            }
            Ok(LockVerifyStatus::Pending { reason, .. }) => {
                rec.last_note = format!("XMR lock pending: {reason}");
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
            Ok(LockVerifyStatus::Final { scanned, global_index, .. }) => {
                if slot.saturating_add(self.cfg.cosign_margin_slots) >= init.t1c {
                    rec.last_note = "too close to t1c to co-sign lock_claim; will refund".into();
                    rec.updated_at = now;
                    self.store.save_swap(rec)?;
                    return Ok(());
                }
                rec.lock_output = Some(StoredLockOutput {
                    tx_pubkey: scanned.output.tx_pubkey,
                    index: scanned.output.index,
                    one_time_key: scanned.output.one_time_key,
                    amount_xor: scanned.output.amount_xor,
                    commitment: scanned.output.commitment,
                    height: scanned.output.height,
                    view_tag: scanned.output.view_tag,
                    amount_piconeros: scanned.amount,
                    global_index,
                });
                self.post_partial_lock_claim(rec, slot, now)?;
                rec.phase = SwapPhase::ClaimCosigned;
                rec.last_note = "XMR lock verified (>= required confs + get_outs); co-signed lock_claim".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
        }
    }

    fn post_partial_lock_claim(&self, rec: &mut SwapRecord, slot: u64, now: u64) -> Result<(), Error> {
        let init = rec
            .init_args
            .ok_or_else(|| Error::Protocol("missing init_args".into()))?;
        let pda = Self::escrow_addr(rec)?;
        let bh = self.chain.latest_blockhash()?;
        let tx = escrow::partial_lock_claim_tx(
            &self.cfg.program_id,
            &init.alice,
            &pda,
            &self.wallets.sol_keypair,
            bh,
        );
        let raw = bincode::serialize(&tx).map_err(|e| Error::Protocol(e.to_string()))?;
        let body = LockClaimPartialBody {
            tx_base64: base64::engine::general_purpose::STANDARD.encode(raw),
        };
        self.post_msg(
            rec,
            ROUND_COORDINATION,
            kind::LOCK_CLAIM_PARTIAL,
            serde_json::to_string(&body).expect("json"),
            now,
        )?;
        rec.cosigned_at_slot = slot;
        Ok(())
    }

    fn step_claim_cosigned(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let init = rec
            .init_args
            .ok_or_else(|| Error::Protocol("ClaimCosigned without init_args".into()))?;
        let pda = Self::escrow_addr(rec)?;
        let slot = self.chain.slot()?;
        let Some(e) = self.read_escrow(&pda)? else {
            return Err(Error::Protocol("escrow vanished unexpectedly".into()));
        };
        if e.state == state::OPEN
            && slot < init.t1c
            && slot >= rec.cosigned_at_slot.saturating_add(self.cfg.resign_after_slots)
        {
            if slot.saturating_add(self.cfg.cosign_margin_slots) < init.t1c {
                self.post_partial_lock_claim(rec, slot, now)?;
                rec.updated_at = now;
                self.store.save_swap(rec)?;
            }
            return Ok(());
        }
        self.settle_escrow(rec, now)
    }

    fn settle_escrow(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let init = rec
            .init_args
            .ok_or_else(|| Error::Protocol("settle without init_args".into()))?;
        let pda = Self::escrow_addr(rec)?;
        let slot = self.chain.slot()?;
        let me = self.wallets.sol_pubkey();
        let Some(e) = self.read_escrow(&pda)? else {
            return Err(Error::Protocol("escrow account not found on-chain".into()));
        };

        match e.state {
            state::CLAIMED => {
                // Verify revealed s_a and reconstruct shared spend key x = s_a + s_b BEFORE closing escrow!
                let s_a = Zeroizing::new(
                    canonical_nonzero(&e.revealed_secret)
                        .ok_or_else(|| Error::Protocol("on-chain revealed_secret is non-canonical".into()))?,
                );
                let keys = Self::party_keys(rec)?;
                let shared = self
                    .shared_swap(rec)?
                    .ok_or_else(|| Error::Protocol("missing shared swap keys".into()))?;
                let x = reconstruct_spend_key(&s_a, &keys.spend_share(), &shared.p_swap)
                    .map_err(|err| Error::Protocol(format!("spend key reconstruction: {err}")))?;
                let lock = rec
                    .lock_output
                    .as_ref()
                    .ok_or_else(|| Error::Protocol("claimed without verified lock output".into()))?;
                let scanned = scan_output(&shared.v_swap, &shared.p_swap, &lock.to_tx_output())
                    .map_err(|err| Error::Protocol(format!("rescan lock: {err}")))?;
                let _x_out = scanned
                    .one_time_spend_key(&x)
                    .map_err(|err| Error::Protocol(format!("one-time key derivation: {err}")))?;

                // Persist encrypted s_a to SQLite FIRST so closing the PDA can never lose it.
                rec.secrets.s_a = Some(s_a.to_bytes());
                rec.phase = SwapPhase::ClaimedPendingSweep;
                rec.last_note = "taker claimed SOL; s_a sealed to SQLite; closing escrow + sweeping XMR".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                self.step_claimed_pending_sweep(rec, now)
            }
            state::OPEN if slot >= init.t1c && slot < init.t2 => {
                self.send_sol_ix(escrow::op_ix(&self.cfg.program_id, tag::LOCK_CANCEL, &me, &pda, None))?;
                rec.last_note = "timeout refund: lock_cancel sent".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
            state::CLAIM_LOCKED if slot >= init.t1r => {
                self.send_sol_ix(escrow::op_ix(
                    &self.cfg.program_id,
                    tag::EXPIRE_CLAIM_LOCK,
                    &me,
                    &pda,
                    None,
                ))?;
                rec.last_note = "timeout refund: expire_claim_lock sent".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
            state::CANCEL_LOCKED if slot < init.t2 => {
                let s_b = rec.secrets.s_b;
                self.send_sol_ix(escrow::op_ix(
                    &self.cfg.program_id,
                    tag::EXECUTE_REFUND,
                    &me,
                    &pda,
                    Some(&s_b),
                ))?;
                rec.last_note = "timeout refund: execute_refund sent".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
            state::REFUNDED => {
                rec.phase = SwapPhase::Refunded;
                rec.last_note = "escrow refunded to solver".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
            state::SLASHED => {
                rec.phase = SwapPhase::Slashed;
                rec.last_note = "escrow slashed after t2".into();
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
            other => {
                rec.last_note = format!("waiting on escrow state {other} at slot {slot}");
                rec.updated_at = now;
                self.store.save_swap(rec)?;
                Ok(())
            }
        }
    }

    fn step_claimed_pending_sweep(&mut self, rec: &mut SwapRecord, now: u64) -> Result<(), Error> {
        let pda = Self::escrow_addr(rec)?;
        let me = self.wallets.sol_pubkey();

        // 1. Reclaim Solana escrow rent if PDA is still open.
        if !rec.escrow_closed {
            if self.read_escrow(&pda)?.is_some() {
                let sig = self.send_sol_ix(escrow::op_ix(
                    &self.cfg.program_id,
                    tag::CLOSE_ESCROW,
                    &me,
                    &pda,
                    None,
                ))?;
                let _ = self.post_msg(
                    rec,
                    ROUND_COORDINATION,
                    kind::CLOSE_NOTICE,
                    serde_json::to_string(&TxNoticeBody { tx_sig: sig }).expect("json"),
                    now,
                );
            }
            rec.escrow_closed = true;
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }

        // 2. Claim/sweep XMR on-chain via monero-oxide to the solver's dedicated isolated XMR wallet.
        if !rec.xmr_swept {
            let s_a_bytes = rec
                .secrets
                .s_a
                .ok_or_else(|| Error::Protocol("ClaimedPendingSweep missing s_a".into()))?;
            let s_a = Zeroizing::new(
                canonical_nonzero(&s_a_bytes)
                    .ok_or_else(|| Error::Protocol("stored s_a non-canonical".into()))?,
            );
            let keys = Self::party_keys(rec)?;
            let shared = self
                .shared_swap(rec)?
                .ok_or_else(|| Error::Protocol("missing shared swap".into()))?;
            let x = reconstruct_spend_key(&s_a, &keys.spend_share(), &shared.p_swap)
                .map_err(|e| Error::Protocol(format!("reconstruct spend key: {e}")))?;
            let lock = rec
                .lock_output
                .as_ref()
                .ok_or_else(|| Error::Protocol("missing stored lock output".into()))?;

            let solver_xmr_keys = self.wallets.xmr_wallet.keys();
            let outcome = sweep_claimed_xmr(
                &self.node,
                self.cfg.network,
                &x,
                &shared.v_swap,
                lock,
                &solver_xmr_keys,
                self.cfg.mode == RunMode::DryRun,
            )?;

            match outcome {
                SweepOutcome::Broadcast { tx_hash, fee, received_piconeros } => {
                    rec.xmr_sweep_tx = Some(tx_hash.clone());
                    rec.xmr_swept = true;
                    rec.last_note = format!(
                        "XMR swept via monero-oxide tx={tx_hash} received={received_piconeros} fee={fee}"
                    );
                }
                SweepOutcome::AlreadySpentOnChain => {
                    rec.xmr_swept = true;
                    rec.last_note = "XMR lock output already spent on-chain (crash-recovered)".into();
                }
                SweepOutcome::PendingInMempool => {
                    rec.last_note = "XMR sweep tx pending in mempool".into();
                }
            }
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }

        if rec.escrow_closed && rec.xmr_swept {
            rec.phase = SwapPhase::Closed;
            rec.updated_at = now;
            self.store.save_swap(rec)?;
        }
        Ok(())
    }
}
