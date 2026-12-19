//! Core board logic (synchronous; the HTTP layer runs it on blocking threads).
//!
//! Every method takes `now` (unix seconds) explicitly so behaviour is deterministic in
//! tests. The SQLite connection is behind a mutex that is never held across an RPC call.

use std::sync::{Arc, Mutex};

use curve25519_dalek::edwards::CompressedEdwardsY;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use solana_address::Address;
use xmr_core::pok::{Role, SwapContext};
use xmr_core::scalar::decode_prime_order_point;
use xmr_core::swap::{verify_counterparty, Announcement};

use crate::rpc::SolanaRpc;
use crate::secrets::{self, Protected, SecretError};
use crate::txcheck::{check_partial_lock_claim, escrow_pda};
use crate::wire::*;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BoardError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    BadSignature(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    WrongRound(String),
    #[error("{0}")]
    SecretRejected(String),
    #[error("{0}")]
    Underfunded(String),
    #[error("rate limited: {0}")]
    RateLimited(String),
    #[error("upstream rpc: {0}")]
    Upstream(String),
    #[error("internal: {0}")]
    Internal(String),
}

impl BoardError {
    pub fn code(&self) -> &'static str {
        match self {
            BoardError::BadRequest(_) => "bad_request",
            BoardError::BadSignature(_) => "bad_signature",
            BoardError::Forbidden(_) => "forbidden",
            BoardError::NotFound => "not_found",
            BoardError::Conflict(_) => "conflict",
            BoardError::WrongRound(_) => "wrong_round",
            BoardError::SecretRejected(_) => "secret_rejected",
            BoardError::Underfunded(_) => "underfunded",
            BoardError::RateLimited(_) => "rate_limited",
            BoardError::Upstream(_) => "upstream",
            BoardError::Internal(_) => "internal",
        }
    }
}

impl From<rusqlite::Error> for BoardError {
    fn from(e: rusqlite::Error) -> Self {
        BoardError::Internal(e.to_string())
    }
}
impl From<WireError> for BoardError {
    fn from(e: WireError) -> Self {
        BoardError::BadRequest(e.to_string())
    }
}
impl From<SecretError> for BoardError {
    fn from(e: SecretError) -> Self {
        BoardError::SecretRejected(e.to_string())
    }
}

pub type BResult<T> = Result<T, BoardError>;

fn bad(s: impl Into<String>) -> BoardError {
    BoardError::BadRequest(s.into())
}

#[derive(Debug, Clone)]
pub struct RateLimits {
    pub ip_writes_per_min: u64,
    pub ip_reads_per_min: u64,
    pub maker_offers_per_min: u64,
    pub taker_takes_per_min: u64,
    pub party_msgs_per_min: u64,
}

impl Default for RateLimits {
    fn default() -> Self {
        RateLimits {
            ip_writes_per_min: 120,
            ip_reads_per_min: 2_400,
            maker_offers_per_min: 10,
            taker_takes_per_min: 10,
            party_msgs_per_min: 120,
        }
    }
}

#[derive(Debug, Clone)]
pub struct BoardConfig {
    pub program_id: Address,
    /// Accepted clock skew for signed timestamps (cancel / take / messages / reads).
    pub freshness_secs: u64,
    /// A room must reach `escrow_init` within this time or it is deleted.
    pub room_handshake_ttl_secs: u64,
    /// Offers' maker balances are re-checked when older than this.
    pub balance_recheck_secs: u64,
    pub max_offers_per_maker: u64,
    pub max_open_rooms_per_taker: u64,
    pub max_body_bytes: usize,
    pub max_messages_per_room: u64,
    /// Cached slot is refreshed when older than this.
    pub slot_cache_secs: u64,
    pub limits: RateLimits,
}

impl BoardConfig {
    pub fn new(program_id: Address) -> Self {
        BoardConfig {
            program_id,
            freshness_secs: 120,
            room_handshake_ttl_secs: 3_600,
            balance_recheck_secs: 60,
            max_offers_per_maker: 20,
            max_open_rooms_per_taker: 5,
            max_body_bytes: 16 * 1024,
            max_messages_per_room: 64,
            slot_cache_secs: 5,
            limits: RateLimits::default(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PruneStats {
    pub expired_offers: usize,
    pub underfunded_offers: usize,
    pub expired_rooms: usize,
}

pub struct Board {
    db: Mutex<Connection>,
    rpc: Arc<dyn SolanaRpc>,
    pub cfg: BoardConfig,
    slot_cache: Mutex<Option<(u64, u64)>>, // (slot, fetched_at)
}

const I64_MAX: u64 = i64::MAX as u64;

/// Party in a room.
#[derive(Debug, Clone)]
struct Room {
    swap_id: [u8; 32],
    offer_id: String,
    side: Side,
    maker: String,
    taker: String,
    alice: String,
    bob: String,
    sol_lamports: u64,
    xmr_piconeros: u64,
    confs: u32,
    t1_window: u64,
    t2_window: u64,
    created_at: u64,
    expires_at: u64,
    status: String,
    escrow_pda: Option<String>,
    t2_slash_start: Option<u64>,
}

impl Room {
    fn view(&self) -> RoomView {
        RoomView {
            swap_id: hex::encode(self.swap_id),
            offer_id: self.offer_id.clone(),
            side: self.side,
            maker_sol_pubkey: self.maker.clone(),
            taker_sol_pubkey: self.taker.clone(),
            alice_sol_pubkey: self.alice.clone(),
            bob_sol_pubkey: self.bob.clone(),
            sol_lamports: self.sol_lamports,
            xmr_piconeros: self.xmr_piconeros,
            required_xmr_confs: self.confs,
            t1_window_slots: self.t1_window,
            t2_window_slots: self.t2_window,
            created_at_unix: self.created_at,
            expires_at_unix: self.expires_at,
            status: self.status.clone(),
            escrow_pda: self.escrow_pda.clone(),
            t2_slash_start: self.t2_slash_start,
        }
    }

    fn role_of(&self, who: &str) -> Option<Role> {
        if who == self.alice {
            Some(Role::Alice)
        } else if who == self.bob {
            Some(Role::Bob)
        } else {
            None
        }
    }

    fn ctx(&self) -> BResult<SwapContext> {
        Ok(SwapContext {
            swap_id: self.swap_id,
            alice_sol_pubkey: parse_pubkey(&self.alice)?,
            bob_sol_pubkey: parse_pubkey(&self.bob)?,
        })
    }

    fn expired(&self, now: u64, slot: Option<u64>) -> bool {
        match self.t2_slash_start {
            Some(t2) => slot.is_some_and(|s| s >= t2),
            None => now >= self.expires_at,
        }
    }
}

const ROOM_COLS: &str = "swap_id, offer_id, side, maker, taker, alice, bob, sol_lamports, xmr_piconeros, confs, \
                         t1_window, t2_window, created_at, expires_at, status, escrow_pda, t2_slash_start";

fn room_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, Room)> {
    let sid: String = r.get(0)?;
    let side: String = r.get(2)?;
    Ok((
        sid.clone(),
        Room {
            swap_id: parse_hex32(&sid, "swap_id").unwrap_or([0; 32]),
            offer_id: r.get(1)?,
            side: Side::parse(&side).unwrap_or(Side::XmrToSol),
            maker: r.get(3)?,
            taker: r.get(4)?,
            alice: r.get(5)?,
            bob: r.get(6)?,
            sol_lamports: r.get::<_, i64>(7)? as u64,
            xmr_piconeros: r.get::<_, i64>(8)? as u64,
            confs: r.get::<_, i64>(9)? as u32,
            t1_window: r.get::<_, i64>(10)? as u64,
            t2_window: r.get::<_, i64>(11)? as u64,
            created_at: r.get::<_, i64>(12)? as u64,
            expires_at: r.get::<_, i64>(13)? as u64,
            status: r.get(14)?,
            escrow_pda: r.get(15)?,
            t2_slash_start: r.get::<_, Option<i64>>(16)?.map(|v| v as u64),
        },
    ))
}

const OFFER_COLS: &str = "offer_id, maker, side, min_sol, max_sol, rate, confs, t1_window, t2_window, expires_at, signature, created_at";

fn offer_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OfferView> {
    let side: String = r.get(2)?;
    Ok(OfferView {
        offer: Offer {
            offer_id: r.get(0)?,
            maker_sol_pubkey: r.get(1)?,
            side: Side::parse(&side).unwrap_or(Side::XmrToSol),
            min_sol_lamports: r.get::<_, i64>(3)? as u64,
            max_sol_lamports: r.get::<_, i64>(4)? as u64,
            rate_piconeros_per_sol: r.get::<_, i64>(5)? as u64,
            required_xmr_confs: r.get::<_, i64>(6)? as u32,
            t1_window_slots: r.get::<_, i64>(7)? as u64,
            t2_window_slots: r.get::<_, i64>(8)? as u64,
            expires_at_unix: r.get::<_, i64>(9)? as u64,
            signature: r.get(10)?,
        },
        created_at_unix: r.get::<_, i64>(11)? as u64,
    })
}

/// Stored message (as relayed).
#[derive(Debug, Clone)]
struct StoredMsg {
    sender: String,
    round: u8,
    kind: String,
    body: String,
}

fn rate_hit(conn: &Connection, bucket: &str, limit: u64, window: u64, now: u64) -> BResult<()> {
    let row: Option<(i64, i64)> = conn
        .query_row("SELECT window_start, count FROM rate_limits WHERE bucket = ?1", [bucket], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    match row {
        Some((start, count)) if (start as u64) + window > now => {
            if count as u64 >= limit {
                return Err(BoardError::RateLimited(bucket.split(':').next().unwrap_or("limit").to_string()));
            }
            conn.execute("UPDATE rate_limits SET count = count + 1 WHERE bucket = ?1", [bucket])?;
        }
        _ => {
            conn.execute(
                "INSERT INTO rate_limits (bucket, window_start, count) VALUES (?1, ?2, 1)
                 ON CONFLICT(bucket) DO UPDATE SET window_start = excluded.window_start, count = 1",
                params![bucket, now as i64],
            )?;
        }
    }
    Ok(())
}

impl Board {
    pub fn new(conn: Connection, rpc: Arc<dyn SolanaRpc>, cfg: BoardConfig) -> BResult<Self> {
        crate::db::migrate(&conn)?;
        Ok(Board { db: Mutex::new(conn), rpc, cfg, slot_cache: Mutex::new(None) })
    }

    pub fn open_memory(rpc: Arc<dyn SolanaRpc>, cfg: BoardConfig) -> BResult<Self> {
        Self::new(crate::db::open(":memory:")?, rpc, cfg)
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run a closure against the connection (audits / tests).
    pub fn with_conn<R>(&self, f: impl FnOnce(&Connection) -> R) -> R {
        f(&self.conn())
    }

    fn fresh(&self, ts: u64, now: u64) -> BResult<()> {
        if ts.abs_diff(now) > self.cfg.freshness_secs {
            return Err(BoardError::BadSignature(format!(
                "timestamp outside the ±{}s freshness window",
                self.cfg.freshness_secs
            )));
        }
        Ok(())
    }

    /// Rate-limit a client IP (`write` or `read` class).
    pub fn limit_ip(&self, ip: &str, write: bool, now: u64) -> BResult<()> {
        let (class, lim) =
            if write { ("ipw", self.cfg.limits.ip_writes_per_min) } else { ("ipr", self.cfg.limits.ip_reads_per_min) };
        rate_hit(&self.conn(), &format!("{class}:{ip}"), lim, 60, now)
    }

    fn slot(&self, now: u64) -> Option<u64> {
        let mut c = self.slot_cache.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((s, at)) = *c {
            if now < at + self.cfg.slot_cache_secs {
                return Some(s);
            }
        }
        match self.rpc.get_slot() {
            Ok(s) => {
                *c = Some((s, now));
                Some(s)
            }
            Err(_) => c.map(|(s, _)| s),
        }
    }

    fn balance(&self, who: &[u8; 32]) -> BResult<u64> {
        self.rpc.get_balance(who).map_err(BoardError::Upstream)
    }

    fn required_balance(t: &OfferTerms) -> u64 {
        match t.side {
            Side::XmrToSol => t.max_sol_lamports,
            Side::SolToXmr => SOL_TO_XMR_MIN_MAKER_BALANCE,
        }
    }

    // ------------------------------------------------------------- offers

    pub fn validate_terms(t: &OfferTerms, now: u64) -> BResult<()> {
        if t.min_sol_lamports == 0 || t.min_sol_lamports > t.max_sol_lamports {
            return Err(bad("require 0 < min_sol_lamports <= max_sol_lamports"));
        }
        for (v, name) in [
            (t.max_sol_lamports, "max_sol_lamports"),
            (t.rate_piconeros_per_sol, "rate_piconeros_per_sol"),
            (t.t1_window_slots, "t1_window_slots"),
            (t.t2_window_slots, "t2_window_slots"),
            (t.expires_at_unix, "expires_at_unix"),
        ] {
            if v > I64_MAX {
                return Err(bad(format!("{name} out of range")));
            }
        }
        if t.rate_piconeros_per_sol == 0 {
            return Err(bad("rate_piconeros_per_sol must be > 0"));
        }
        if t.xmr_for(t.min_sol_lamports).is_none_or(|x| x == 0) || t.xmr_for(t.max_sol_lamports).is_none_or(|x| x > I64_MAX) {
            return Err(bad("rate yields an XMR amount out of range"));
        }
        if !(1..=10).contains(&t.required_xmr_confs) {
            return Err(bad("required_xmr_confs must be in 1..=10"));
        }
        if t.t1_window_slots < CLAIM_WINDOW_MIN {
            return Err(bad(format!("t1_window_slots must be >= {CLAIM_WINDOW_MIN}")));
        }
        if t.t2_window_slots < SLASH_GAP_MIN {
            return Err(bad(format!("t2_window_slots must be >= {SLASH_GAP_MIN}")));
        }
        if t.expires_at_unix <= now {
            return Err(bad("expires_at_unix must be in the future"));
        }
        if t.expires_at_unix > now + MAX_OFFER_LIFETIME_SECS {
            return Err(bad("expires_at_unix must be at most 7 days ahead"));
        }
        Ok(())
    }

    pub fn post_offer(&self, offer: &Offer, now: u64) -> BResult<OfferView> {
        let t = offer.terms()?;
        let sig = parse_sig(&offer.signature)?;
        if !verify_sig(&t.maker, &t.signing_bytes(), &sig) {
            return Err(BoardError::BadSignature("offer signature does not verify for maker_sol_pubkey".into()));
        }
        Self::validate_terms(&t, now)?;
        {
            let c = self.conn();
            rate_hit(&c, &format!("maker:{}", offer.maker_sol_pubkey), self.cfg.limits.maker_offers_per_min, 60, now)?;
            let exists: Option<String> =
                c.query_row("SELECT maker FROM offers WHERE offer_id = ?1", [&offer.offer_id], |r| r.get(0)).optional()?;
            if exists.is_some() {
                return Err(BoardError::Conflict("offer_id already exists".into()));
            }
            let n: i64 = c.query_row(
                "SELECT COUNT(*) FROM offers WHERE maker = ?1 AND expires_at > ?2",
                params![offer.maker_sol_pubkey, now as i64],
                |r| r.get(0),
            )?;
            if n as u64 >= self.cfg.max_offers_per_maker {
                return Err(BoardError::RateLimited(format!(
                    "maker already has {} active offers",
                    self.cfg.max_offers_per_maker
                )));
            }
        }
        let need = Self::required_balance(&t);
        let have = self.balance(&t.maker)?;
        if have < need {
            return Err(BoardError::Underfunded(format!(
                "maker balance {have} lamports < required {need} ({})",
                match t.side {
                    Side::XmrToSol => "XMR_TO_SOL makers must hold max_sol_lamports",
                    Side::SolToXmr => "SOL_TO_XMR makers must hold 0.25 SOL",
                }
            )));
        }
        let c = self.conn();
        c.execute(
            &format!("INSERT INTO offers ({OFFER_COLS}, balance_checked_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?12)"),
            params![
                offer.offer_id,
                offer.maker_sol_pubkey,
                t.side.as_str(),
                t.min_sol_lamports as i64,
                t.max_sol_lamports as i64,
                t.rate_piconeros_per_sol as i64,
                t.required_xmr_confs as i64,
                t.t1_window_slots as i64,
                t.t2_window_slots as i64,
                t.expires_at_unix as i64,
                offer.signature,
                now as i64,
            ],
        )?;
        Ok(OfferView { offer: offer.clone(), created_at_unix: now })
    }

    fn load_offer(c: &Connection, id: &str) -> BResult<Option<OfferView>> {
        Ok(c.query_row(&format!("SELECT {OFFER_COLS} FROM offers WHERE offer_id = ?1"), [id], offer_from_row).optional()?)
    }

    /// Re-checks maker balances older than `balance_recheck_secs`; deletes underfunded offers.
    /// RPC failures leave offers in place (fail-open on availability, never on funds seen).
    pub fn recheck_balances(&self, now: u64) -> BResult<usize> {
        let stale: Vec<OfferView> = {
            let c = self.conn();
            let mut st = c.prepare(&format!(
                "SELECT {OFFER_COLS} FROM offers WHERE balance_checked_at + ?1 <= ?2 AND expires_at > ?2"
            ))?;
            let rows = st.query_map(params![self.cfg.balance_recheck_secs as i64, now as i64], offer_from_row)?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut removed = 0;
        for ov in stale {
            let Ok(t) = ov.offer.terms() else { continue };
            let Ok(have) = self.rpc.get_balance(&t.maker) else { continue };
            let c = self.conn();
            if have < Self::required_balance(&t) {
                removed += c.execute("DELETE FROM offers WHERE offer_id = ?1", [&ov.offer.offer_id])?;
            } else {
                c.execute("UPDATE offers SET balance_checked_at = ?1 WHERE offer_id = ?2", params![now as i64, ov.offer.offer_id])?;
            }
        }
        Ok(removed)
    }

    fn prune_expired_offers(&self, now: u64) -> BResult<usize> {
        Ok(self.conn().execute("DELETE FROM offers WHERE expires_at <= ?1", [now as i64])?)
    }

    pub fn list_offers(&self, side: Option<Side>, now: u64) -> BResult<Vec<OfferView>> {
        self.prune_expired_offers(now)?;
        self.recheck_balances(now)?;
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {OFFER_COLS} FROM offers WHERE expires_at > ?1 AND (?2 IS NULL OR side = ?2) ORDER BY created_at DESC LIMIT 500"
        ))?;
        let rows = st.query_map(params![now as i64, side.map(Side::as_str)], offer_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_offer(&self, id: &str, now: u64) -> BResult<OfferView> {
        self.prune_expired_offers(now)?;
        self.recheck_balances(now)?;
        Self::load_offer(&self.conn(), id)?.ok_or(BoardError::NotFound)
    }

    pub fn cancel_offer(&self, id: &str, req: &CancelRequest, now: u64) -> BResult<()> {
        let oid = parse_offer_id(id)?;
        let c = self.conn();
        let ov = Self::load_offer(&c, id)?.ok_or(BoardError::NotFound)?;
        self.fresh(req.timestamp, now)?;
        let maker = parse_pubkey(&ov.offer.maker_sol_pubkey)?;
        let sig = parse_sig(&req.signature)?;
        if !verify_sig(&maker, &cancel_signing_bytes(&oid, req.timestamp), &sig) {
            return Err(BoardError::BadSignature("cancel signature does not verify for the offer's maker".into()));
        }
        c.execute("DELETE FROM offers WHERE offer_id = ?1", [id])?;
        Ok(())
    }

    // ------------------------------------------------------------- rooms

    pub fn take_offer(&self, req: &TakeRequest, now: u64) -> BResult<RoomView> {
        let swap_id = parse_hex32(&req.swap_id, "swap_id")?;
        let oid = parse_offer_id(&req.offer_id)?;
        let taker = parse_pubkey(&req.taker_sol_pubkey)?;
        let sig = parse_sig(&req.signature)?;
        self.fresh(req.timestamp, now)?;
        if !verify_sig(&taker, &take_signing_bytes(&swap_id, &oid, &taker, req.sol_lamports, req.timestamp), &sig) {
            return Err(BoardError::BadSignature("take signature does not verify for taker_sol_pubkey".into()));
        }
        let ov = self.get_offer(&req.offer_id, now)?;
        let t = ov.offer.terms()?;
        if taker == t.maker {
            return Err(bad("maker cannot take its own offer"));
        }
        if req.sol_lamports < t.min_sol_lamports || req.sol_lamports > t.max_sol_lamports {
            return Err(bad("sol_lamports outside the offer's [min, max]"));
        }
        let xmr = t.xmr_for(req.sol_lamports).filter(|&x| x > 0).ok_or_else(|| bad("XMR amount out of range"))?;
        {
            let c = self.conn();
            rate_hit(&c, &format!("taker:{}", req.taker_sol_pubkey), self.cfg.limits.taker_takes_per_min, 60, now)?;
            let used: Option<i64> =
                c.query_row("SELECT used_at FROM used_swap_ids WHERE swap_id = ?1", [&req.swap_id], |r| r.get(0)).optional()?;
            if used.is_some() {
                return Err(BoardError::Conflict("swap_id already used (swap ids are never reusable)".into()));
            }
            let open: i64 = c.query_row(
                "SELECT COUNT(*) FROM rooms WHERE taker = ?1 AND t2_slash_start IS NULL AND expires_at > ?2",
                params![req.taker_sol_pubkey, now as i64],
                |r| r.get(0),
            )?;
            if open as u64 >= self.cfg.max_open_rooms_per_taker {
                return Err(BoardError::RateLimited("too many open handshakes for this taker".into()));
            }
        }
        // The SOL funder must hold the amount right now.
        let (alice, bob) = if t.side.maker_is_bob() { (taker, t.maker) } else { (t.maker, taker) };
        let bob_balance = self.balance(&bob)?;
        if bob_balance < req.sol_lamports {
            return Err(BoardError::Underfunded(format!(
                "SOL funder (Bob) balance {bob_balance} < {} lamports",
                req.sol_lamports
            )));
        }
        let room = Room {
            swap_id,
            offer_id: req.offer_id.clone(),
            side: t.side,
            maker: ov.offer.maker_sol_pubkey.clone(),
            taker: req.taker_sol_pubkey.clone(),
            alice: b58(&alice),
            bob: b58(&bob),
            sol_lamports: req.sol_lamports,
            xmr_piconeros: xmr,
            confs: t.required_xmr_confs,
            t1_window: t.t1_window_slots,
            t2_window: t.t2_window_slots,
            created_at: now,
            expires_at: now + self.cfg.room_handshake_ttl_secs,
            status: "handshake".into(),
            escrow_pda: None,
            t2_slash_start: None,
        };
        let mut c = self.conn();
        let tx = c.transaction()?;
        tx.execute("INSERT INTO used_swap_ids (swap_id, used_at) VALUES (?1, ?2)", params![req.swap_id, now as i64])?;
        tx.execute(
            &format!("INSERT INTO rooms ({ROOM_COLS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,NULL,NULL)"),
            params![
                req.swap_id,
                room.offer_id,
                room.side.as_str(),
                room.maker,
                room.taker,
                room.alice,
                room.bob,
                room.sol_lamports as i64,
                room.xmr_piconeros as i64,
                room.confs as i64,
                room.t1_window as i64,
                room.t2_window as i64,
                now as i64,
                room.expires_at as i64,
                room.status,
            ],
        )?;
        tx.commit()?;
        Ok(room.view())
    }

    fn load_room(c: &Connection, swap_id: &str) -> BResult<Option<Room>> {
        Ok(c.query_row(&format!("SELECT {ROOM_COLS} FROM rooms WHERE swap_id = ?1"), [swap_id], room_from_row)
            .optional()?
            .map(|(_, r)| r))
    }

    fn delete_room(c: &Connection, swap_id: &str) -> BResult<()> {
        c.execute("DELETE FROM messages WHERE swap_id = ?1", [swap_id])?;
        c.execute("DELETE FROM rooms WHERE swap_id = ?1", [swap_id])?;
        Ok(())
    }

    /// Loads a live room, deleting it (and returning NotFound) if expired.
    fn live_room(&self, swap_id: &str, now: u64) -> BResult<Room> {
        parse_hex32(swap_id, "swap_id")?;
        let room = Self::load_room(&self.conn(), swap_id)?.ok_or(BoardError::NotFound)?;
        let slot = if room.t2_slash_start.is_some() { self.slot(now) } else { None };
        if room.expired(now, slot) {
            Self::delete_room(&self.conn(), swap_id)?;
            return Err(BoardError::NotFound);
        }
        Ok(room)
    }

    pub fn get_room(&self, swap_id: &str, now: u64) -> BResult<RoomView> {
        Ok(self.live_room(swap_id, now)?.view())
    }

    pub fn list_rooms(&self, party: &str, now: u64) -> BResult<Vec<RoomView>> {
        parse_pubkey(party)?;
        let rooms: Vec<(String, Room)> = {
            let c = self.conn();
            let mut st = c.prepare(&format!(
                "SELECT {ROOM_COLS} FROM rooms WHERE maker = ?1 OR taker = ?1 ORDER BY created_at DESC LIMIT 200"
            ))?;
            let rows = st.query_map([party], room_from_row)?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let slot = if rooms.iter().any(|(_, r)| r.t2_slash_start.is_some()) { self.slot(now) } else { None };
        let mut out = Vec::new();
        for (sid, r) in rooms {
            if r.expired(now, slot) {
                Self::delete_room(&self.conn(), &sid)?;
            } else {
                out.push(r.view());
            }
        }
        Ok(out)
    }

    fn room_messages(c: &Connection, swap_id: &str) -> BResult<Vec<StoredMsg>> {
        let mut st = c.prepare("SELECT sender, round, kind, body FROM messages WHERE swap_id = ?1 ORDER BY seq")?;
        let rows = st.query_map([swap_id], |r| {
            Ok(StoredMsg { sender: r.get(0)?, round: r.get::<_, i64>(1)? as u8, kind: r.get(2)?, body: r.get(3)? })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ------------------------------------------------------------- messages

    pub fn post_message(&self, swap_id_hex: &str, m: &PostMessage, now: u64) -> BResult<MessageView> {
        let room = self.live_room(swap_id_hex, now)?;
        let sender = parse_pubkey(&m.sender_sol_pubkey)?;
        let role = room
            .role_of(&m.sender_sol_pubkey)
            .ok_or_else(|| BoardError::Forbidden("sender is not a party to this swap".into()))?;
        self.fresh(m.timestamp, now)?;
        let sig = parse_sig(&m.signature)?;
        if !verify_sig(&sender, &msg_signing_bytes(&room.swap_id, &sender, m.round, &m.kind, &m.body, m.timestamp), &sig) {
            return Err(BoardError::BadSignature("message signature does not verify for sender_sol_pubkey".into()));
        }
        if m.body.len() > self.cfg.max_body_bytes {
            return Err(bad(format!("body exceeds {} bytes", self.cfg.max_body_bytes)));
        }
        let history = {
            let c = self.conn();
            rate_hit(&c, &format!("party:{}", m.sender_sol_pubkey), self.cfg.limits.party_msgs_per_min, 60, now)?;
            Self::room_messages(&c, swap_id_hex)?
        };
        if history.len() as u64 >= self.cfg.max_messages_per_room {
            return Err(BoardError::RateLimited("room message limit reached".into()));
        }

        // ---- secret scan (before any typed validation)
        let value: Value = serde_json::from_str(&m.body).map_err(|_| bad("body must be JSON text"))?;
        if !value.is_object() {
            return Err(bad("body must be a JSON object"));
        }
        let mut protected = Protected::new();
        let spend_of = |who: &str| -> Option<[u8; 32]> {
            history.iter().find(|h| h.sender == who && h.round == ROUND_ANNOUNCE).and_then(|h| {
                serde_json::from_str::<AnnounceBody>(&h.body).ok().and_then(|a| parse_hex32(&a.spend_pub, "").ok())
            })
        };
        let s_alice = spend_of(&room.alice);
        let s_bob = spend_of(&room.bob);
        // The message being posted may itself announce a spend point.
        let own_point = value.get("spend_pub").and_then(Value::as_str).and_then(|s| parse_hex32(s, "").ok());
        let (sa, sb) = match role {
            Role::Alice => (s_alice.or(own_point), s_bob),
            Role::Bob => (s_alice, s_bob.or(own_point)),
        };
        for (p, label) in [(sa, "S_a"), (sb, "S_b"), (own_point, "the sender's spend point")] {
            if let Some(b) = p {
                protected.push_bytes(&b, label);
            }
        }
        if let (Some(a), Some(b)) = (sa, sb) {
            if let (Some(pa), Some(pb)) = (CompressedEdwardsY(a).decompress(), CompressedEdwardsY(b).decompress()) {
                protected.push(pa + pb, "P_swap");
            }
        }
        secrets::scan_value(&value, &protected)?;
        secrets::scan_text(&m.kind, &protected)?;

        // ---- typed, round-ordered validation
        let has = |who: &str, round: u8| history.iter().any(|h| h.sender == who && h.round == round);
        let has_kind = |k: &str| history.iter().any(|h| h.kind == k);
        let me = m.sender_sol_pubkey.as_str();
        let other = if role == Role::Alice { room.bob.as_str() } else { room.alice.as_str() };
        let mut new_status: Option<&str> = None;
        let mut escrow_update: Option<(String, u64)> = None;

        match (m.round, m.kind.as_str()) {
            (ROUND_ANNOUNCE, kind::ANNOUNCE) => {
                if has(me, ROUND_ANNOUNCE) {
                    return Err(BoardError::WrongRound("round 1 already announced by this party".into()));
                }
                let a: AnnounceBody = serde_json::from_value(value).map_err(|e| bad(format!("announce body: {e}")))?;
                let s = parse_hex32(&a.spend_pub, "spend_pub")?;
                let v = parse_hex32(&a.view_pub, "view_pub")?;
                decode_prime_order_point(&s).map_err(|e| bad(format!("spend_pub: {e}")))?;
                decode_prime_order_point(&v).map_err(|e| bad(format!("view_pub: {e}")))?;
                if let Some(c) = &a.commitment {
                    parse_hex32(c, "commitment")?;
                }
                if spend_of(other) == Some(s) {
                    return Err(bad("spend_pub equals the counterparty's"));
                }
            }
            (ROUND_HANDSHAKE, kind::HANDSHAKE) => {
                if !has(me, ROUND_ANNOUNCE) || !has(other, ROUND_ANNOUNCE) {
                    return Err(BoardError::WrongRound("round 2 requires both round-1 announcements".into()));
                }
                if has(me, ROUND_HANDSHAKE) {
                    return Err(BoardError::WrongRound("round 2 already sent by this party".into()));
                }
                let h: HandshakeBody = serde_json::from_value(value).map_err(|e| bad(format!("handshake body: {e}")))?;
                let msg = h.to_msg()?;
                let mine = spend_of(me).ok_or_else(|| bad("missing own announcement"))?;
                let mine_ann = history
                    .iter()
                    .find(|x| x.sender == me && x.round == ROUND_ANNOUNCE)
                    .and_then(|x| serde_json::from_str::<AnnounceBody>(&x.body).ok())
                    .ok_or_else(|| bad("missing own announcement"))?;
                let announced =
                    Announcement { spend_pub: mine, view_pub: parse_hex32(&mine_ann.view_pub, "view_pub")? };
                let theirs = spend_of(other).ok_or_else(|| bad("missing counterparty announcement"))?;
                // Same checks the counterparty will run (no secrets needed): round 2 matches
                // round 1, PoK verifies for this swap and role, v·G == V, non-degenerate pair.
                verify_counterparty(&room.ctx()?, role.other(), &theirs, &announced, &msg)
                    .map_err(|e| bad(format!("round-2 verification failed: {e}")))?;
            }
            (ROUND_COORDINATION, k) => {
                if !has(&room.alice, ROUND_HANDSHAKE) || !has(&room.bob, ROUND_HANDSHAKE) {
                    return Err(BoardError::WrongRound("round 3 requires both round-2 messages".into()));
                }
                match k {
                    kind::ESCROW_INIT => {
                        if role != Role::Bob {
                            return Err(BoardError::Forbidden("only Bob (SOL funder) posts escrow_init".into()));
                        }
                        if has_kind(kind::ESCROW_INIT) {
                            return Err(BoardError::WrongRound("escrow_init already posted".into()));
                        }
                        let b: EscrowInitBody = serde_json::from_value(value).map_err(|e| bad(format!("escrow_init body: {e}")))?;
                        parse_sig(&b.init_tx_sig)?;
                        let want = escrow_pda(&self.cfg.program_id, &room.swap_id, &parse_pubkey(&room.bob)?);
                        if parse_pubkey(&b.escrow_pda)? != want.to_bytes() {
                            return Err(bad("escrow_pda is not the program PDA for (swap_id, bob)"));
                        }
                        if b.amount_lamports != room.sol_lamports {
                            return Err(bad("escrow amount differs from the agreed sol_lamports"));
                        }
                        let cw = b.t1_claim_reveal_end.checked_sub(b.t1_cancel_start);
                        let sg = b.t2_slash_start.checked_sub(b.t1_claim_reveal_end);
                        if cw.is_none_or(|w| w < room.t1_window.max(CLAIM_WINDOW_MIN))
                            || sg.is_none_or(|g| g < room.t2_window.max(SLASH_GAP_MIN))
                            || b.t2_slash_start > I64_MAX
                        {
                            return Err(bad("escrow timelocks do not honour the offer's windows"));
                        }
                        new_status = Some("escrow_funded");
                        escrow_update = Some((b.escrow_pda, b.t2_slash_start));
                    }
                    kind::XMR_LOCK => {
                        if role != Role::Alice {
                            return Err(BoardError::Forbidden("only Alice (XMR seller) posts xmr_lock".into()));
                        }
                        if room.status != "escrow_funded" {
                            return Err(BoardError::WrongRound("xmr_lock requires a funded escrow (and only once)".into()));
                        }
                        let b: XmrLockBody = serde_json::from_value(value).map_err(|e| bad(format!("xmr_lock body: {e}")))?;
                        parse_hex32(&b.tx_hash, "tx_hash")?;
                        if b.amount_piconero < room.xmr_piconeros {
                            return Err(bad("locked XMR amount is below the agreed amount"));
                        }
                        new_status = Some("xmr_locked");
                    }
                    kind::LOCK_CLAIM_PARTIAL => {
                        if role != Role::Bob {
                            return Err(BoardError::Forbidden("only Bob co-signs lock_claim".into()));
                        }
                        if room.status != "xmr_locked" && room.status != "claim_cosigned" {
                            return Err(BoardError::WrongRound("lock_claim requires a reported XMR lock".into()));
                        }
                        let b: LockClaimPartialBody =
                            serde_json::from_value(value).map_err(|e| bad(format!("lock_claim_partial body: {e}")))?;
                        let alice = Address::new_from_array(parse_pubkey(&room.alice)?);
                        let bob = Address::new_from_array(parse_pubkey(&room.bob)?);
                        let escrow = escrow_pda(&self.cfg.program_id, &room.swap_id, &bob.to_bytes());
                        check_partial_lock_claim(&b.tx_base64, &self.cfg.program_id, &alice, &bob, &escrow).map_err(bad)?;
                        new_status = Some("claim_cosigned");
                    }
                    kind::FINALIZE_NOTICE => {
                        if role != Role::Alice {
                            return Err(BoardError::Forbidden("only Alice finalizes".into()));
                        }
                        if room.status != "claim_cosigned" {
                            return Err(BoardError::WrongRound("finalize requires a co-signed lock_claim".into()));
                        }
                        let b: TxNoticeBody = serde_json::from_value(value).map_err(|e| bad(format!("finalize body: {e}")))?;
                        parse_sig(&b.tx_sig)?;
                        new_status = Some("finalized");
                    }
                    kind::CLOSE_NOTICE => {
                        if role != Role::Bob {
                            return Err(BoardError::Forbidden("only Bob closes after a claim".into()));
                        }
                        if room.status != "finalized" {
                            return Err(BoardError::WrongRound("close requires finalize".into()));
                        }
                        let b: TxNoticeBody = serde_json::from_value(value).map_err(|e| bad(format!("close body: {e}")))?;
                        parse_sig(&b.tx_sig)?;
                        new_status = Some("closed");
                    }
                    _ => return Err(bad(format!("unknown round-3 kind `{k}`"))),
                }
            }
            (r, k) => {
                return Err(BoardError::WrongRound(format!("kind `{k}` is not valid in round {r}")));
            }
        }

        let c = self.conn();
        c.execute(
            "INSERT INTO messages (swap_id, sender, round, kind, body, timestamp, signature, received_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![swap_id_hex, m.sender_sol_pubkey, m.round as i64, m.kind, m.body, m.timestamp as i64, m.signature, now as i64],
        )?;
        let seq = c.last_insert_rowid() as u64;
        if let Some(s) = new_status {
            c.execute("UPDATE rooms SET status = ?1 WHERE swap_id = ?2", params![s, swap_id_hex])?;
        }
        if let Some((pda, t2)) = escrow_update {
            c.execute(
                "UPDATE rooms SET escrow_pda = ?1, t2_slash_start = ?2 WHERE swap_id = ?3",
                params![pda, t2 as i64, swap_id_hex],
            )?;
        }
        Ok(MessageView {
            seq,
            swap_id: swap_id_hex.to_string(),
            sender_sol_pubkey: m.sender_sol_pubkey.clone(),
            round: m.round,
            kind: m.kind.clone(),
            body: m.body.clone(),
            timestamp: m.timestamp,
            signature: m.signature.clone(),
            received_at_unix: now,
        })
    }

    /// Messages with `seq > since`, for a party authenticated by a fresh read signature.
    pub fn get_messages(&self, swap_id_hex: &str, auth: &ReadAuth, since: u64, now: u64) -> BResult<MessagesResponse> {
        let room = self.live_room(swap_id_hex, now)?;
        let reader = parse_pubkey(&auth.pubkey)?;
        if room.role_of(&auth.pubkey).is_none() {
            return Err(BoardError::Forbidden("only the two parties can read a room".into()));
        }
        self.fresh(auth.timestamp, now)?;
        let sig = parse_sig(&auth.signature)?;
        if !verify_sig(&reader, &read_signing_bytes(&room.swap_id, &reader, auth.timestamp), &sig) {
            return Err(BoardError::BadSignature("read signature does not verify".into()));
        }
        let c = self.conn();
        let mut st = c.prepare(
            "SELECT seq, sender, round, kind, body, timestamp, signature, received_at FROM messages
             WHERE swap_id = ?1 AND seq > ?2 ORDER BY seq LIMIT 200",
        )?;
        let rows = st.query_map(params![swap_id_hex, since.min(I64_MAX) as i64], |r| {
            Ok(MessageView {
                seq: r.get::<_, i64>(0)? as u64,
                swap_id: swap_id_hex.to_string(),
                sender_sol_pubkey: r.get(1)?,
                round: r.get::<_, i64>(2)? as u8,
                kind: r.get(3)?,
                body: r.get(4)?,
                timestamp: r.get::<_, i64>(5)? as u64,
                signature: r.get(6)?,
                received_at_unix: r.get::<_, i64>(7)? as u64,
            })
        })?;
        let messages: Vec<MessageView> = rows.collect::<rusqlite::Result<_>>()?;
        let next_since = messages.last().map(|m| m.seq).unwrap_or(since);
        Ok(MessagesResponse { messages, next_since })
    }

    // ------------------------------------------------------------- pruning

    /// Periodic maintenance: expired offers, underfunded offers, expired rooms, stale buckets.
    pub fn prune(&self, now: u64) -> BResult<PruneStats> {
        let expired_offers = self.prune_expired_offers(now)?;
        let underfunded_offers = self.recheck_balances(now)?;
        let slot = self.slot(now);
        let rooms: Vec<(String, Room)> = {
            let c = self.conn();
            let mut st = c.prepare(&format!("SELECT {ROOM_COLS} FROM rooms"))?;
            let rows = st.query_map([], room_from_row)?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut expired_rooms = 0;
        let c = self.conn();
        for (sid, r) in rooms {
            if r.expired(now, slot) {
                Self::delete_room(&c, &sid)?;
                expired_rooms += 1;
            }
        }
        c.execute("DELETE FROM rate_limits WHERE window_start + 3600 < ?1", [now as i64])?;
        Ok(PruneStats { expired_offers, underfunded_offers, expired_rooms })
    }
}
