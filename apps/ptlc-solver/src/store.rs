//! Crash-safe SQLite WAL state journal with AEAD-encrypted per-swap secrets.
//!
//! Persists active offers, every in-flight & terminal swap, and UTC daily SOL volume
//! (`~/.local/share/neat-ptlc-solver/solver.db`, `0600`) so restarting mid-fill never
//! double-locks SOL, never orphans an active escrow, and never bypasses `MAX_DAILY_VOLUME_SOL`.
//!
//! Per-swap Monero scalars (`s_b`, `v_b`, `v_a`, `s_a`) are sealed with AES-256-GCM
//! keyed from the solver's Solana keypair and authenticated with `swap_id` as AAD; zero
//! plaintext secrets are written to SQLite.

use std::fmt;
use std::fs;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use maker_daemon::escrow::InitArgs;
use otc_board::wire::{OfferTerms, RoomView, Side};
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use solana_address::Address;
use xmr_core::l1::TxOutput;
use xmr_core::swap::Announcement;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

const SEAL_MAGIC: &[u8; 4] = b"PSV1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwapPhase {
    Handshake,
    /// `init_args` committed to SQLite before broadcasting `init_escrow`.
    /// On crash-resume, the solver inspects the on-chain PDA before broadcasting to prevent double-lock.
    InitPending,
    EscrowFunded,
    ClaimCosigned,
    /// Taker finalized on-chain; `s_a` is durably saved in SQLite; closing escrow + sweeping XMR via monero-oxide.
    ClaimedPendingSweep,
    Closed,
    Refunded,
    Slashed,
}

impl SwapPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            SwapPhase::Handshake => "handshake",
            SwapPhase::InitPending => "init_pending",
            SwapPhase::EscrowFunded => "escrow_funded",
            SwapPhase::ClaimCosigned => "claim_cosigned",
            SwapPhase::ClaimedPendingSweep => "claimed_pending_sweep",
            SwapPhase::Closed => "closed",
            SwapPhase::Refunded => "refunded",
            SwapPhase::Slashed => "slashed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "handshake" => Ok(SwapPhase::Handshake),
            "init_pending" => Ok(SwapPhase::InitPending),
            "escrow_funded" => Ok(SwapPhase::EscrowFunded),
            "claim_cosigned" => Ok(SwapPhase::ClaimCosigned),
            "claimed_pending_sweep" => Ok(SwapPhase::ClaimedPendingSweep),
            "closed" => Ok(SwapPhase::Closed),
            "refunded" => Ok(SwapPhase::Refunded),
            "slashed" => Ok(SwapPhase::Slashed),
            other => Err(Error::Store(format!("unknown swap phase {other:?}"))),
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, SwapPhase::Closed | SwapPhase::Refunded | SwapPhase::Slashed)
    }

    /// True if this swap occupies an active concurrency slot (`MAX_CONCURRENT_ESCROWS`).
    pub fn counts_as_active_escrow(self) -> bool {
        matches!(
            self,
            SwapPhase::Handshake
                | SwapPhase::InitPending
                | SwapPhase::EscrowFunded
                | SwapPhase::ClaimCosigned
        )
    }

    /// True if SOL for this swap has been committed in risk accounting but `init_escrow` is not yet confirmed on-chain.
    pub fn is_pending_unfunded(self) -> bool {
        matches!(self, SwapPhase::Handshake | SwapPhase::InitPending)
    }
}

/// Sensitive per-swap scalars; ALWAYS encrypted with AES-256-GCM before hitting SQLite.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SwapSecrets {
    pub s_b: [u8; 32],
    pub v_b: [u8; 32],
    pub v_a: Option<[u8; 32]>,
    pub s_a: Option<[u8; 32]>,
}

impl fmt::Debug for SwapSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwapSecrets")
            .field("s_b", &"<redacted>")
            .field("v_b", &"<redacted>")
            .field("v_a", &self.v_a.as_ref().map(|_| "<redacted>"))
            .field("s_a", &self.s_a.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAnnounce {
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
}

impl From<Announcement> for StoredAnnounce {
    fn from(a: Announcement) -> Self {
        StoredAnnounce { spend_pub: a.spend_pub, view_pub: a.view_pub }
    }
}

impl From<StoredAnnounce> for Announcement {
    fn from(a: StoredAnnounce) -> Self {
        Announcement { spend_pub: a.spend_pub, view_pub: a.view_pub }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredInitArgs {
    pub swap_id: [u8; 32],
    pub alice: String,
    pub s_a: [u8; 32],
    pub s_b: [u8; 32],
    pub amount: u64,
    pub t1c: u64,
    pub t1r: u64,
    pub t2: u64,
}

impl StoredInitArgs {
    pub fn from_init(a: &InitArgs) -> Self {
        StoredInitArgs {
            swap_id: a.swap_id,
            alice: a.alice.to_string(),
            s_a: a.s_a,
            s_b: a.s_b,
            amount: a.amount,
            t1c: a.t1c,
            t1r: a.t1r,
            t2: a.t2,
        }
    }

    pub fn to_init(&self) -> Result<InitArgs, Error> {
        let alice = self
            .alice
            .parse::<Address>()
            .map_err(|e| Error::Store(format!("bad stored alice pubkey: {e:?}")))?;
        Ok(InitArgs {
            swap_id: self.swap_id,
            alice,
            s_a: self.s_a,
            s_b: self.s_b,
            amount: self.amount,
            t1c: self.t1c,
            t1r: self.t1r,
            t2: self.t2,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredLockOutput {
    pub tx_pubkey: [u8; 32],
    pub index: u64,
    pub one_time_key: [u8; 32],
    pub amount_xor: [u8; 8],
    pub commitment: [u8; 32],
    pub height: u64,
    pub view_tag: Option<u8>,
    pub amount_piconeros: u64,
    pub global_index: u64,
}

impl StoredLockOutput {
    pub fn to_tx_output(&self) -> TxOutput {
        TxOutput {
            tx_pubkey: self.tx_pubkey,
            index: self.index,
            one_time_key: self.one_time_key,
            amount_xor: self.amount_xor,
            commitment: self.commitment,
            height: self.height,
            view_tag: self.view_tag,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredOfferTerms {
    pub offer_id: [u8; 16],
    pub maker: [u8; 32],
    pub side: Side,
    pub min_sol_lamports: u64,
    pub max_sol_lamports: u64,
    pub rate_piconeros_per_sol: u64,
    pub required_xmr_confs: u32,
    pub t1_window_slots: u64,
    pub t2_window_slots: u64,
    pub expires_at_unix: u64,
}

impl From<OfferTerms> for StoredOfferTerms {
    fn from(t: OfferTerms) -> Self {
        StoredOfferTerms {
            offer_id: t.offer_id,
            maker: t.maker,
            side: t.side,
            min_sol_lamports: t.min_sol_lamports,
            max_sol_lamports: t.max_sol_lamports,
            rate_piconeros_per_sol: t.rate_piconeros_per_sol,
            required_xmr_confs: t.required_xmr_confs,
            t1_window_slots: t.t1_window_slots,
            t2_window_slots: t.t2_window_slots,
            expires_at_unix: t.expires_at_unix,
        }
    }
}

impl From<StoredOfferTerms> for OfferTerms {
    fn from(t: StoredOfferTerms) -> Self {
        OfferTerms {
            offer_id: t.offer_id,
            maker: t.maker,
            side: t.side,
            min_sol_lamports: t.min_sol_lamports,
            max_sol_lamports: t.max_sol_lamports,
            rate_piconeros_per_sol: t.rate_piconeros_per_sol,
            required_xmr_confs: t.required_xmr_confs,
            t1_window_slots: t.t1_window_slots,
            t2_window_slots: t.t2_window_slots,
            expires_at_unix: t.expires_at_unix,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PersistedOffer {
    pub offer_id: String,
    pub terms: OfferTerms,
    pub posted_at: u64,
    pub expires_at: u64,
    pub cancelled_at: Option<u64>,
}

/// Complete durable swap record reloaded across crashes/restarts.
#[derive(Debug, Clone)]
pub struct SwapRecord {
    pub swap_id: [u8; 32],
    pub offer_id: String,
    pub room: RoomView,
    pub terms: OfferTerms,
    pub escrow_pda: String,
    pub phase: SwapPhase,
    pub secrets: SwapSecrets,
    pub taker_ann: Option<Announcement>,
    pub init_args: Option<InitArgs>,
    pub init_tx_sig: Option<String>,
    pub xmr_lock_tx: Option<[u8; 32]>,
    pub lock_output: Option<StoredLockOutput>,
    pub xmr_sweep_tx: Option<String>,
    pub xmr_swept: bool,
    pub escrow_closed: bool,
    pub cosigned_at_slot: u64,
    pub board_since: u64,
    pub posted_r1: bool,
    pub posted_r2: bool,
    pub lock_rejected: Option<String>,
    pub last_note: String,
    pub created_at: u64,
    pub updated_at: u64,
}

pub struct SolverStore {
    conn: Connection,
    seal_key: Zeroizing<[u8; 32]>,
}

impl SolverStore {
    pub fn open(path: &Path, seal_key: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        if let Some(parent) = path.parent() {
            let existed = parent.exists();
            fs::create_dir_all(parent)
                .map_err(|e| Error::Store(format!("creating {}: {e}", parent.display())))?;
            if !existed {
                set_dir_0700(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        set_file_0600(path)?;
        Self::init(conn, seal_key)
    }

    pub fn open_memory(seal_key: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, seal_key)
    }

    fn init(conn: Connection, seal_key: Zeroizing<[u8; 32]>) -> Result<Self, Error> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;
            PRAGMA busy_timeout = 5000;

            CREATE TABLE IF NOT EXISTS offers (
                offer_id TEXT PRIMARY KEY,
                side TEXT NOT NULL,
                terms_json TEXT NOT NULL,
                posted_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                cancelled_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS swaps (
                swap_id TEXT PRIMARY KEY,
                offer_id TEXT NOT NULL,
                room_json TEXT NOT NULL,
                terms_json TEXT NOT NULL,
                escrow_pda TEXT NOT NULL,
                phase TEXT NOT NULL,
                sealed_secrets BLOB NOT NULL,
                taker_ann_json TEXT,
                init_args_json TEXT,
                init_tx_sig TEXT,
                xmr_lock_tx TEXT,
                lock_output_json TEXT,
                xmr_sweep_tx TEXT,
                xmr_swept INTEGER NOT NULL DEFAULT 0,
                escrow_closed INTEGER NOT NULL DEFAULT 0,
                cosigned_at_slot INTEGER NOT NULL DEFAULT 0,
                board_since INTEGER NOT NULL DEFAULT 0,
                posted_r1 INTEGER NOT NULL DEFAULT 0,
                posted_r2 INTEGER NOT NULL DEFAULT 0,
                lock_rejected TEXT,
                last_note TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS daily_volume (
                utc_day TEXT PRIMARY KEY,
                sol_lamports INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                kind TEXT NOT NULL,
                detail TEXT NOT NULL
            );
            ",
        )?;
        Ok(SolverStore { conn, seal_key })
    }

    fn seal_secrets(&self, swap_id: &[u8; 32], secrets: &SwapSecrets) -> Result<Vec<u8>, Error> {
        let plaintext = Zeroizing::new(
            serde_json::to_vec(secrets)
                .map_err(|e| Error::Store(format!("serializing swap secrets: {e}")))?,
        );
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.seal_key));
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload { msg: &plaintext, aad: swap_id.as_slice() },
            )
            .map_err(|_| Error::Store("aead encrypt failed".into()))?;
        let mut blob = Vec::with_capacity(4 + 12 + ct.len());
        blob.extend_from_slice(SEAL_MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);
        Ok(blob)
    }

    fn unseal_secrets(&self, swap_id: &[u8; 32], blob: &[u8]) -> Result<SwapSecrets, Error> {
        if blob.len() < 4 + 12 + 16 || &blob[..4] != SEAL_MAGIC {
            return Err(Error::Store("corrupted sealed swap secrets header".into()));
        }
        let nonce = Nonce::from_slice(&blob[4..16]);
        let ct = &blob[16..];
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.seal_key));
        let pt = Zeroizing::new(
            cipher
                .decrypt(nonce, Payload { msg: ct, aad: swap_id.as_slice() })
                .map_err(|_| Error::Store("aead decrypt failed (wrong solver key or tampered DB)".into()))?,
        );
        serde_json::from_slice(&pt)
            .map_err(|e| Error::Store(format!("decoding sealed swap secrets: {e}")))
    }

    // ------------------------------------------------------------- offers

    pub fn record_offer(&self, terms: &OfferTerms, posted_at: u64) -> Result<(), Error> {
        let offer_id = hex::encode(terms.offer_id);
        let stored = StoredOfferTerms::from(*terms);
        let terms_json = serde_json::to_string(&stored)
            .map_err(|e| Error::Store(format!("offer json: {e}")))?;
        self.conn.execute(
            "INSERT INTO offers (offer_id, side, terms_json, posted_at, expires_at, cancelled_at)
             VALUES (?1, ?2, ?3, ?4, ?5, NULL)
             ON CONFLICT(offer_id) DO UPDATE SET
               terms_json = excluded.terms_json,
               posted_at = excluded.posted_at,
               expires_at = excluded.expires_at,
               cancelled_at = NULL",
            params![
                offer_id,
                terms.side.as_str(),
                terms_json,
                posted_at as i64,
                terms.expires_at_unix as i64,
            ],
        )?;
        Ok(())
    }

    pub fn mark_offer_cancelled(&self, offer_id: &str, now_unix: u64) -> Result<(), Error> {
        self.conn.execute(
            "UPDATE offers SET cancelled_at = ?1 WHERE offer_id = ?2",
            params![now_unix as i64, offer_id],
        )?;
        Ok(())
    }

    pub fn active_offers(&self, now_unix: u64) -> Result<Vec<PersistedOffer>, Error> {
        let mut st = self.conn.prepare(
            "SELECT offer_id, terms_json, posted_at, expires_at, cancelled_at
             FROM offers
             WHERE cancelled_at IS NULL AND expires_at > ?1
             ORDER BY posted_at DESC",
        )?;
        let rows = st.query_map([now_unix as i64], |r| {
            let oid: String = r.get(0)?;
            let tj: String = r.get(1)?;
            let posted: i64 = r.get(2)?;
            let expires: i64 = r.get(3)?;
            let cancelled: Option<i64> = r.get(4)?;
            Ok((oid, tj, posted, expires, cancelled))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (offer_id, tj, posted, expires, cancelled) = row?;
            let stored: StoredOfferTerms = serde_json::from_str(&tj)
                .map_err(|e| Error::Store(format!("parse offer terms: {e}")))?;
            out.push(PersistedOffer {
                offer_id,
                terms: OfferTerms::from(stored),
                posted_at: posted as u64,
                expires_at: expires as u64,
                cancelled_at: cancelled.map(|v| v as u64),
            });
        }
        Ok(out)
    }

    pub fn load_offer_terms(&self, offer_id: &str) -> Result<Option<OfferTerms>, Error> {
        let raw: Option<String> = self
            .conn
            .query_row("SELECT terms_json FROM offers WHERE offer_id = ?1", [offer_id], |r| r.get(0))
            .optional()?;
        match raw {
            None => Ok(None),
            Some(tj) => {
                let stored: StoredOfferTerms = serde_json::from_str(&tj)
                    .map_err(|e| Error::Store(format!("parse offer terms: {e}")))?;
                Ok(Some(OfferTerms::from(stored)))
            }
        }
    }

    // ------------------------------------------------------------- swaps + daily volume

    pub fn swap_exists(&self, swap_id: &[u8; 32]) -> Result<bool, Error> {
        let id = hex::encode(swap_id);
        let found: Option<String> = self
            .conn
            .query_row("SELECT swap_id FROM swaps WHERE swap_id = ?1", [id], |r| r.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    /// Atomically adopts a new swap AND increments UTC daily volume in one SQLite transaction.
    pub fn insert_swap_and_add_volume(
        &mut self,
        rec: &SwapRecord,
        utc_day: &str,
        sol_lamports: u64,
    ) -> Result<(), Error> {
        let sealed = self.seal_secrets(&rec.swap_id, &rec.secrets)?;
        let tx = self.conn.transaction()?;
        Self::write_swap_in_tx(&tx, rec, &sealed)?;
        tx.execute(
            "INSERT INTO daily_volume (utc_day, sol_lamports) VALUES (?1, ?2)
             ON CONFLICT(utc_day) DO UPDATE SET sol_lamports = sol_lamports + excluded.sol_lamports",
            params![utc_day, sol_lamports as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn save_swap(&self, rec: &SwapRecord) -> Result<(), Error> {
        let sealed = self.seal_secrets(&rec.swap_id, &rec.secrets)?;
        Self::write_swap_in_tx(&self.conn, rec, &sealed)
    }

    fn write_swap_in_tx(conn: &Connection, rec: &SwapRecord, sealed: &[u8]) -> Result<(), Error> {
        let id = hex::encode(rec.swap_id);
        let room_json =
            serde_json::to_string(&rec.room).map_err(|e| Error::Store(format!("room json: {e}")))?;
        let terms_json = serde_json::to_string(&StoredOfferTerms::from(rec.terms))
            .map_err(|e| Error::Store(format!("terms json: {e}")))?;
        let taker_ann_json = rec
            .taker_ann
            .map(StoredAnnounce::from)
            .map(|a| serde_json::to_string(&a))
            .transpose()
            .map_err(|e| Error::Store(format!("ann json: {e}")))?;
        let init_args_json = rec
            .init_args
            .as_ref()
            .map(StoredInitArgs::from_init)
            .map(|a| serde_json::to_string(&a))
            .transpose()
            .map_err(|e| Error::Store(format!("init json: {e}")))?;
        let xmr_lock_tx = rec.xmr_lock_tx.map(hex::encode);
        let lock_output_json = rec
            .lock_output
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| Error::Store(format!("lock output json: {e}")))?;

        conn.execute(
            "INSERT INTO swaps (
                swap_id, offer_id, room_json, terms_json, escrow_pda, phase, sealed_secrets,
                taker_ann_json, init_args_json, init_tx_sig, xmr_lock_tx, lock_output_json,
                xmr_sweep_tx, xmr_swept, escrow_closed, cosigned_at_slot, board_since,
                posted_r1, posted_r2, lock_rejected, last_note, created_at, updated_at
             ) VALUES (
                ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23
             )
             ON CONFLICT(swap_id) DO UPDATE SET
                phase = excluded.phase,
                sealed_secrets = excluded.sealed_secrets,
                taker_ann_json = excluded.taker_ann_json,
                init_args_json = excluded.init_args_json,
                init_tx_sig = excluded.init_tx_sig,
                xmr_lock_tx = excluded.xmr_lock_tx,
                lock_output_json = excluded.lock_output_json,
                xmr_sweep_tx = excluded.xmr_sweep_tx,
                xmr_swept = excluded.xmr_swept,
                escrow_closed = excluded.escrow_closed,
                cosigned_at_slot = excluded.cosigned_at_slot,
                board_since = excluded.board_since,
                posted_r1 = excluded.posted_r1,
                posted_r2 = excluded.posted_r2,
                lock_rejected = excluded.lock_rejected,
                last_note = excluded.last_note,
                updated_at = excluded.updated_at",
            params![
                id,
                rec.offer_id,
                room_json,
                terms_json,
                rec.escrow_pda,
                rec.phase.as_str(),
                sealed,
                taker_ann_json,
                init_args_json,
                rec.init_tx_sig,
                xmr_lock_tx,
                lock_output_json,
                rec.xmr_sweep_tx,
                if rec.xmr_swept { 1i64 } else { 0i64 },
                if rec.escrow_closed { 1i64 } else { 0i64 },
                rec.cosigned_at_slot as i64,
                rec.board_since as i64,
                if rec.posted_r1 { 1i64 } else { 0i64 },
                if rec.posted_r2 { 1i64 } else { 0i64 },
                rec.lock_rejected,
                rec.last_note,
                rec.created_at as i64,
                rec.updated_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn load_all_swaps(&self) -> Result<Vec<SwapRecord>, Error> {
        let mut st = self.conn.prepare(
            "SELECT swap_id, offer_id, room_json, terms_json, escrow_pda, phase, sealed_secrets,
                    taker_ann_json, init_args_json, init_tx_sig, xmr_lock_tx, lock_output_json,
                    xmr_sweep_tx, xmr_swept, escrow_closed, cosigned_at_slot, board_since,
                    posted_r1, posted_r2, lock_rejected, last_note, created_at, updated_at
             FROM swaps ORDER BY created_at ASC",
        )?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Vec<u8>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<String>>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<String>>(12)?,
                r.get::<_, i64>(13)?,
                r.get::<_, i64>(14)?,
                r.get::<_, i64>(15)?,
                r.get::<_, i64>(16)?,
                r.get::<_, i64>(17)?,
                r.get::<_, i64>(18)?,
                r.get::<_, Option<String>>(19)?,
                r.get::<_, String>(20)?,
                r.get::<_, i64>(21)?,
                r.get::<_, i64>(22)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (
                sid_hex,
                offer_id,
                room_json,
                terms_json,
                escrow_pda,
                phase_str,
                sealed,
                taker_ann_json,
                init_args_json,
                init_tx_sig,
                xmr_lock_tx_hex,
                lock_output_json,
                xmr_sweep_tx,
                xmr_swept,
                escrow_closed,
                cosigned_at_slot,
                board_since,
                posted_r1,
                posted_r2,
                lock_rejected,
                last_note,
                created_at,
                updated_at,
            ) = row?;

            let swap_id: [u8; 32] = hex::decode(&sid_hex)
                .ok()
                .and_then(|v| v.try_into().ok())
                .ok_or_else(|| Error::Store(format!("bad stored swap_id {sid_hex}")))?;
            let room: RoomView = serde_json::from_str(&room_json)
                .map_err(|e| Error::Store(format!("bad room_json: {e}")))?;
            let stored_terms: StoredOfferTerms = serde_json::from_str(&terms_json)
                .map_err(|e| Error::Store(format!("bad terms_json: {e}")))?;
            let phase = SwapPhase::parse(&phase_str)?;
            let secrets = self.unseal_secrets(&swap_id, &sealed)?;
            let taker_ann = taker_ann_json
                .map(|s| serde_json::from_str::<StoredAnnounce>(&s).map(Announcement::from))
                .transpose()
                .map_err(|e| Error::Store(format!("bad taker_ann_json: {e}")))?;
            let init_args = init_args_json
                .map(|s| {
                    serde_json::from_str::<StoredInitArgs>(&s)
                        .map_err(|e| Error::Store(format!("bad init_args_json: {e}")))
                        .and_then(|a| a.to_init())
                })
                .transpose()?;
            let xmr_lock_tx = xmr_lock_tx_hex
                .map(|h| {
                    hex::decode(&h)
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .ok_or_else(|| Error::Store("bad xmr_lock_tx hex".into()))
                })
                .transpose()?;
            let lock_output = lock_output_json
                .map(|s| serde_json::from_str::<StoredLockOutput>(&s))
                .transpose()
                .map_err(|e| Error::Store(format!("bad lock_output_json: {e}")))?;

            out.push(SwapRecord {
                swap_id,
                offer_id,
                room,
                terms: OfferTerms::from(stored_terms),
                escrow_pda,
                phase,
                secrets,
                taker_ann,
                init_args,
                init_tx_sig,
                xmr_lock_tx,
                lock_output,
                xmr_sweep_tx,
                xmr_swept: xmr_swept != 0,
                escrow_closed: escrow_closed != 0,
                cosigned_at_slot: cosigned_at_slot as u64,
                board_since: board_since as u64,
                posted_r1: posted_r1 != 0,
                posted_r2: posted_r2 != 0,
                lock_rejected,
                last_note,
                created_at: created_at as u64,
                updated_at: updated_at as u64,
            });
        }
        Ok(out)
    }

    pub fn daily_volume_lamports(&self, utc_day: &str) -> Result<u64, Error> {
        let v: Option<i64> = self
            .conn
            .query_row(
                "SELECT sol_lamports FROM daily_volume WHERE utc_day = ?1",
                [utc_day],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v.unwrap_or(0).max(0) as u64)
    }

    pub fn log_event(&self, ts: u64, kind: &str, detail: &str) -> Result<(), Error> {
        self.conn.execute(
            "INSERT INTO events (ts, kind, detail) VALUES (?1, ?2, ?3)",
            params![ts as i64, kind, detail],
        )?;
        Ok(())
    }

    /// Raw text dump helper for security tests (verifies no plaintext secret ever hits SQLite).
    pub fn dump_all_text_and_blobs(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut out = Vec::new();
        let mut st = self.conn.prepare(
            "SELECT swap_id, offer_id, room_json, terms_json, escrow_pda, phase, sealed_secrets,
                    COALESCE(taker_ann_json,''), COALESCE(init_args_json,''), COALESCE(init_tx_sig,''),
                    COALESCE(xmr_lock_tx,''), COALESCE(lock_output_json,''), COALESCE(xmr_sweep_tx,''),
                    COALESCE(lock_rejected,''), last_note
             FROM swaps",
        )?;
        let rows = st.query_map([], |r| {
            let mut v = Vec::new();
            for i in 0..15 {
                if i == 6 {
                    v.push(r.get::<_, Vec<u8>>(i)?);
                } else {
                    v.push(r.get::<_, String>(i)?.into_bytes());
                }
            }
            Ok(v)
        })?;
        for r in rows {
            out.extend(r?);
        }
        Ok(out)
    }
}

#[cfg(unix)]
fn set_dir_0700(dir: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| Error::Store(format!("chmod 700 {}: {e}", dir.display())))
}

#[cfg(not(unix))]
fn set_dir_0700(_dir: &Path) -> Result<(), Error> {
    Ok(())
}

#[cfg(unix)]
fn set_file_0600(path: &Path) -> Result<(), Error> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::Store(format!("chmod 600 {}: {e}", path.display())))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn set_file_0600(_path: &Path) -> Result<(), Error> {
    Ok(())
}
