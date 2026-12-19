//! Crash-safe encrypted swap journal.
//!
//! Every swap is written here, sealed and persisted by the caller BEFORE any funds
//! are broadcast, so a crash or a closed tab never loses the material needed to
//! finish or refund: THORChain memoless references and refund addresses, and
//! `xmr-ptlc` key shares and timelocks.
//!
//! Blob: `"XSPJ" ‖ version ‖ seq (u64 LE) ‖ nonce (12) ‖ AES-256-GCM(json)`, with
//! the header as AAD. `seq` increases on every seal; [`Journal::import`] refuses a
//! blob older than the journal it would replace (stale-backup rollback).

use core::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

pub const JOURNAL_MAGIC: &[u8; 4] = b"XSPJ";
pub const JOURNAL_VERSION: u8 = 1;
const HEADER_LEN: usize = 4 + 1 + 8 + 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwapStatus {
    /// Recorded; nothing broadcast yet.
    Prepared,
    /// Funds broadcast (inbound tx / escrow init / XMR lock).
    Broadcast,
    /// Finished (claimed, refunded, slashed, outbound received). Kept until pruned.
    Settled,
    Failed,
}

/// A THORChain memoless `XMR.XMR -> SOL.SOL` swap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemolessEntry {
    pub registration_hash: String,
    pub reference: String,
    pub memo: String,
    pub xmr_refund_addr: String,
    pub encoded_piconeros: u64,
    pub inbound_addr: String,
    pub expiry_height: u64,
    pub status: SwapStatus,
}

/// An `xmr-ptlc` swap: this party's key shares and the escrow coordinates.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtlcEntry {
    #[serde(with = "hex32")]
    pub swap_id: [u8; 32],
    /// "alice" (XMR seller) or "bob" (SOL funder).
    pub role: String,
    #[serde(with = "hex32")]
    pub s_local: [u8; 32],
    #[serde(with = "hex32")]
    pub v_local: [u8; 32],
    pub pda: String,
    pub counterparty_sol: String,
    pub t1_cancel_start: u64,
    pub t1_claim_reveal_end: u64,
    pub t2_slash_start: u64,
    pub status: SwapStatus,
}

impl Drop for PtlcEntry {
    fn drop(&mut self) {
        self.s_local.zeroize();
        self.v_local.zeroize();
    }
}

impl fmt::Debug for PtlcEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PtlcEntry")
            .field("swap_id", &hex::encode(self.swap_id))
            .field("role", &self.role)
            .field("s_local", &"<redacted>")
            .field("v_local", &"<redacted>")
            .field("pda", &self.pda)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    Memoless(MemolessEntry),
    Ptlc(PtlcEntry),
}

impl Entry {
    /// Stable identifier used for upserts.
    pub fn id(&self) -> String {
        match self {
            Entry::Memoless(m) => format!("thor:{}", m.registration_hash),
            Entry::Ptlc(p) => format!("ptlc:{}", hex::encode(p.swap_id)),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub seq: u64,
    pub entries: Vec<Entry>,
}

impl Journal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace by [`Entry::id`].
    pub fn upsert(&mut self, entry: Entry) {
        let id = entry.id();
        match self.entries.iter_mut().find(|e| e.id() == id) {
            Some(slot) => *slot = entry,
            None => self.entries.push(entry),
        }
    }

    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.id() == id)
    }

    /// Entries that still need attention after a restart.
    pub fn pending(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| {
            let st = match e {
                Entry::Memoless(m) => m.status,
                Entry::Ptlc(p) => p.status,
            };
            matches!(st, SwapStatus::Prepared | SwapStatus::Broadcast)
        })
    }

    /// Record `entry` and return the sealed blob the caller MUST persist before
    /// broadcasting anything for that swap.
    pub fn record_before_broadcast<R: RngCore + CryptoRng>(
        &mut self,
        entry: Entry,
        key: &[u8; 32],
        rng: &mut R,
    ) -> Result<Vec<u8>> {
        self.upsert(entry);
        self.seal(key, rng)
    }

    /// Bumps `seq` and encrypts the whole journal.
    pub fn seal<R: RngCore + CryptoRng>(&mut self, key: &[u8; 32], rng: &mut R) -> Result<Vec<u8>> {
        self.seq = self.seq.checked_add(1).ok_or(Error::Journal("sequence overflow"))?;
        let mut nonce = [0u8; 12];
        rng.fill_bytes(&mut nonce);
        let header = header(self.seq, &nonce);
        let pt = Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Journal("encode"))?);
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Journal("key"))?;
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &pt, aad: &header })
            .map_err(|_| Error::Journal("encrypt"))?;
        let mut out = header.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a blob (authenticity of header, seq and contents is checked).
    pub fn open(blob: &[u8], key: &[u8; 32]) -> Result<Self> {
        if blob.len() < HEADER_LEN + 16 || &blob[..4] != JOURNAL_MAGIC {
            return Err(Error::Journal("not a journal blob"));
        }
        if blob[4] != JOURNAL_VERSION {
            return Err(Error::Journal("unsupported journal version"));
        }
        let seq = u64::from_le_bytes(blob[5..13].try_into().expect("8 bytes"));
        let (hdr, ct) = blob.split_at(HEADER_LEN);
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Error::Journal("key"))?;
        let pt = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&hdr[13..25]), Payload { msg: ct, aad: hdr })
                .map_err(|_| Error::Journal("decrypt failed"))?,
        );
        let j: Journal = serde_json::from_slice(&pt).map_err(|_| Error::Journal("decode"))?;
        if j.seq != seq {
            return Err(Error::Journal("sequence mismatch"));
        }
        Ok(j)
    }

    /// Recovery import: replaces `self` only if the blob is at least as new.
    pub fn import(&mut self, blob: &[u8], key: &[u8; 32]) -> Result<()> {
        let j = Self::open(blob, key)?;
        if j.seq < self.seq {
            return Err(Error::Journal("stale backup (lower sequence number)"));
        }
        *self = j;
        Ok(())
    }
}

fn header(seq: u64, nonce: &[u8; 12]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..4].copy_from_slice(JOURNAL_MAGIC);
    h[4] = JOURNAL_VERSION;
    h[5..13].copy_from_slice(&seq.to_le_bytes());
    h[13..].copy_from_slice(nonce);
    h
}

mod hex32 {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = zeroize::Zeroizing::new(String::deserialize(d)?);
        let v = zeroize::Zeroizing::new(hex::decode(s.as_bytes()).map_err(D::Error::custom)?);
        v.as_slice().try_into().map_err(|_| D::Error::custom("expected 32 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::HotVault;
    use rand_core::OsRng;

    fn memoless() -> Entry {
        Entry::Memoless(MemolessEntry {
            registration_hash: "AB12".into(),
            reference: "00042".into(),
            memo: "=:SOL.SOL:dest/refund:0/1/0:aff:30".into(),
            xmr_refund_addr: "4refund".into(),
            encoded_piconeros: 10_000_042_000_000,
            inbound_addr: "4inbound".into(),
            expiry_height: 123_456,
            status: SwapStatus::Prepared,
        })
    }

    fn ptlc() -> Entry {
        Entry::Ptlc(PtlcEntry {
            swap_id: [7; 32],
            role: "alice".into(),
            s_local: [0x11; 32],
            v_local: [0x22; 32],
            pda: "PdA".into(),
            counterparty_sol: "Bob".into(),
            t1_cancel_start: 1_000,
            t1_claim_reveal_end: 2_500,
            t2_slash_start: 20_500,
            status: SwapStatus::Prepared,
        })
    }

    #[test]
    fn record_seal_open_roundtrip_with_vault_key() {
        let vault = HotVault::generate(&mut OsRng);
        let key = vault.journal_key();
        let mut j = Journal::new();
        let b1 = j.record_before_broadcast(memoless(), &key, &mut OsRng).unwrap();
        let b2 = j.record_before_broadcast(ptlc(), &key, &mut OsRng).unwrap();
        assert_eq!(Journal::open(&b1, &key).unwrap().entries.len(), 1);
        let reopened = Journal::open(&b2, &key).unwrap();
        assert_eq!(reopened, j);
        assert_eq!(reopened.seq, 2);
        assert_eq!(reopened.pending().count(), 2);
        // Ciphertext never contains the secret share in the clear.
        assert!(!b2.windows(64).any(|w| w == hex::encode([0x11u8; 32]).as_bytes()));
    }

    #[test]
    fn upsert_updates_status_in_place() {
        let mut j = Journal::new();
        j.upsert(ptlc());
        let Entry::Ptlc(mut p) = ptlc() else { unreachable!() };
        p.status = SwapStatus::Settled;
        j.upsert(Entry::Ptlc(p));
        assert_eq!(j.entries.len(), 1);
        assert_eq!(j.pending().count(), 0);
    }

    #[test]
    fn tamper_wrong_key_and_rollback_are_rejected() {
        let key = [9u8; 32];
        let mut j = Journal::new();
        let old = j.record_before_broadcast(memoless(), &key, &mut OsRng).unwrap();
        let new = j.record_before_broadcast(ptlc(), &key, &mut OsRng).unwrap();
        assert!(Journal::open(&new, &[8u8; 32]).is_err());
        for i in [0usize, 4, 5, 13, HEADER_LEN, new.len() - 1] {
            let mut t = new.clone();
            t[i] ^= 1;
            assert!(Journal::open(&t, &key).is_err(), "byte {i}");
        }
        // Recovery onto a fresh device accepts any valid blob...
        let mut fresh = Journal::new();
        fresh.import(&new, &key).unwrap();
        // ...but a stale backup cannot roll back newer state.
        assert!(fresh.import(&old, &key).is_err());
        assert_eq!(fresh, j);
    }

    #[test]
    fn debug_redacts_secrets() {
        let s = format!("{:?}", ptlc());
        assert!(s.contains("<redacted>") && !s.contains("1111"));
    }
}
