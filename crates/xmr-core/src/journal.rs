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

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;

use crate::monero::{MoneroAddress, MoneroKeys, Network};
use crate::scalar::{canonical_nonzero, decode_prime_order_point};
use crate::swap::reconstruct_spend_key;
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

/// A local 1-hop XMR subaddress churn transaction recorded before broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChurnEntry {
    pub route_id: String,
    pub subaddress_major: u32,
    pub subaddress_minor: u32,
    pub subaddress: String,
    #[serde(default)]
    pub churn_tx_hash: String,
    #[serde(default)]
    pub key_image: String,
    pub amount_piconeros: u64,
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
    /// Everything crash recovery needs beyond the original fields. Flattened and fully
    /// defaulted, so journals written before it existed still open.
    #[serde(flatten)]
    pub resume: PtlcResume,
}

/// Public chain data of the XMR lock output (what the refund sweep spends).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockOutput {
    pub tx_pubkey: String,
    pub index_in_tx: u64,
    pub one_time_key: String,
    /// 8-byte compact `ecdhInfo.amount` (hex).
    pub amount_xor: String,
    pub commitment: String,
    #[serde(default)]
    pub view_tag: Option<u8>,
}

/// Resume material for an `xmr-ptlc` swap. Zero arrays / empty strings mean "not known yet".
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtlcResume {
    /// Our own Solana address (Alice for the taker).
    #[serde(default)]
    pub local_sol: String,
    /// The counterparty's view share (secret-ish: with ours it opens the shared view key).
    #[serde(default, with = "hex32")]
    pub v_counterparty: [u8; 32],
    /// The counterparty's verified spend point.
    #[serde(default, with = "hex32")]
    pub counterparty_spend_pub: [u8; 32],
    /// `P_swap = S_a + S_b`.
    #[serde(default, with = "hex32")]
    pub p_swap: [u8; 32],
    /// Shared standard address (also fixes the Monero network).
    #[serde(default)]
    pub shared_address: String,
    #[serde(default)]
    pub program_id: String,
    #[serde(default)]
    pub amount_piconeros: u64,
    #[serde(default)]
    pub amount_lamports: u64,
    #[serde(default)]
    pub required_xmr_confs: u32,
    /// Last step reached (see the web taker / resume driver for the vocabulary).
    #[serde(default)]
    pub step: String,
    /// XMR lock tx hash, journaled after signing and BEFORE the broadcast.
    #[serde(default)]
    pub xmr_lock_tx_hash: String,
    #[serde(default)]
    pub lock_output: Option<LockOutput>,
    /// Refund sweep tx hash, journaled after signing and BEFORE its broadcast.
    #[serde(default)]
    pub sweep_tx_hash: String,
    /// The counterparty's revealed spend share (s_b read from a Refunded escrow before
    /// `close_escrow` wipes it). Secret: with `s_local` it is the full spend key.
    #[serde(default, with = "opt_hex32")]
    pub revealed_secret: Option<[u8; 32]>,
}

impl Drop for PtlcResume {
    fn drop(&mut self) {
        self.v_counterparty.zeroize();
        if let Some(s) = self.revealed_secret.as_mut() {
            s.zeroize();
        }
    }
}

impl fmt::Debug for PtlcResume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PtlcResume")
            .field("local_sol", &self.local_sol)
            .field("v_counterparty", &"<redacted>")
            .field("counterparty_spend_pub", &hex::encode(self.counterparty_spend_pub))
            .field("shared_address", &self.shared_address)
            .field("program_id", &self.program_id)
            .field("amount_piconeros", &self.amount_piconeros)
            .field("step", &self.step)
            .field("xmr_lock_tx_hash", &self.xmr_lock_tx_hash)
            .field("revealed_secret", &self.revealed_secret.map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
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
            .field("resume", &self.resume)
            .finish_non_exhaustive()
    }
}

impl PtlcEntry {
    /// Spend + view keys of the shared swap address from our journaled share and the
    /// counterparty's revealed share (`s_b` read from a Refunded escrow, for Alice).
    ///
    /// Refuses, before any key exists, unless: the revealed share opens the journaled
    /// counterparty spend point, `S_local + S_cp == P_swap`, `x·G == P_swap`, and the
    /// journaled shared address is exactly `(P_swap, (v_local + v_cp)·G)`. Returns the keys
    /// and the address network.
    pub fn refund_keys(&self, revealed: &[u8; 32]) -> Result<(MoneroKeys, Network)> {
        let r = &self.resume;
        if r.counterparty_spend_pub == [0u8; 32] || r.p_swap == [0u8; 32] || r.v_counterparty == [0u8; 32] {
            return Err(Error::Journal("entry lacks the counterparty keys (journaled before the handshake)"));
        }
        let s_local = Zeroizing::new(canonical_nonzero(&self.s_local).ok_or(Error::InvalidScalar)?);
        let s_cp = Zeroizing::new(canonical_nonzero(revealed).ok_or(Error::InvalidScalar)?);
        let cp_pub = decode_prime_order_point(&r.counterparty_spend_pub)?;
        if EdwardsPoint::mul_base(&s_cp) != cp_pub {
            return Err(Error::KeyMismatch);
        }
        let p_swap = decode_prime_order_point(&r.p_swap)?;
        if EdwardsPoint::mul_base(&s_local) + cp_pub != p_swap {
            return Err(Error::Journal("journaled P_swap is not S_local + S_counterparty"));
        }
        let x = reconstruct_spend_key(&s_local, &s_cp, &p_swap)?;
        let v_local = Zeroizing::new(canonical_nonzero(&self.v_local).ok_or(Error::InvalidScalar)?);
        let v_cp = Zeroizing::new(canonical_nonzero(&r.v_counterparty).ok_or(Error::InvalidScalar)?);
        let v = Zeroizing::new(*v_local + *v_cp);
        if *v == Scalar::ZERO {
            return Err(Error::InvalidScalar);
        }
        let addr = MoneroAddress::from_base58(&r.shared_address)?;
        let keys = MoneroKeys { spend: x, view: v };
        if keys.address(addr.network) != addr {
            return Err(Error::Journal("journaled shared address does not match the recovered keys"));
        }
        Ok((keys, addr.network))
    }
}

// Entries live in a `Vec` (a handful per wallet), so the size gap is irrelevant and boxing the
// variant would break every `Entry::Ptlc(PtlcEntry { .. })` constructor.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    Memoless(MemolessEntry),
    Ptlc(PtlcEntry),
    Churn(ChurnEntry),
}

impl Entry {
    /// Stable identifier used for upserts.
    pub fn id(&self) -> String {
        match self {
            Entry::Memoless(m) => format!("thor:{}", m.registration_hash),
            Entry::Ptlc(p) => format!("ptlc:{}", hex::encode(p.swap_id)),
            Entry::Churn(c) => format!("churn:{}", c.route_id),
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

    /// Next unused account-0 subaddress minor index (`>= 1`) across all journaled churns.
    pub fn next_subaddress_index(&self) -> u32 {
        self.entries
            .iter()
            .filter_map(|e| match e {
                Entry::Churn(c) if c.subaddress_major == 0 => Some(c.subaddress_minor),
                _ => None,
            })
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Entries that still need attention after a restart.
    pub fn pending(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| {
            let st = match e {
                Entry::Memoless(m) => m.status,
                Entry::Ptlc(p) => p.status,
                Entry::Churn(c) => c.status,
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

mod opt_hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => super::hex32::serialize(b, s),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        #[derive(Deserialize)]
        struct W(#[serde(with = "super::hex32")] [u8; 32]);
        Ok(Option::<W>::deserialize(d)?.map(|w| w.0))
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
            resume: PtlcResume::default(),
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

    /// A full Alice entry for a real handshake, plus Bob's spend share.
    fn resumable_alice() -> (PtlcEntry, Zeroizing<Scalar>) {
        use crate::pok::Role;
        use crate::swap::PartyKeys;
        let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
        let bob = PartyKeys::generate(Role::Bob, &mut OsRng);
        let p = EdwardsPoint::mul_base(&alice.spend_share()) + EdwardsPoint::mul_base(&bob.spend_share());
        let v = *alice.view_share() + *bob.view_share();
        let addr = MoneroAddress::from_points(Network::Stagenet, &p, &EdwardsPoint::mul_base(&v));
        let Entry::Ptlc(mut e) = ptlc() else { unreachable!() };
        e.s_local = alice.spend_share().to_bytes();
        e.v_local = alice.view_share().to_bytes();
        e.resume.v_counterparty = bob.view_share().to_bytes();
        e.resume.counterparty_spend_pub = bob.spend_pub();
        e.resume.p_swap = p.compress().to_bytes();
        e.resume.shared_address = addr.to_base58();
        e.resume.step = "xmr_locked".into();
        (e, bob.spend_share())
    }

    #[test]
    fn entries_without_resume_fields_still_open() {
        // An entry exactly as the pre-resume code serialized it.
        let old = r#"{"seq":1,"entries":[{"kind":"ptlc","swap_id":"0707070707070707070707070707070707070707070707070707070707070707","role":"alice","s_local":"1111111111111111111111111111111111111111111111111111111111111111","v_local":"2222222222222222222222222222222222222222222222222222222222222222","pda":"PdA","counterparty_sol":"Bob","t1_cancel_start":1000,"t1_claim_reveal_end":2500,"t2_slash_start":20500,"status":"Broadcast"}]}"#;
        let j: Journal = serde_json::from_str(old).unwrap();
        let Entry::Ptlc(p) = &j.entries[0] else { panic!() };
        assert_eq!(p.resume, PtlcResume::default());
        assert_eq!(p.status, SwapStatus::Broadcast);
        // ...and a resumable entry round-trips through seal/open with every field.
        let (mut e, _) = resumable_alice();
        e.resume.lock_output = Some(LockOutput { tx_pubkey: "aa".repeat(32), index_in_tx: 1, one_time_key: "bb".repeat(32), amount_xor: "cc".repeat(8), commitment: "dd".repeat(32), view_tag: Some(7) });
        e.resume.revealed_secret = Some([5; 32]);
        e.resume.amount_piconeros = 42;
        let mut j = Journal::new();
        let blob = j.record_before_broadcast(Entry::Ptlc(e.clone()), &[3; 32], &mut OsRng).unwrap();
        let back = Journal::open(&blob, &[3; 32]).unwrap();
        assert_eq!(back.entries[0], Entry::Ptlc(e));
    }

    #[test]
    fn refund_keys_recover_the_shared_wallet_and_refuse_a_wrong_share() {
        let (e, s_b) = resumable_alice();
        let (keys, net) = e.refund_keys(&s_b.to_bytes()).unwrap();
        assert_eq!(net, Network::Stagenet);
        assert_eq!(keys.address(net).to_base58(), e.resume.shared_address);
        assert_eq!(keys.spend_pub().compress().to_bytes(), e.resume.p_swap);
        // wrong s_b: refused before any key is formed
        assert_eq!(e.refund_keys(&Scalar::from(7u64).to_bytes()).unwrap_err(), Error::KeyMismatch);
        assert_eq!(e.refund_keys(&[0xff; 32]).unwrap_err(), Error::InvalidScalar);
        // a tampered address / P_swap / missing handshake data are refused
        let mut t = e.clone();
        t.resume.v_counterparty = Scalar::from(9u64).to_bytes();
        assert!(matches!(t.refund_keys(&s_b.to_bytes()), Err(Error::Journal(_))));
        let mut t = e.clone();
        t.resume.p_swap = EdwardsPoint::mul_base(&Scalar::from(3u64)).compress().to_bytes();
        assert!(matches!(t.refund_keys(&s_b.to_bytes()), Err(Error::Journal(_))));
        let Entry::Ptlc(bare) = ptlc() else { unreachable!() };
        assert!(matches!(bare.refund_keys(&s_b.to_bytes()), Err(Error::Journal(_))));
        let dbg = format!("{e:?}");
        assert!(!dbg.contains(&hex::encode(e.resume.v_counterparty)));
    }

    #[test]
    fn debug_redacts_secrets() {
        let s = format!("{:?}", ptlc());
        assert!(s.contains("<redacted>") && !s.contains("1111"));
    }
}
