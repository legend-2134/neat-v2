//! CryptoNote / RingCT (v2 compact amounts) output creation and view-key verification.
//!
//! Sender: `R = rG`, `D = 8rV`, `h = H_s(D || varint(i))`, `P_out = hG + P`,
//! `view_tag = keccak("view_tag" || D || varint(i))[0]`,
//! `amount_xor = amount ^ keccak("amount" || h)[..8]`, `mask = H_s("commitment_mask" || h)`,
//! `C = mask*G + amount*H`. Receiver recomputes `D = 8vR`, uses the view tag as a fast
//! filter, then checks everything exactly.

use core::fmt;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use zeroize::Zeroizing;

use crate::crypto::{derivation_to_scalar, derive_view_tag};
use crate::monero::{hash_to_scalar_parts, keccak256_parts};
use crate::{Error, Result};

/// Monero's second Pedersen generator `H` (compressed).
pub const H_POINT_BYTES: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

pub fn h_point() -> EdwardsPoint {
    CompressedEdwardsY(H_POINT_BYTES)
        .decompress()
        .expect("H is a valid point")
}

/// Pedersen commitment `mask*G + amount*H`.
pub fn commit(mask: &Scalar, amount: u64) -> EdwardsPoint {
    EdwardsPoint::vartime_double_scalar_mul_basepoint(&Scalar::from(amount), &h_point(), mask)
}

/// A transaction output as seen on chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOutput {
    pub tx_pubkey: [u8; 32],
    pub index: u64,
    pub one_time_key: [u8; 32],
    pub amount_xor: [u8; 8],
    pub commitment: [u8; 32],
    pub height: u64,
    /// `None` for pre-HF15 (untagged) outputs; [`create_output`] always sets it.
    pub view_tag: Option<u8>,
}

fn shared_scalar(derivation: &[u8; 32], index: u64) -> Zeroizing<Scalar> {
    Zeroizing::new(derivation_to_scalar(derivation, index))
}

fn amount_pad(h: &Scalar) -> [u8; 8] {
    let k = keccak256_parts(&[b"amount", h.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&k[..8]);
    out
}

fn commitment_mask(h: &Scalar) -> Zeroizing<Scalar> {
    Zeroizing::new(hash_to_scalar_parts(&[b"commitment_mask", h.as_bytes()]))
}

fn xor8(a: [u8; 8], b: [u8; 8]) -> [u8; 8] {
    core::array::from_fn(|i| a[i] ^ b[i])
}

/// Creates output `index` of a transaction with secret key `r` paying `amount` to `(spend_pub, view_pub)`.
pub fn create_output(
    tx_secret: &Scalar,
    spend_pub: &EdwardsPoint,
    view_pub: &EdwardsPoint,
    index: u64,
    amount: u64,
    height: u64,
) -> TxOutput {
    let derivation = Zeroizing::new((tx_secret * view_pub).mul_by_cofactor().compress().to_bytes());
    let h = shared_scalar(&derivation, index);
    let one_time = EdwardsPoint::mul_base(&h) + spend_pub;
    let mask = commitment_mask(&h);
    TxOutput {
        tx_pubkey: EdwardsPoint::mul_base(tx_secret).compress().to_bytes(),
        index,
        one_time_key: one_time.compress().to_bytes(),
        amount_xor: xor8(amount.to_le_bytes(), amount_pad(&h)),
        commitment: commit(&mask, amount).compress().to_bytes(),
        height,
        view_tag: Some(derive_view_tag(&derivation, index)),
    }
}

/// Output that passed ownership + exact commitment verification.
#[derive(Clone)]
pub struct ScannedOutput {
    pub output: TxOutput,
    pub amount: u64,
    pub mask: Zeroizing<Scalar>,
    shared: Zeroizing<Scalar>,
}

impl fmt::Debug for ScannedOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScannedOutput")
            .field("output", &self.output)
            .field("amount", &self.amount)
            .finish_non_exhaustive()
    }
}

impl ScannedOutput {
    /// One-time spend key `x_out = H_s(D||i) + x`, verified against `P_out`.
    /// Requires the full spend key; a view-only watcher cannot call this successfully.
    pub fn one_time_spend_key(&self, spend_secret: &Scalar) -> Result<Zeroizing<Scalar>> {
        let x = Zeroizing::new(*self.shared + spend_secret);
        if EdwardsPoint::mul_base(&x).compress().to_bytes() == self.output.one_time_key {
            Ok(x)
        } else {
            Err(Error::KeyMismatch)
        }
    }
}

/// Scans `out` with the private view key: checks ownership against `spend_pub`, decrypts the
/// amount, and recomputes the Pedersen commitment exactly.
pub fn scan_output(view_secret: &Scalar, spend_pub: &EdwardsPoint, out: &TxOutput) -> Result<ScannedOutput> {
    // Monero accepts tx pubkeys with a torsion component; the cofactor-8 derivation
    // below clears it, so only a canonical decodable, non-identity R is required.
    let r = CompressedEdwardsY(out.tx_pubkey).decompress().ok_or(Error::InvalidPoint)?;
    if r.compress().to_bytes() != out.tx_pubkey || r.is_identity() {
        return Err(Error::InvalidPoint);
    }
    let derivation = Zeroizing::new((view_secret * r).mul_by_cofactor().compress().to_bytes());
    // fast filter: one keccak rejects ~255/256 foreign outputs before decoding P_out
    if out.view_tag.is_some_and(|t| t != derive_view_tag(&derivation, out.index)) {
        return Err(Error::NotOurOutput);
    }
    let p_out = CompressedEdwardsY(out.one_time_key)
        .decompress()
        .ok_or(Error::InvalidPoint)?;
    let h = shared_scalar(&derivation, out.index);
    if p_out - EdwardsPoint::mul_base(&h) != *spend_pub {
        return Err(Error::NotOurOutput);
    }
    let amount = u64::from_le_bytes(xor8(out.amount_xor, amount_pad(&h)));
    let mask = commitment_mask(&h);
    if commit(&mask, amount).compress().to_bytes() != out.commitment {
        return Err(Error::CommitmentMismatch);
    }
    Ok(ScannedOutput { output: *out, amount, mask, shared: h })
}

/// Confirmation policy. `tip_height` is the height of the latest block; an output mined in the
/// tip block has one confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirmations {
    pub required: u64,
}

impl Default for Confirmations {
    fn default() -> Self {
        // Monero's standard spendable-age lock.
        Self { required: 10 }
    }
}

impl Confirmations {
    pub fn count(tip_height: u64, output_height: u64) -> u64 {
        if tip_height >= output_height {
            tip_height - output_height + 1
        } else {
            0
        }
    }

    pub fn is_final(&self, tip_height: u64, output_height: u64) -> bool {
        Self::count(tip_height, output_height) >= self.required
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scalar::{decode_prime_order_point, random_nonzero_scalar};
    use crate::swap::reconstruct_spend_key;
    use rand_core::OsRng;

    struct Fixture {
        s_a: Zeroizing<Scalar>,
        s_b: Zeroizing<Scalar>,
        v: Zeroizing<Scalar>,
        p_swap: EdwardsPoint,
        v_pub: EdwardsPoint,
    }

    fn fixture() -> Fixture {
        let s_a = random_nonzero_scalar(&mut OsRng);
        let s_b = random_nonzero_scalar(&mut OsRng);
        let v = random_nonzero_scalar(&mut OsRng);
        let p_swap = EdwardsPoint::mul_base(&s_a) + EdwardsPoint::mul_base(&s_b);
        let v_pub = EdwardsPoint::mul_base(&v);
        Fixture { s_a, s_b, v, p_swap, v_pub }
    }

    #[test]
    fn torsioned_tx_pubkey_still_scans() {
        // Monero accepts R with a torsion component; 8·v·R clears it.
        let f = fixture();
        let r = random_nonzero_scalar(&mut OsRng);
        let mut out = create_output(&r, &f.p_swap, &f.v_pub, 0, 42, 1);
        let t = curve25519_dalek::constants::EIGHT_TORSION[1];
        out.tx_pubkey = (EdwardsPoint::mul_base(&r) + t).compress().to_bytes();
        let scanned = scan_output(&f.v, &f.p_swap, &out).unwrap();
        assert_eq!(scanned.amount, 42);
    }

    #[test]
    fn h_point_is_prime_order_and_distinct_from_g() {
        let h = decode_prime_order_point(&H_POINT_BYTES).unwrap();
        assert_ne!(h, curve25519_dalek::constants::ED25519_BASEPOINT_POINT);
    }

    #[test]
    fn create_and_scan_multiple_indices() {
        let f = fixture();
        let r = random_nonzero_scalar(&mut OsRng);
        for (i, amt) in [(0u64, 1u64), (1, 123_456_789_012), (200, u64::MAX)] {
            let out = create_output(&r, &f.p_swap, &f.v_pub, i, amt, 100);
            let scanned = scan_output(&f.v, &f.p_swap, &out).unwrap();
            assert_eq!(scanned.amount, amt);
            let x = reconstruct_spend_key(&f.s_a, &f.s_b, &f.p_swap).unwrap();
            let x_out = scanned.one_time_spend_key(&x).unwrap();
            assert_eq!(EdwardsPoint::mul_base(&x_out).compress().to_bytes(), out.one_time_key);
        }
    }

    #[test]
    fn view_only_watcher_cannot_spend() {
        let f = fixture();
        let r = random_nonzero_scalar(&mut OsRng);
        let out = create_output(&r, &f.p_swap, &f.v_pub, 0, 5_000_000_000_000, 1);
        let scanned = scan_output(&f.v, &f.p_swap, &out).unwrap();
        assert_eq!(scanned.amount, 5_000_000_000_000);
        // watcher holds v and only one spend share
        assert_eq!(scanned.one_time_spend_key(&f.v).map(|_| ()), Err(Error::KeyMismatch));
        assert_eq!(scanned.one_time_spend_key(&f.s_a).map(|_| ()), Err(Error::KeyMismatch));
    }

    #[test]
    fn wrong_view_key_or_spend_key_fails() {
        let f = fixture();
        let r = random_nonzero_scalar(&mut OsRng);
        let out = create_output(&r, &f.p_swap, &f.v_pub, 3, 42, 1);
        let wrong_v = random_nonzero_scalar(&mut OsRng);
        assert_eq!(scan_output(&wrong_v, &f.p_swap, &out).map(|_| ()), Err(Error::NotOurOutput));
        let other_p = EdwardsPoint::mul_base(&f.s_a);
        assert_eq!(scan_output(&f.v, &other_p, &out).map(|_| ()), Err(Error::NotOurOutput));
        let mut wrong_index = out;
        wrong_index.index = 4;
        assert_eq!(scan_output(&f.v, &f.p_swap, &wrong_index).map(|_| ()), Err(Error::NotOurOutput));
    }

    #[test]
    fn tampered_amount_or_commitment_fails() {
        let f = fixture();
        let r = random_nonzero_scalar(&mut OsRng);
        let out = create_output(&r, &f.p_swap, &f.v_pub, 0, 1_000, 1);
        let mut t = out;
        t.amount_xor[0] ^= 1;
        assert_eq!(scan_output(&f.v, &f.p_swap, &t).map(|_| ()), Err(Error::CommitmentMismatch));
        let mut t = out;
        t.commitment = commit(&Scalar::from(7u64), 1_000).compress().to_bytes();
        assert_eq!(scan_output(&f.v, &f.p_swap, &t).map(|_| ()), Err(Error::CommitmentMismatch));
        // a commitment to a larger amount with the right mask is also rejected
        let scanned = scan_output(&f.v, &f.p_swap, &out).unwrap();
        let mut t = out;
        t.commitment = commit(&scanned.mask, 1_001).compress().to_bytes();
        assert_eq!(scan_output(&f.v, &f.p_swap, &t).map(|_| ()), Err(Error::CommitmentMismatch));
    }

    #[test]
    fn view_tag_filters_and_untagged_outputs_still_scan() {
        let f = fixture();
        let r = random_nonzero_scalar(&mut OsRng);
        let out = create_output(&r, &f.p_swap, &f.v_pub, 7, 99, 1);
        let d = (*r * f.v_pub).mul_by_cofactor().compress().to_bytes();
        assert_eq!(out.view_tag, Some(derive_view_tag(&d, 7)));
        let mut wrong = out;
        wrong.view_tag = out.view_tag.map(|t| t ^ 1);
        assert_eq!(scan_output(&f.v, &f.p_swap, &wrong).map(|_| ()), Err(Error::NotOurOutput));
        let mut legacy = out;
        legacy.view_tag = None;
        assert_eq!(scan_output(&f.v, &f.p_swap, &legacy).unwrap().amount, 99);
    }

    #[test]
    fn confirmations() {
        let c = Confirmations::default();
        assert_eq!(Confirmations::count(100, 100), 1);
        assert_eq!(Confirmations::count(99, 100), 0);
        assert_eq!(Confirmations::count(109, 100), 10);
        assert!(!c.is_final(108, 100));
        assert!(c.is_final(109, 100));
    }
}
