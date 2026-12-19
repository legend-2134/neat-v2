//! Group order constants, canonical scalar parsing and strict point decoding.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, Result};

/// Little-endian bytes of L = 2^252 + 27742317777372353535851937790883648493.
pub const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Little-endian bytes of L - 1, the largest canonical scalar.
pub const L_MINUS_1_BYTES: [u8; 32] = [
    0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Strict little-endian `a < b` on 32-byte integers (no reduction).
fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// Parses `bytes` as a scalar in (0, L). Rejects zero and anything >= L; never reduces.
pub fn canonical_nonzero(bytes: &[u8; 32]) -> Option<Scalar> {
    if bytes.iter().all(|&b| b == 0) || !lt_le(bytes, &L_BYTES) {
        return None;
    }
    Option::from(Scalar::from_canonical_bytes(*bytes))
}

/// Uniform scalar in (0, L), sampled from 64 bytes of CSPRNG output.
pub fn random_nonzero_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Zeroizing<Scalar> {
    let mut wide = [0u8; 64];
    loop {
        rng.fill_bytes(&mut wide);
        let s = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
        if *s != Scalar::ZERO {
            wide.zeroize();
            return s;
        }
    }
}

/// Decodes a compressed point and requires: canonical encoding, not identity, torsion-free.
pub fn decode_prime_order_point(bytes: &[u8; 32]) -> Result<EdwardsPoint> {
    let p = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(Error::InvalidPoint)?;
    if p.compress().as_bytes() != bytes {
        return Err(Error::InvalidPoint);
    }
    if p.is_identity() {
        return Err(Error::IdentityPoint);
    }
    if !p.is_torsion_free() {
        return Err(Error::TorsionPoint);
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::constants::EIGHT_TORSION;
    use rand_core::OsRng;

    #[test]
    #[allow(deprecated)]
    fn l_matches_dalek() {
        assert_eq!(curve25519_dalek::constants::BASEPOINT_ORDER.to_bytes(), L_BYTES);
    }

    #[test]
    fn l_minus_one_is_minus_one() {
        let s = Scalar::from_canonical_bytes(L_MINUS_1_BYTES).unwrap();
        assert_eq!(s, -Scalar::ONE);
        assert_eq!(s + Scalar::ONE, Scalar::ZERO);
    }

    #[test]
    fn canonical_bounds() {
        assert!(canonical_nonzero(&[0u8; 32]).is_none());
        assert!(canonical_nonzero(&L_BYTES).is_none());
        assert_eq!(canonical_nonzero(&L_MINUS_1_BYTES), Some(-Scalar::ONE));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert_eq!(canonical_nonzero(&one), Some(Scalar::ONE));
        let mut l_plus_1 = L_BYTES;
        l_plus_1[0] += 1;
        assert!(canonical_nonzero(&l_plus_1).is_none());
        assert!(canonical_nonzero(&[0xff; 32]).is_none());
        // differs from L only in a high byte: must still be compared, not reduced
        let mut hi = L_MINUS_1_BYTES;
        hi[30] = 1;
        assert!(canonical_nonzero(&hi).is_none());
    }

    #[test]
    fn random_is_nonzero_and_distinct() {
        let a = random_nonzero_scalar(&mut OsRng);
        let b = random_nonzero_scalar(&mut OsRng);
        assert_ne!(*a, Scalar::ZERO);
        assert_ne!(*a, *b);
        assert!(canonical_nonzero(&a.to_bytes()).is_some());
    }

    #[test]
    fn strict_point_decoding() {
        let g = EdwardsPoint::mul_base(&Scalar::from(7u64));
        assert_eq!(decode_prime_order_point(g.compress().as_bytes()).unwrap(), g);
        let id = EdwardsPoint::default().compress();
        assert_eq!(decode_prime_order_point(id.as_bytes()), Err(Error::IdentityPoint));
        let tors = (g + EIGHT_TORSION[1]).compress();
        assert_eq!(decode_prime_order_point(tors.as_bytes()), Err(Error::TorsionPoint));
        let small = EIGHT_TORSION[4].compress();
        assert!(decode_prime_order_point(small.as_bytes()).is_err());
        // y = p + 1 is a non-canonical encoding of the identity's y = 1
        let mut noncanon = [0xffu8; 32];
        noncanon[0] = 0xee;
        noncanon[31] = 0x7f;
        assert_eq!(decode_prime_order_point(&noncanon), Err(Error::InvalidPoint));
    }
}
