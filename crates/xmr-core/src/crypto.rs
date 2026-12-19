//! CryptoNote primitives with Monero's exact byte semantics (`src/crypto/crypto.cpp`):
//! key derivation, stealth output keys, view tags, `hash_to_ec` and key images.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroizing;

use crate::field::Fe;
use crate::monero::{hash_to_scalar_parts, keccak256, keccak256_parts, write_varint};

/// Monero `ge_frombytes_vartime`: canonical y, on the curve, and no "negative zero" x.
/// Torsion components are allowed (this is `check_key`, not a prime-order check).
pub fn decode_point(bytes: &[u8; 32]) -> Option<EdwardsPoint> {
    let p = CompressedEdwardsY(*bytes).decompress()?;
    (p.compress().as_bytes() == bytes).then_some(p)
}

/// Monero `check_key`.
pub fn check_key(bytes: &[u8; 32]) -> bool {
    decode_point(bytes).is_some()
}

/// Monero `sc_check`: canonical scalar (< l).
pub fn check_scalar(bytes: &[u8; 32]) -> bool {
    bool::from(Scalar::from_canonical_bytes(*bytes).is_some())
}

/// Monero `secret_key_to_public_key`: fails on a non-canonical secret.
pub fn secret_key_to_public_key(sec: &[u8; 32]) -> Option<EdwardsPoint> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(*sec)).map(|s| EdwardsPoint::mul_base(&s))
}

/// `D = 8 * sec * pub`.
pub fn generate_key_derivation(public: &[u8; 32], sec: &Scalar) -> Option<EdwardsPoint> {
    decode_point(public).map(|p| (sec * p).mul_by_cofactor())
}

/// `H_s(D || varint(index))`.
pub fn derivation_to_scalar(derivation: &[u8; 32], index: u64) -> Scalar {
    let mut buf = Zeroizing::new(Vec::with_capacity(42));
    buf.extend_from_slice(derivation);
    write_varint(index, &mut buf);
    hash_to_scalar_parts(&[&buf])
}

/// One-time output key `H_s(D || i)*G + base`.
pub fn derive_public_key(derivation: &[u8; 32], index: u64, base: &[u8; 32]) -> Option<EdwardsPoint> {
    let b = decode_point(base)?;
    Some(EdwardsPoint::mul_base(&derivation_to_scalar(derivation, index)) + b)
}

/// One-time output secret `H_s(D || i) + base`.
pub fn derive_secret_key(derivation: &[u8; 32], index: u64, base: &Scalar) -> Scalar {
    derivation_to_scalar(derivation, index) + base
}

/// `keccak("view_tag" || D || varint(i))[0]`.
pub fn derive_view_tag(derivation: &[u8; 32], index: u64) -> u8 {
    let mut idx = Vec::with_capacity(10);
    write_varint(index, &mut idx);
    keccak256_parts(&[b"view_tag", derivation, &idx])[0]
}

// ---------------------------------------------------------------- hash_to_ec

const A: u64 = 486_662;

// From src/crypto/crypto-ops-data.c, converted from ref10 limbs to canonical little-endian bytes.
/// fe_fffb1 = sqrt(-2 * A * (A + 2))
const FFFB1: [u8; 32] = hex32("ee411c327569a7228d732ab9a80494d1e319fb4137c5a920171bd6daeffb717e");
/// fe_fffb2 = sqrt(2 * A * (A + 2))
const FFFB2: [u8; 32] = hex32("e09a7c608364ded2dff756044603de51be5f16c0b751d491f62c5a040a1e064d");
/// fe_fffb3 = sqrt(-sqrt(-1) * A * (A + 2))
const FFFB3: [u8; 32] = hex32("662c3017877d1b58294296a54eff2440eda20d3f404695b8ef08c2140d114a67");
/// fe_fffb4 = sqrt(sqrt(-1) * A * (A + 2))
const FFFB4: [u8; 32] = hex32("8691b3b603193d85494a3fa108fc46ee2e43f77e88f4c026f9db671003f3431a");
/// fe_sqrtm1 = sqrt(-1)
const SQRTM1: [u8; 32] = hex32("b0a00e4a271beec478e42fad0618432fa7d7fb3d99004d2b0bdfc14f8024832b");

const fn hex32(s: &str) -> [u8; 32] {
    const fn nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("bad hex"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

fn fe(b: &[u8; 32]) -> Fe {
    Fe::from_bytes_wide(b)
}

/// Monero `ge_fromfe_frombytes_vartime` followed by `ge_tobytes` (upstream test name:
/// `hash_to_point`). Maps 32 bytes to a curve point (not cofactor-cleared).
pub fn ge_fromfe_frombytes(s: &[u8; 32]) -> [u8; 32] {
    let u = Fe::from_bytes_wide(s);
    let v = u.square().add(u.square()); // 2u^2
    let w = v.add(Fe::ONE); // 2u^2 + 1
    let ma = Fe::from_u64(A).neg();
    let ma2 = Fe::from_u64(A * A).neg();
    let x = w.square().add(ma2.mul(v)); // w^2 - 2A^2u^2
    let mut rx = Fe::divpowm1(w, x);
    let mut xx = rx.square().mul(x);
    let mut z = ma;
    let sign;
    if !w.sub(xx).is_zero() {
        if !w.add(xx).is_zero() {
            // negative branch
            xx = xx.mul(fe(&SQRTM1));
            rx = if !w.sub(xx).is_zero() { rx.mul(fe(&FFFB3)) } else { rx.mul(fe(&FFFB4)) };
            sign = true;
        } else {
            rx = rx.mul(fe(&FFFB1)).mul(u);
            z = z.mul(v);
            sign = false;
        }
    } else {
        rx = rx.mul(fe(&FFFB2)).mul(u);
        z = z.mul(v);
        sign = false;
    }
    if rx.is_negative() != sign {
        rx = rx.neg();
    }
    let rz = z.add(w);
    let ry = z.sub(w);
    let rx = rx.mul(rz);
    // ge_tobytes
    let inv = rz.invert();
    let ax = rx.mul(inv);
    let mut out = ry.mul(inv).to_bytes();
    out[31] ^= u8::from(ax.is_negative()) << 7;
    out
}

/// Monero `hash_to_ec` (upstream now `biased_hash_to_ec`): `8 * ge_fromfe(keccak(key))`.
pub fn hash_to_ec(key: &[u8; 32]) -> EdwardsPoint {
    let p = CompressedEdwardsY(ge_fromfe_frombytes(&keccak256(key)))
        .decompress()
        .expect("ge_fromfe_frombytes yields a curve point");
    p.mul_by_cofactor()
}

/// `H_p(P)` for a point.
pub fn hash_to_point(p: &EdwardsPoint) -> EdwardsPoint {
    hash_to_ec(p.compress().as_bytes())
}

/// Key image `I = x * H_p(P)`.
pub fn key_image(x: &Scalar, p: &EdwardsPoint) -> EdwardsPoint {
    x * hash_to_point(p)
}

/// Monero `generate_key_image(pub, sec)` on the raw public key bytes.
pub fn generate_key_image(public: &[u8; 32], sec: &Scalar) -> EdwardsPoint {
    sec * hash_to_ec(public)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_constants_square_correctly() {
        let a = Fe::from_u64(A);
        let a_a2 = a.mul(Fe::from_u64(A + 2));
        let two = Fe::from_u64(2);
        let i = fe(&SQRTM1);
        assert_eq!(i.square(), Fe::ONE.neg());
        assert_eq!(fe(&FFFB1).square(), two.mul(a_a2).neg());
        assert_eq!(fe(&FFFB2).square(), two.mul(a_a2));
        assert_eq!(fe(&FFFB3).square(), i.mul(a_a2).neg());
        assert_eq!(fe(&FFFB4).square(), i.mul(a_a2));
    }

    #[test]
    fn key_image_matches_generate_key_image() {
        let x = Scalar::from(987_654_321u64);
        let p = EdwardsPoint::mul_base(&x);
        assert_eq!(key_image(&x, &p), generate_key_image(p.compress().as_bytes(), &x));
        assert!(hash_to_point(&p).is_torsion_free());
    }
}
