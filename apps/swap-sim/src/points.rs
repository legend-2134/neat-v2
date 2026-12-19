//! Lift the Lean group model to real Ed25519 bytes (off-chain, test side only).
//!
//! Lean `Point.sub k` (k < L) is `k·G`; `Point.torsion k ord` is `k·G + T` with
//! `T` of exact order `ord ∈ {2,4,8}`; `Point.offCurve` is a 32-byte string that
//! does not decompress.

use curve25519_dalek::{
    constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION},
    edwards::CompressedEdwardsY,
    traits::IsIdentity,
    EdwardsPoint, Scalar,
};
use num_bigint::BigUint;
use serde_json::Value;

/// Little-endian 32 bytes of a decimal integer `< 2^256`.
pub fn dec_to_le32(dec: &str) -> [u8; 32] {
    let n: BigUint = dec.parse().expect("decimal");
    let bytes = n.to_bytes_le();
    assert!(bytes.len() <= 32, "scalar does not fit 32 bytes");
    let mut out = [0u8; 32];
    out[..bytes.len()].copy_from_slice(&bytes);
    out
}

/// `k·G` for `k < L` given as decimal.
pub fn mul_g_dec(dec: &str) -> EdwardsPoint {
    let k = Scalar::from_canonical_bytes(dec_to_le32(dec)).into_option().expect("k < L");
    ED25519_BASEPOINT_POINT * k
}

/// A torsion point of exact order `ord`.
pub fn torsion(ord: u64) -> EdwardsPoint {
    let t = match ord {
        8 => EIGHT_TORSION[1],
        4 => EIGHT_TORSION[2],
        2 => EIGHT_TORSION[4],
        _ => panic!("unsupported torsion order {ord}"),
    };
    debug_assert!(!t.is_identity());
    t
}

/// 32 bytes that fail to decompress (deterministic).
pub fn off_curve_bytes() -> [u8; 32] {
    for i in 2u8..=255 {
        let mut b = [0u8; 32];
        b[0] = i;
        if CompressedEdwardsY(b).decompress().is_none() {
            return b;
        }
    }
    unreachable!()
}

pub fn lift_point(v: &Value) -> [u8; 32] {
    match v["kind"].as_str().unwrap() {
        "sub" => mul_g_dec(v["k"].as_str().unwrap()).compress().to_bytes(),
        "torsion" => {
            let p = mul_g_dec(v["k"].as_str().unwrap()) + torsion(v["ord"].as_u64().unwrap());
            p.compress().to_bytes()
        }
        "offCurve" => off_curve_bytes(),
        k => panic!("unknown point kind {k}"),
    }
}
