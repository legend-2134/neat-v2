//! The program's hand-written curve constants and layout, checked against
//! curve25519-dalek (zero chance of byte-order errors).

use curve25519_dalek::{constants, edwards::CompressedEdwardsY, traits::Identity, EdwardsPoint, Scalar};
use xmr_ptlc::curve::{BASEPOINT, IDENTITY, L_BYTES, L_MINUS_1_BYTES};

#[test]
fn l_matches_dalek_basepoint_order() {
    // Independent derivation from the decimal definition...
    let l: num_bigint::BigUint =
        (num_bigint::BigUint::from(1u8) << 252u32) + "27742317777372353535851937790883648493".parse::<num_bigint::BigUint>().unwrap();
    let mut le = l.to_bytes_le();
    le.resize(32, 0);
    assert_eq!(L_BYTES.to_vec(), le);
    // ...and dalek's constant.
    #[allow(deprecated)]
    let dalek_l = constants::BASEPOINT_ORDER.to_bytes();
    assert_eq!(L_BYTES, dalek_l);
}

#[test]
fn l_minus_1_is_minus_one_and_canonical() {
    let s = Scalar::from_canonical_bytes(L_MINUS_1_BYTES).into_option().expect("canonical");
    assert_eq!(s, -Scalar::ONE);
    // (L-1)·G + G = O
    let g = constants::ED25519_BASEPOINT_POINT;
    assert_eq!(g * s + g, EdwardsPoint::identity());
}

#[test]
fn basepoint_and_identity_encodings() {
    assert_eq!(BASEPOINT, constants::ED25519_BASEPOINT_COMPRESSED.to_bytes());
    assert_eq!(IDENTITY, EdwardsPoint::identity().compress().to_bytes());
    assert_eq!(CompressedEdwardsY(IDENTITY).decompress().unwrap(), EdwardsPoint::identity());
}

#[test]
fn escrow_layout_is_232_bytes() {
    assert_eq!(xmr_ptlc::state::ESCROW_LEN, 232);
    assert_eq!(swap_sim::chain::ESCROW_LEN, xmr_ptlc::state::ESCROW_LEN);
}
