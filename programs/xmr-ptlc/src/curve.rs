//! Ed25519 checks on top of the native `CURVE25519_EDWARDS` syscalls.

const OP_ADD: u64 = 0;
const OP_MUL: u64 = 2;

/// L = 2^252 + 27742317777372353535851937790883648493, little-endian.
pub const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
/// L - 1, little-endian (canonical, so the MUL syscall accepts it).
pub const L_MINUS_1_BYTES: [u8; 32] = [
    0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];
/// p = 2^255 - 19, little-endian.
const P_BYTES: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
/// Compressed Edwards identity (0, 1).
pub const IDENTITY: [u8; 32] = {
    let mut b = [0u8; 32];
    b[0] = 1;
    b
};
/// Compressed Ed25519 basepoint G.
pub const BASEPOINT: [u8; 32] = [
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
];

/// Unsigned little-endian `a < b`.
#[inline(always)]
fn lt_le(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut i = 32;
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

/// `0 < s < L`, strict compare, no reduction.
#[inline(never)]
pub fn is_canonical_nonzero_scalar(s: &[u8; 32]) -> bool {
    *s != [0u8; 32] && lt_le(s, &L_BYTES)
}

/// Canonical point encoding: `y < p` and `y != 1`. Rejects every non-canonical
/// alias accepted by decompression (`y ≥ p`, and the sign-bit-set identity
/// `[1,0,…,0,0x80]`, which decodes to 𝒪). The order-2 point `y = p-1` is left
/// to the subgroup check. With canonical encodings, byte equality of compressed
/// points is exactly point equality.
#[inline(always)]
fn is_canonical_encoding(p: &[u8; 32]) -> bool {
    let mut y = *p;
    y[31] &= 0x7f;
    lt_le(&y, &P_BYTES) && y != IDENTITY
}

#[cfg(target_os = "solana")]
mod sys {
    use pinocchio::syscalls::{sol_curve_group_op, sol_curve_validate_point};

    /// `curve_id` for Edwards25519 in `sol_curve_*` syscalls.
    const CURVE25519_EDWARDS: u64 = 0;

    #[inline(always)]
    pub fn validate(p: &[u8; 32]) -> bool {
        let mut r = 0u8;
        unsafe { sol_curve_validate_point(CURVE25519_EDWARDS, p.as_ptr(), &mut r) == 0 }
    }

    #[inline(always)]
    pub fn group_op(op: u64, l: &[u8; 32], r: &[u8; 32]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        let rc = unsafe {
            sol_curve_group_op(CURVE25519_EDWARDS, op, l.as_ptr(), r.as_ptr(), out.as_mut_ptr())
        };
        if rc == 0 { Some(out) } else { None }
    }
}

#[cfg(not(target_os = "solana"))]
mod sys {
    // The on-chain program is only ever executed as SBF; the host build exists
    // so constants and pure-byte helpers can be unit-tested. Curve ops are
    // exercised end-to-end in LiteSVM (apps/swap-sim).
    pub fn validate(_p: &[u8; 32]) -> bool {
        unimplemented!("curve syscalls are SBF-only")
    }
    pub fn group_op(_op: u64, _l: &[u8; 32], _r: &[u8; 32]) -> Option<[u8; 32]> {
        unimplemented!("curve syscalls are SBF-only")
    }
}

/// `a + b` via the ADD syscall.
#[inline(always)]
pub fn add(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    sys::group_op(OP_ADD, a, b)
}

/// `s·P` via the MUL syscall (rejects non-canonical `s`).
#[inline(always)]
pub fn mul(s: &[u8; 32], p: &[u8; 32]) -> Option<[u8; 32]> {
    sys::group_op(OP_MUL, s, p)
}

/// `P` is a canonically encoded point of exact order L:
/// canonical encoding, `validate_point`, `P ≠ 𝒪`, and `(L-1)·P + P = 𝒪`
/// (L prime and P ≠ 𝒪 ⇒ ord(P) = L, i.e. no cofactor-8 torsion component).
pub fn is_prime_order_point(p: &[u8; 32]) -> bool {
    if !is_canonical_encoding(p) || !sys::validate(p) || *p == IDENTITY {
        return false;
    }
    match mul(&L_MINUS_1_BYTES, p) {
        Some(q) => add(&q, p) == Some(IDENTITY),
        None => false,
    }
}

/// `s·G == expected` (caller has already checked `s` is canonical, non-zero).
#[inline(never)]
pub fn dlog_matches(s: &[u8; 32], expected: &[u8; 32]) -> bool {
    mul(s, &BASEPOINT).as_ref() == Some(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scalar_bounds() {
        assert!(!is_canonical_nonzero_scalar(&[0u8; 32]));
        assert!(!is_canonical_nonzero_scalar(&L_BYTES));
        assert!(is_canonical_nonzero_scalar(&L_MINUS_1_BYTES));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(is_canonical_nonzero_scalar(&one));
        let mut l_plus_1 = L_BYTES;
        l_plus_1[0] += 1;
        assert!(!is_canonical_nonzero_scalar(&l_plus_1));
        assert!(!is_canonical_nonzero_scalar(&[0xff; 32]));
    }

    #[test]
    fn l_minus_1_is_l_minus_1() {
        let mut x = L_MINUS_1_BYTES;
        x[0] += 1;
        assert_eq!(x, L_BYTES);
    }

    #[test]
    fn encoding_canonicity() {
        assert!(!is_canonical_encoding(&IDENTITY));
        let mut neg_zero_identity = IDENTITY;
        neg_zero_identity[31] = 0x80;
        assert!(!is_canonical_encoding(&neg_zero_identity));
        assert!(!is_canonical_encoding(&P_BYTES));
        assert!(is_canonical_encoding(&BASEPOINT));
    }
}
