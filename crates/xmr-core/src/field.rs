//! Minimal arithmetic mod p = 2^255 - 19, only what Monero's `ge_fromfe_frombytes_vartime`
//! needs. Elements are kept fully reduced in four little-endian u64 limbs. Variable time:
//! every input it sees is public (hashes of public keys).

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Fe([u64; 4]);

const P: [u64; 4] = [0xffff_ffff_ffff_ffed, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff];

/// (p - 5) / 8
const P_MINUS_5_DIV_8: [u64; 4] = [0xffff_ffff_ffff_fffd, u64::MAX, u64::MAX, 0x0fff_ffff_ffff_ffff];
/// p - 2
const P_MINUS_2: [u64; 4] = [0xffff_ffff_ffff_ffeb, u64::MAX, u64::MAX, 0x7fff_ffff_ffff_ffff];

fn sub_p_if_ge(a: [u64; 4]) -> [u64; 4] {
    let mut t = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d, b1) = a[i].overflowing_sub(P[i]);
        let (d, b2) = d.overflowing_sub(borrow);
        t[i] = d;
        borrow = u64::from(b1 | b2);
    }
    if borrow == 0 {
        t
    } else {
        a
    }
}

/// Reduces any value < 2^256 (< 3p).
fn reduce(a: [u64; 4]) -> [u64; 4] {
    sub_p_if_ge(sub_p_if_ge(a))
}

impl Fe {
    pub const ZERO: Fe = Fe([0; 4]);
    pub const ONE: Fe = Fe([1, 0, 0, 0]);

    pub fn from_u64(n: u64) -> Fe {
        Fe([n, 0, 0, 0])
    }

    /// All 256 bits, reduced mod p (unlike point decoding, the top bit is not dropped).
    pub fn from_bytes_wide(b: &[u8; 32]) -> Fe {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8 bytes"));
        }
        Fe(reduce(l))
    }

    pub fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    /// ref10 `fe_isnegative`: low bit of the canonical encoding.
    pub fn is_negative(self) -> bool {
        self.0[0] & 1 == 1
    }

    pub fn add(self, o: Fe) -> Fe {
        let mut r = [0u64; 4];
        let mut carry = 0u64;
        for (i, limb) in r.iter_mut().enumerate() {
            let (s, c1) = self.0[i].overflowing_add(o.0[i]);
            let (s, c2) = s.overflowing_add(carry);
            *limb = s;
            carry = u64::from(c1 | c2);
        }
        // both < 2^255 so no carry out of the top limb
        Fe(reduce(r))
    }

    pub fn sub(self, o: Fe) -> Fe {
        let mut r = [0u64; 4];
        let mut borrow = 0u64;
        for (i, limb) in r.iter_mut().enumerate() {
            let (d, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (d, b2) = d.overflowing_sub(borrow);
            *limb = d;
            borrow = u64::from(b1 | b2);
        }
        if borrow != 0 {
            let mut carry = 0u64;
            for (i, limb) in r.iter_mut().enumerate() {
                let (s, c1) = limb.overflowing_add(P[i]);
                let (s, c2) = s.overflowing_add(carry);
                *limb = s;
                carry = u64::from(c1 | c2);
            }
        }
        Fe(r)
    }

    pub fn neg(self) -> Fe {
        Fe::ZERO.sub(self)
    }

    pub fn mul(self, o: Fe) -> Fe {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let v = u128::from(t[i + j]) + u128::from(self.0[i]) * u128::from(o.0[j]) + carry;
                t[i + j] = v as u64;
                carry = v >> 64;
            }
            t[i + 4] = carry as u64;
        }
        // 2^256 = 38 mod p
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let v = u128::from(t[i]) + u128::from(t[i + 4]) * 38 + carry;
            r[i] = v as u64;
            carry = v >> 64;
        }
        let mut c = carry * 38;
        for limb in r.iter_mut() {
            let v = u128::from(*limb) + c;
            *limb = v as u64;
            c = v >> 64;
        }
        if c != 0 {
            // wrapped past 2^256: r is now tiny, fold the extra 2^256 in once more
            r[0] += 38;
        }
        Fe(reduce(r))
    }

    pub fn square(self) -> Fe {
        self.mul(self)
    }

    fn pow(self, e: &[u64; 4]) -> Fe {
        let mut acc = Fe::ONE;
        for i in (0..256).rev() {
            acc = acc.square();
            if (e[i / 64] >> (i % 64)) & 1 == 1 {
                acc = acc.mul(self);
            }
        }
        acc
    }

    pub fn invert(self) -> Fe {
        self.pow(&P_MINUS_2)
    }

    /// ref10 `fe_divpowm1`: `u * v^3 * (u * v^7)^((p - 5) / 8)`.
    pub fn divpowm1(u: Fe, v: Fe) -> Fe {
        let v3 = v.square().mul(v);
        let uv7 = v3.square().mul(v).mul(u);
        uv7.pow(&P_MINUS_5_DIV_8).mul(v3).mul(u)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_identities() {
        let a = Fe::from_bytes_wide(&[0xff; 32]);
        // 2^256 - 1 mod p = 37 + (2^255 - 19) ... = 2^256 - 1 - 2p = 37
        assert_eq!(a, Fe::from_u64(37));
        let b = Fe::from_u64(123_456_789);
        assert_eq!(b.mul(b.invert()), Fe::ONE);
        assert_eq!(b.add(b.neg()), Fe::ZERO);
        assert_eq!(Fe::ZERO.neg(), Fe::ZERO);
        let m1 = Fe::ONE.neg();
        assert_eq!(m1.mul(m1), Fe::ONE);
        assert_eq!(m1.add(Fe::from_u64(2)), Fe::ONE);
        let p = Fe(P);
        assert_eq!(Fe(reduce(p.0)), Fe::ZERO);
    }
}
