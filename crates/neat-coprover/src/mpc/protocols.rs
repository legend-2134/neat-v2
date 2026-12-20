//! Real 3-Party Rep3 MPC protocols over `MtlsMesh`:
//! - Arithmetic Rep3 (`mul`, `mul_vec`, `reshare_vec`, `open`, `open_vec`, `rand_share`)
//! - Binary Rep3 (`bin_and_vec`, 256-bit Kogge-Stone parallel-prefix `a2b_many`, 1-round `bit_inject_many`)
//! - Circomlib-exact in-MPC `Poseidon(2)`, `Poseidon(3)`, `Poseidon(5)`
//! - Stage 2A-1: Oblivious Shield Scan (`eq_public_many`)
//! - Stage 2A-2 + Hard Compliance Gate: Oblivious 16-Level Merkle Witness + Mandatory PPOI Clean-Set Check (2D `256×256` tensor)
//! - Stage 2B: In-MPC BabyJubJub EdDSA `sighash` signing (`F_p ↔ F_l` cross-field)

use crate::bjj::{BabyJubFr, BjjPoint};
use crate::merkle::{MERKLE_DEPTH, ShieldRecord};
use crate::mpc::net::{MtlsMesh, PartyId};
use crate::poseidon::{tables, PoseidonParams};
use crate::types::Rep3Share;
use ark_bn254::Fr as Bn254Fr;
use ark_ff::{BigInt, One, PrimeField, Zero};
use ark_serialize::CanonicalSerialize;

/// 256-bit unsigned integer represented as 4 little-endian `u64` limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct U256Limbs(pub [u64; 4]);

impl U256Limbs {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const ALL_ONES: Self = Self([u64::MAX; 4]);

    #[inline]
    pub fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    #[inline]
    pub fn set_bit(&mut self, idx: usize, val: bool) {
        if val {
            self.0[idx / 64] |= 1u64 << (idx % 64);
        } else {
            self.0[idx / 64] &= !(1u64 << (idx % 64));
        }
    }

    #[inline]
    pub fn xor_limbs(self, rhs: Self) -> Self {
        Self([
            self.0[0] ^ rhs.0[0],
            self.0[1] ^ rhs.0[1],
            self.0[2] ^ rhs.0[2],
            self.0[3] ^ rhs.0[3],
        ])
    }

    #[inline]
    pub fn and_limbs(self, rhs: Self) -> Self {
        Self([
            self.0[0] & rhs.0[0],
            self.0[1] & rhs.0[1],
            self.0[2] & rhs.0[2],
            self.0[3] & rhs.0[3],
        ])
    }

    #[inline]
    pub fn shl_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().skip(word_shift) {
            *slot = self.0[i - word_shift] << bit_shift;
            if bit_shift > 0 && i > word_shift {
                *slot |= self.0[i - word_shift - 1] >> (64 - bit_shift);
            }
        }
        Self(out)
    }

    #[inline]
    pub fn shr_bits(self, shift: usize) -> Self {
        if shift >= 256 {
            return Self::ZERO;
        }
        let word_shift = shift / 64;
        let bit_shift = shift % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().take(4 - word_shift) {
            *slot = self.0[i + word_shift] >> bit_shift;
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                *slot |= self.0[i + word_shift + 1] << (64 - bit_shift);
            }
        }
        Self(out)
    }

    /// Two's complement `2^256 - q` for a 256-bit modulus `q`.
    pub fn two_to_256_minus(q: [u64; 4]) -> Self {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            // 0 - q[i] - borrow (mod 2^64)
            let sub = (q[i] as u128) + borrow;
            if sub == 0 {
                out[i] = 0;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) - sub) as u64;
                borrow = 1;
            }
        }
        Self(out)
    }

    pub fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..(i + 1) * 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn from_le_bytes(b: &[u8]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[i * 8..(i + 1) * 8]);
            limbs[i] = u64::from_le_bytes(w);
        }
        Self(limbs)
    }
}

/// 256-bit Rep3 binary XOR share `(a_i, a_{i-1})` where `x = a0 XOR a1 XOR a2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BinShare {
    pub a: U256Limbs,
    pub b: U256Limbs,
}

impl BinShare {
    pub fn zero() -> Self {
        Self::default()
    }

    pub fn public(val: U256Limbs, id: PartyId) -> Self {
        match id {
            PartyId::P0 => Self { a: val, b: U256Limbs::ZERO },
            PartyId::P1 => Self { a: U256Limbs::ZERO, b: val },
            PartyId::P2 => Self::zero(),
        }
    }

    #[inline]
    pub fn xor(self, rhs: Self) -> Self {
        Self {
            a: self.a.xor_limbs(rhs.a),
            b: self.b.xor_limbs(rhs.b),
        }
    }

    #[inline]
    pub fn shl_bits(self, shift: usize) -> Self {
        Self {
            a: self.a.shl_bits(shift),
            b: self.b.shl_bits(shift),
        }
    }

    #[inline]
    pub fn shr_bits(self, shift: usize) -> Self {
        Self {
            a: self.a.shr_bits(shift),
            b: self.b.shr_bits(shift),
        }
    }

    #[inline]
    pub fn and_public(self, mask: U256Limbs) -> Self {
        Self {
            a: self.a.and_limbs(mask),
            b: self.b.and_limbs(mask),
        }
    }
}

// ---------- Arithmetic Rep3 Primitives ----------

#[inline]
pub fn add<F: PrimeField>(x: Rep3Share<F>, y: Rep3Share<F>) -> Rep3Share<F> {
    Rep3Share::new(x.a + y.a, x.b + y.b)
}

#[inline]
pub fn sub<F: PrimeField>(x: Rep3Share<F>, y: Rep3Share<F>) -> Rep3Share<F> {
    Rep3Share::new(x.a - y.a, x.b - y.b)
}

#[inline]
pub fn mul_public<F: PrimeField>(x: Rep3Share<F>, c: F) -> Rep3Share<F> {
    Rep3Share::new(x.a * c, x.b * c)
}

#[inline]
pub fn promote_public<F: PrimeField>(c: F, id: PartyId) -> Rep3Share<F> {
    match id {
        PartyId::P0 => Rep3Share::new(c, F::zero()),
        PartyId::P1 => Rep3Share::new(F::zero(), c),
        PartyId::P2 => Rep3Share::zero_share(),
    }
}

#[inline]
pub fn add_public<F: PrimeField>(x: Rep3Share<F>, c: F, id: PartyId) -> Rep3Share<F> {
    add(x, promote_public(c, id))
}

/// Correlated zero-sum masking field elements (`sum_i m_i == 0`) with 0 communication.
pub async fn masking_field_elements<F: PrimeField>(mesh: &MtlsMesh, count: usize) -> Vec<F> {
    let (a_bytes, b_bytes) = mesh.correlated_random_pair(count * 32).await;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r_next = F::from_le_bytes_mod_order(&a_bytes[i * 32..(i + 1) * 32]);
        let r_prev = F::from_le_bytes_mod_order(&b_bytes[i * 32..(i + 1) * 32]);
        out.push(r_next - r_prev);
    }
    out
}

/// Generate a fresh uniformly random secret-shared field element `r = r0 + r1 + r2` with 0 communication.
pub async fn rand_share<F: PrimeField>(mesh: &MtlsMesh) -> Rep3Share<F> {
    let (a_bytes, b_bytes) = mesh.correlated_random_pair(32).await;
    let a = F::from_le_bytes_mod_order(&a_bytes);
    let b = F::from_le_bytes_mod_order(&b_bytes);
    Rep3Share::new(a, b)
}

fn encode_fe_vec<F: PrimeField>(xs: &[F]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(xs.len() * 32);
    for x in xs {
        x.serialize_uncompressed(&mut buf).expect("fe serialize");
    }
    buf
}

fn decode_fe_vec<F: PrimeField>(bytes: &[u8], expected: usize) -> Result<Vec<F>, String> {
    if bytes.len() != expected * 32 {
        return Err(format!(
            "expected {} bytes for {} field elements, got {}",
            expected * 32,
            expected,
            bytes.len()
        ));
    }
    let mut out = Vec::with_capacity(expected);
    for i in 0..expected {
        let fe = F::deserialize_uncompressed(&bytes[i * 32..(i + 1) * 32])
            .map_err(|e| format!("fe deserialize: {e}"))?;
        out.push(fe);
    }
    Ok(out)
}

/// Reshare a vector of additive 3-of-3 shares into replicated Rep3 shares (1 round).
pub async fn reshare_vec<F: PrimeField>(
    local_a: &[F],
    mesh: &MtlsMesh,
) -> Result<Vec<Rep3Share<F>>, String> {
    let payload = encode_fe_vec(local_a);
    let recv_bytes = mesh.send_next_recv_prev(&payload).await?;
    let local_b = decode_fe_vec::<F>(&recv_bytes, local_a.len())?;
    Ok(local_a
        .iter()
        .zip(local_b.iter())
        .map(|(&a, &b)| Rep3Share::new(a, b))
        .collect())
}

/// Batched Rep3 field multiplication `lhs[i] * rhs[i]` (1 round).
pub async fn mul_vec<F: PrimeField>(
    lhs: &[Rep3Share<F>],
    rhs: &[Rep3Share<F>],
    mesh: &MtlsMesh,
) -> Result<Vec<Rep3Share<F>>, String> {
    assert_eq!(lhs.len(), rhs.len());
    let masks = masking_field_elements::<F>(mesh, lhs.len()).await;
    let local_a: Vec<F> = lhs
        .iter()
        .zip(rhs.iter())
        .zip(masks.iter())
        .map(|((x, y), &m)| x.a * y.a + x.a * y.b + x.b * y.a + m)
        .collect();
    reshare_vec(&local_a, mesh).await
}

/// Single Rep3 field multiplication (1 round).
pub async fn mul<F: PrimeField>(
    x: Rep3Share<F>,
    y: Rep3Share<F>,
    mesh: &MtlsMesh,
) -> Result<Rep3Share<F>, String> {
    let v = mul_vec(&[x], &[y], mesh).await?;
    Ok(v[0])
}

/// Open a vector of Rep3 shares to all 3 parties (1 round).
pub async fn open_vec<F: PrimeField>(
    xs: &[Rep3Share<F>],
    mesh: &MtlsMesh,
) -> Result<Vec<F>, String> {
    // Party i holds (a_i, a_{i-1}); it only lacks a_{i+1}, which is held as `b` by prev!
    // Sending `b` (= a_{i-1}) to `next` gives `next` (= i+1) its missing `a_{i-1}` (= a_{(i+1)+1})!
    let to_send: Vec<F> = xs.iter().map(|s| s.b).collect();
    let payload = encode_fe_vec(&to_send);
    let recv_bytes = mesh.send_next_recv_prev(&payload).await?;
    let missing = decode_fe_vec::<F>(&recv_bytes, xs.len())?;
    Ok(xs
        .iter()
        .zip(missing.iter())
        .map(|(s, &c)| s.a + s.b + c)
        .collect())
}

pub async fn open<F: PrimeField>(x: Rep3Share<F>, mesh: &MtlsMesh) -> Result<F, String> {
    let v = open_vec(&[x], mesh).await?;
    Ok(v[0])
}

// ---------- Binary Rep3 Primitives (256-bit Kogge-Stone `a2b_many` + 1-round `bit_inject_many`) ----------

async fn masking_u256_vec(mesh: &MtlsMesh, count: usize) -> Vec<U256Limbs> {
    let (a_bytes, b_bytes) = mesh.correlated_random_pair(count * 32).await;
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r_next = U256Limbs::from_le_bytes(&a_bytes[i * 32..(i + 1) * 32]);
        let r_prev = U256Limbs::from_le_bytes(&b_bytes[i * 32..(i + 1) * 32]);
        out.push(r_next.xor_limbs(r_prev));
    }
    out
}

async fn reshare_bin_vec(local_a: &[U256Limbs], mesh: &MtlsMesh) -> Result<Vec<BinShare>, String> {
    let mut payload = Vec::with_capacity(local_a.len() * 32);
    for x in local_a {
        payload.extend_from_slice(&x.to_le_bytes());
    }
    let recv = mesh.send_next_recv_prev(&payload).await?;
    if recv.len() != local_a.len() * 32 {
        return Err("reshare_bin_vec size mismatch".to_string());
    }
    let mut out = Vec::with_capacity(local_a.len());
    for (i, &a) in local_a.iter().enumerate() {
        let b = U256Limbs::from_le_bytes(&recv[i * 32..(i + 1) * 32]);
        out.push(BinShare { a, b });
    }
    Ok(out)
}

/// Batched 256-bit bitwise Rep3 AND (1 round).
pub async fn bin_and_vec(
    lhs: &[BinShare],
    rhs: &[BinShare],
    mesh: &MtlsMesh,
) -> Result<Vec<BinShare>, String> {
    assert_eq!(lhs.len(), rhs.len());
    let masks = masking_u256_vec(mesh, lhs.len()).await;
    let local_a: Vec<U256Limbs> = lhs
        .iter()
        .zip(rhs.iter())
        .zip(masks.iter())
        .map(|((x, y), &m)| {
            x.a.and_limbs(y.a)
                .xor_limbs(x.a.and_limbs(y.b))
                .xor_limbs(x.b.and_limbs(y.a))
                .xor_limbs(m)
        })
        .collect();
    reshare_bin_vec(&local_a, mesh).await
}

/// 256-bit Kogge-Stone parallel-prefix binary addition over a batch of `(x, y)` pairs.
/// Returns `(sum_mod_2_256, carry_out_bit_in_lsb)` in **9 batched AND rounds**.
async fn kogge_stone_add_256_vec(
    x: &[BinShare],
    y: &[BinShare],
    mesh: &MtlsMesh,
) -> Result<(Vec<BinShare>, Vec<BinShare>), String> {
    let n = x.len();
    let p_init: Vec<BinShare> = x.iter().zip(y.iter()).map(|(&a, &b)| a.xor(b)).collect();
    let mut g = bin_and_vec(x, y, mesh).await?;
    let mut p = p_init.clone();

    // 8 doubling steps: shift = 1, 2, 4, 8, 16, 32, 64, 128
    for step in 0..8 {
        let shift = 1usize << step;
        // Compute (p & (g << shift)) and (p & (p << shift)) in ONE batched AND round
        let mut lhs = Vec::with_capacity(2 * n);
        let mut rhs = Vec::with_capacity(2 * n);
        for i in 0..n {
            lhs.push(p[i]);
            rhs.push(g[i].shl_bits(shift));
        }
        if step < 7 {
            for &pi in p.iter().take(n) {
                lhs.push(pi);
                rhs.push(pi.shl_bits(shift));
            }
        }
        let prod = bin_and_vec(&lhs, &rhs, mesh).await?;
        for i in 0..n {
            g[i] = g[i].xor(prod[i]);
        }
        if step < 7 {
            p[..n].copy_from_slice(&prod[n..(n + n)]);
        }
    }

    // sum = p_init XOR (g << 1); carry_out = g.bit(255) (in bit 0 via shr(255))
    let sums: Vec<BinShare> = p_init
        .iter()
        .zip(g.iter())
        .map(|(&pi, &gi)| pi.xor(gi.shl_bits(1)))
        .collect();
    let carries: Vec<BinShare> = g.iter().map(|&gi| gi.shr_bits(255)).collect();
    Ok((sums, carries))
}

/// Broadcast bit 0 of a 1-bit `BinShare` into all 256 bits (100% local, 0 rounds).
#[inline]
fn broadcast_lsb_256(bit: BinShare) -> BinShare {
    let expand = |u: U256Limbs| {
        if u.bit(0) {
            U256Limbs::ALL_ONES
        } else {
            U256Limbs::ZERO
        }
    };
    BinShare {
        a: expand(bit.a),
        b: expand(bit.b),
    }
}

/// Convert a batch of Rep3 arithmetic shares over prime field `F` (`MODULUS_BIT_SIZE <= 254`)
/// into exact 256-bit Rep3 binary shares of their canonical integer values in `[0, q-1]`.
pub async fn a2b_many<F: PrimeField>(
    xs: &[Rep3Share<F>],
    mesh: &MtlsMesh,
) -> Result<Vec<BinShare>, String> {
    assert!(F::MODULUS_BIT_SIZE <= 254, "a2b_many assumes modulus < 2^254");
    let n = xs.len();
    let id = mesh.party_id;

    // Split x = u + v (mod q), where u = (a0 + a1) mod q (known to P1) and v = a2 (known to P2 as a, P0 as b).
    let masks = masking_u256_vec(mesh, n).await;
    let mut u_local = Vec::with_capacity(n);
    let mut v_shares = Vec::with_capacity(n);
    for i in 0..n {
        let mut v_sh = BinShare::zero();
        let u_val = match id {
            PartyId::P0 => {
                let b_limbs = xs[i].b.into_bigint();
                let mut limbs = [0u64; 4];
                limbs.copy_from_slice(&b_limbs.as_ref()[..4]);
                v_sh.b = U256Limbs(limbs);
                masks[i]
            }
            PartyId::P1 => {
                let sum = (xs[i].a + xs[i].b).into_bigint();
                let mut limbs = [0u64; 4];
                limbs.copy_from_slice(&sum.as_ref()[..4]);
                U256Limbs(limbs).xor_limbs(masks[i])
            }
            PartyId::P2 => {
                let a_limbs = xs[i].a.into_bigint();
                let mut limbs = [0u64; 4];
                limbs.copy_from_slice(&a_limbs.as_ref()[..4]);
                v_sh.a = U256Limbs(limbs);
                masks[i]
            }
        };
        u_local.push(u_val);
        v_shares.push(v_sh);
    }
    let u_shares = reshare_bin_vec(&u_local, mesh).await?;

    // 1. s = u + v (in [0, 2q - 2] < 2^255)
    let (s_shares, _) = kogge_stone_add_256_vec(&u_shares, &v_shares, mesh).await?;

    // 2. t = s + (2^256 - q); carry_out == 1 iff s >= q
    let mut mod_limbs = [0u64; 4];
    mod_limbs.copy_from_slice(&F::MODULUS.as_ref()[..4]);
    let neg_q = U256Limbs::two_to_256_minus(mod_limbs);
    let neg_q_pub = vec![BinShare::public(neg_q, id); n];
    let (t_shares, ge_q_bits) = kogge_stone_add_256_vec(&s_shares, &neg_q_pub, mesh).await?;

    // 3. Mux: if ge_q_bit == 1 select t, else select s: res = s XOR (mask(ge_q) AND (s XOR t))
    let masks_256: Vec<BinShare> = ge_q_bits.into_iter().map(broadcast_lsb_256).collect();
    let diffs: Vec<BinShare> = s_shares
        .iter()
        .zip(t_shares.iter())
        .map(|(&s, &t)| s.xor(t))
        .collect();
    let masked_diffs = bin_and_vec(&masks_256, &diffs, mesh).await?;
    Ok(s_shares
        .into_iter()
        .zip(masked_diffs)
        .map(|(s, d)| s.xor(d))
        .collect())
}

/// Symmetric 2-round Rep3 `bit_inject_bits_many`: lifts replicated binary bit shares `(bit_a, bit_b)`
/// (`b = b0 XOR b1 XOR b2`, where P0=(b0,b2), P1=(b1,b0), P2=(b2,b1)) into arithmetic Rep3 shares
/// of `{0, 1}` over ANY prime field `F` in **1 single symmetric round**!
pub async fn bit_inject_bits_many<F: PrimeField>(
    bits: &[(bool, bool)],
    mesh: &MtlsMesh,
) -> Result<Vec<Rep3Share<F>>, String> {
    let n = bits.len();
    let id = mesh.party_id;

    // P1 knows (b1, b0) -> knows c = b0 XOR b1!
    // P2 knows b2 (as a), P0 knows b2 (as b)!
    // Rep3 sharing of c:   P0=(0,0), P1=(c,0), P2=(0,c)  -> wait: P2 doesn't know b0!
    // Wait: P1 has (b1, b0), P2 has (b2, b1), P0 has (b0, b2).
    // Let's share b0, b1, b2 cleanly:
    //   - `s01` for `b0 XOR b1`: P1 knows `b0 XOR b1` -> P1 creates `(val + mask, ...)`? Wait: in 1 round:
    //     Notice `b0 XOR b1 XOR b2 = (b0 XOR b1) + b2 - 2*(b0 XOR b1)*b2`.
    //     Let `c = b0 XOR b1` (known to P1 as `a ^ b`), and `d = b2` (known to P2 as `a` and P0 as `b`).
    //     Can we compute `c * d` in 1 round?
    //     Look: `c` is held ONLY by P1 (`c_p0 = 0, c_p1 = c, c_p2 = 0`), and `d` is held by P2 (`d_p0 = 0, d_p1 = 0, d_p2 = d`).
    //     No single party holds BOTH `c` and `d`!
    //     Instead, let `x = b0` (held by P0 as `a` and P1 as `b`), `y = b1` (held by P1 as `a` and P2 as `b`), `z = b2` (held by P2 as `a` and P0 as `b`):
    //     - `c = b0 XOR b1` is known to P1; `d = b2` is known to P0 AND P2!
    //     - Look at valid Rep3 shares of `b0`, `b1`, `b2`:
    //       - `S(b0)`: P0=(b0, 0), P1=(0, b0), P2=(0, 0)  [sum = b0 + 0 + 0 = b0, valid Rep3!]
    //       - `S(b1)`: P0=(0, 0),  P1=(b1, 0), P2=(0, b1) [sum = 0 + b1 + 0 = b1, valid Rep3!]
    //       - `S(b2)`: P0=(0, b2), P1=(0, 0),  P2=(b2, 0) [sum = 0 + 0 + b2 = b2, valid Rep3!]
    //     - Compute `S(b0 XOR b1) = S(b0) + S(b1) - 2 * mul(S(b0), S(b1))` — WAIT!
    //       In `mul(S(b0), S(b1))`, ONLY P1 has non-zero `x.b * y.a = b0 * b1`! Still 1 reshare round!
    //     - Then `S(b) = S(b0 XOR b1) + S(b2) - 2 * mul(S(b0 XOR b1), S(b2))` (2nd reshare round)!
    // TOTAL: **2 symmetric rounds** (`send_next_recv_prev`), 100% deadlock-free, trivial to audit!
    let mut s0 = Vec::with_capacity(n);
    let mut s1 = Vec::with_capacity(n);
    let mut s2 = Vec::with_capacity(n);
    for &(ba, bb) in bits {
        let fa = if ba { F::one() } else { F::zero() };
        let fb = if bb { F::one() } else { F::zero() };
        match id {
            PartyId::P0 => {
                // P0 has (b0, b2)
                s0.push(Rep3Share::new(fa, F::zero()));
                s1.push(Rep3Share::zero_share());
                s2.push(Rep3Share::new(F::zero(), fb));
            }
            PartyId::P1 => {
                // P1 has (b1, b0)
                s0.push(Rep3Share::new(F::zero(), fb));
                s1.push(Rep3Share::new(fa, F::zero()));
                s2.push(Rep3Share::zero_share());
            }
            PartyId::P2 => {
                // P2 has (b2, b1)
                s0.push(Rep3Share::zero_share());
                s1.push(Rep3Share::new(F::zero(), fb));
                s2.push(Rep3Share::new(fa, F::zero()));
            }
        }
    }

    let two = F::from(2u64);
    let p01 = mul_vec(&s0, &s1, mesh).await?;
    let xor01: Vec<Rep3Share<F>> = (0..n)
        .map(|i| sub(add(s0[i], s1[i]), mul_public(p01[i], two)))
        .collect();
    let p012 = mul_vec(&xor01, &s2, mesh).await?;
    Ok((0..n)
        .map(|i| sub(add(xor01[i], s2[i]), mul_public(p012[i], two)))
        .collect())
}

// ---------- In-MPC Oblivious Equality (`eq_public_many`) ----------

/// Oblivious element-wise equality `shared[i] == public[i]` over `Bn254Fr`.
/// Returns arithmetic Rep3 shares of `1` (equal) or `0` (not equal) with ZERO leakage of which index matched.
pub async fn eq_public_many(
    shared: &[Rep3Share<Bn254Fr>],
    public: &[Bn254Fr],
    mesh: &MtlsMesh,
) -> Result<Vec<Rep3Share<Bn254Fr>>, String> {
    assert_eq!(shared.len(), public.len());
    let id = mesh.party_id;

    // 1. d_i = shared[i] - public[i] (local, 0 rounds)
    let diffs: Vec<Rep3Share<Bn254Fr>> = shared
        .iter()
        .zip(public.iter())
        .map(|(&s, &p)| sub(s, promote_public(p, id)))
        .collect();

    // 2. Convert diffs to 254-bit canonical binary shares via `a2b_many`
    let bins = a2b_many(&diffs, mesh).await?;

    // 3. Invert all 256 bits (`inv = NOT(bins)`): d_i == 0 iff all 256 bits of `inv` are 1!
    // (Bits 254 and 255 of canonical Bn254Fr are always 0, so inverted they are 1.)
    let all_ones = BinShare::public(U256Limbs::ALL_ONES, id);
    let mut acc: Vec<BinShare> = bins.into_iter().map(|b| b.xor(all_ones)).collect();

    // 4. 8-round binary AND-reduction tree across all 256 bit lanes simultaneously!
    for step in 0..8 {
        let shift = 128usize >> step; // 128, 64, 32, 16, 8, 4, 2, 1
        let shifted: Vec<BinShare> = acc.iter().map(|b| b.shr_bits(shift)).collect();
        acc = bin_and_vec(&acc, &shifted, mesh).await?;
    }

    // 5. Bit 0 of `acc[i]` is 1 iff `shared[i] == public[i]`. Lift to arithmetic Bn254Fr shares!
    let eq_bits: Vec<(bool, bool)> = acc
        .iter()
        .map(|b| (b.a.bit(0), b.b.bit(0)))
        .collect();
    bit_inject_bits_many::<Bn254Fr>(&eq_bits, mesh).await
}

// ---------- In-MPC Circomlib-Exact Poseidon(2), Poseidon(3), Poseidon(5) ----------

async fn mpc_poseidon_generic<const T: usize>(
    inputs: &[Rep3Share<Bn254Fr>],
    params: &PoseidonParams<T>,
    mesh: &MtlsMesh,
) -> Result<Rep3Share<Bn254Fr>, String> {
    debug_assert_eq!(inputs.len() + 1, T);
    let id = mesh.party_id;
    let mut st = [Rep3Share::zero_share(); T];
    st[1..T].copy_from_slice(inputs);

    for (j, slot) in st.iter_mut().enumerate() {
        *slot = add_public(*slot, params.c[j], id);
    }

    let mix_mat = |st: &[Rep3Share<Bn254Fr>; T], mat: &[[Bn254Fr; T]; T]| -> [Rep3Share<Bn254Fr>; T] {
        let mut out = [Rep3Share::zero_share(); T];
        for (i, out_i) in out.iter_mut().enumerate() {
            let mut acc = Rep3Share::zero_share();
            for (j, st_j) in st.iter().enumerate() {
                acc = add(acc, mul_public(*st_j, mat[j][i]));
            }
            *out_i = acc;
        }
        out
    };

    let half_f = params.n_rounds_f / 2;
    for r in 0..(half_f - 1) {
        let s2 = mul_vec(&st, &st, mesh).await?;
        let s4 = mul_vec(&s2, &s2, mesh).await?;
        let s5 = mul_vec(&s4, &st, mesh).await?;
        st.copy_from_slice(&s5);
        for (j, slot) in st.iter_mut().enumerate() {
            *slot = add_public(*slot, params.c[(r + 1) * T + j], id);
        }
        st = mix_mat(&st, &params.m);
    }

    {
        let s2 = mul_vec(&st, &st, mesh).await?;
        let s4 = mul_vec(&s2, &s2, mesh).await?;
        let s5 = mul_vec(&s4, &st, mesh).await?;
        st.copy_from_slice(&s5);
        for (j, slot) in st.iter_mut().enumerate() {
            *slot = add_public(*slot, params.c[half_f * T + j], id);
        }
        st = mix_mat(&st, &params.p);
    }

    for r in 0..params.n_rounds_p {
        let x = st[0];
        let x2 = mul(x, x, mesh).await?;
        let x4 = mul(x2, x2, mesh).await?;
        let x5 = mul(x4, x, mesh).await?;
        st[0] = add_public(x5, params.c[(half_f + 1) * T + r], id);

        let base = (T * 2 - 1) * r;
        let mut new0 = Rep3Share::zero_share();
        for (i, st_i) in st.iter().enumerate() {
            new0 = add(new0, mul_public(*st_i, params.s[base + i]));
        }
        let s0 = st[0];
        let mut next = [Rep3Share::zero_share(); T];
        next[0] = new0;
        for i in 1..T {
            next[i] = add(st[i], mul_public(s0, params.s[base + T + i - 1]));
        }
        st = next;
    }

    for r in 0..(half_f - 1) {
        let s2 = mul_vec(&st, &st, mesh).await?;
        let s4 = mul_vec(&s2, &s2, mesh).await?;
        let s5 = mul_vec(&s4, &st, mesh).await?;
        st.copy_from_slice(&s5);
        for (j, slot) in st.iter_mut().enumerate() {
            *slot = add_public(*slot, params.c[(half_f + 1) * T + params.n_rounds_p + r * T + j], id);
        }
        st = mix_mat(&st, &params.m);
    }

    let s2 = mul_vec(&st, &st, mesh).await?;
    let s4 = mul_vec(&s2, &s2, mesh).await?;
    let s5 = mul_vec(&s4, &st, mesh).await?;
    let mut out = Rep3Share::zero_share();
    for (j, s5_j) in s5.iter().enumerate() {
        out = add(out, mul_public(*s5_j, params.m[j][0]));
    }
    Ok(out)
}

pub async fn mpc_poseidon2(
    a: Rep3Share<Bn254Fr>,
    b: Rep3Share<Bn254Fr>,
    mesh: &MtlsMesh,
) -> Result<Rep3Share<Bn254Fr>, String> {
    mpc_poseidon_generic(&[a, b], &tables().t3, mesh).await
}

pub async fn mpc_poseidon3(
    a: Rep3Share<Bn254Fr>,
    b: Rep3Share<Bn254Fr>,
    c: Rep3Share<Bn254Fr>,
    mesh: &MtlsMesh,
) -> Result<Rep3Share<Bn254Fr>, String> {
    mpc_poseidon_generic(&[a, b, c], &tables().t4, mesh).await
}

pub async fn mpc_poseidon5(
    inputs: [Rep3Share<Bn254Fr>; 5],
    mesh: &MtlsMesh,
) -> Result<Rep3Share<Bn254Fr>, String> {
    mpc_poseidon_generic(&inputs, &tables().t6, mesh).await
}

// ---------- Stage 2A-1: Oblivious Shield Scan ----------

/// Result of Stage 2A-1 Oblivious Shield Scan (all values remain secret-shared!).
#[derive(Debug, Clone, Copy)]
pub struct ObliviousScanOutput {
    pub leaf_index: Rep3Share<Bn254Fr>,
    pub value_in: Rep3Share<Bn254Fr>,
    pub match_count: Rep3Share<Bn254Fr>,
}

/// Stage 2A-1: Obliviously scan a public batch of `ShieldRecord`s against secret-shared `target_npk`.
/// Neither `leaf_index` nor `value_in` is revealed to any party.
pub async fn oblivious_shield_scan(
    shields: &[ShieldRecord],
    target_npk: Rep3Share<Bn254Fr>,
    mesh: &MtlsMesh,
) -> Result<ObliviousScanOutput, String> {
    if shields.is_empty() {
        return Err("cannot run oblivious shield scan on empty shield window".to_string());
    }
    let targets = vec![target_npk; shields.len()];
    let public_npks: Vec<Bn254Fr> = shields.iter().map(|s| s.npk).collect();
    let hits = eq_public_many(&targets, &public_npks, mesh).await?;

    let mut leaf_index = Rep3Share::zero_share();
    let mut value_in = Rep3Share::zero_share();
    let mut match_count = Rep3Share::zero_share();
    for (i, &hit) in hits.iter().enumerate() {
        leaf_index = add(leaf_index, mul_public(hit, Bn254Fr::from(shields[i].leaf_index as u64)));
        value_in = add(value_in, mul_public(hit, Bn254Fr::from(shields[i].value)));
        match_count = add(match_count, hit);
    }

    Ok(ObliviousScanOutput {
        leaf_index,
        value_in,
        match_count,
    })
}

// ---------- Stage 2A-2 + Hard-Coded PPOI Clean-Set Gate ----------

/// Result of Stage 2A-2 + Mandatory PPOI Compliance Gate.
#[derive(Debug, Clone)]
pub struct ObliviousMerkleAndPpoiOutput {
    /// Secret-shared 16-level Merkle path siblings against the fresh `T = dwell` `merkleRoot`.
    pub path_elements: [Rep3Share<Bn254Fr>; MERKLE_DEPTH],
    /// Opened 1-bit compliance flag: `true` iff `leaf_index` is attested CLEAN in active PPOI clean-set.
    pub ppoi_is_clean: bool,
    /// Opened 1-bit compliance flag: `true` iff `leaf_index` is explicitly flagged/sanctioned.
    pub ppoi_is_flagged: bool,
}

/// Stage 2A-2 + Mandatory PPOI Gate:
/// Using a single 2D `256×256` one-hot tensor expansion over secret-shared `leaf_index`:
/// 1. Extracts all 16 Merkle path siblings from the dense 65,536-leaf `V2_PoseidonMerkle` tree (`~18 KB`).
/// 2. In the EXACT SAME 1-round `reshare_vec`, obliviously looks up `ppoi_clean[leaf_index]` and
///    `ppoi_flagged[leaf_index]` without leaking `leaf_index` to any party!
pub async fn oblivious_merkle_and_ppoi_gate(
    leaf_index: Rep3Share<Bn254Fr>,
    dense_tree: &[Vec<Bn254Fr>],
    ppoi_clean_mask: &[u8],
    ppoi_flagged_mask: &[u8],
    mesh: &MtlsMesh,
) -> Result<ObliviousMerkleAndPpoiOutput, String> {
    assert_eq!(dense_tree.len(), MERKLE_DEPTH);
    assert_eq!(ppoi_clean_mask.len(), 65_536);
    assert_eq!(ppoi_flagged_mask.len(), 65_536);
    let id = mesh.party_id;

    // 1. Decompose secret-shared leaf_index into 16 arithmetic bits b_0..b_15
    let bins = a2b_many(&[leaf_index], mesh).await?;
    let idx_bin = bins[0];
    let bits_16: Vec<(bool, bool)> = (0..16)
        .map(|k| (idx_bin.a.bit(k), idx_bin.b.bit(k)))
        .collect();
    let bits = bit_inject_bits_many::<Bn254Fr>(&bits_16, mesh).await?;

    // 2. 2D square-root tensor expansion: U_1..U_8 for b_15..b_8, V_1..V_8 for b_7..b_0 (7 rounds, 508 mults)
    let one = promote_public(Bn254Fr::one(), id);
    let mut u_levels: Vec<Vec<Rep3Share<Bn254Fr>>> = Vec::with_capacity(8);
    let mut v_levels: Vec<Vec<Rep3Share<Bn254Fr>>> = Vec::with_capacity(8);

    u_levels.push(vec![sub(one, bits[15]), bits[15]]);
    v_levels.push(vec![sub(one, bits[7]), bits[7]]);

    for step in 1..8 {
        let u_prev = &u_levels[step - 1];
        let v_prev = &v_levels[step - 1];
        let bu = bits[15 - step];
        let bv = bits[7 - step];
        let n = u_prev.len();

        let mut lhs = Vec::with_capacity(2 * n);
        let mut rhs = Vec::with_capacity(2 * n);
        lhs.extend_from_slice(u_prev);
        rhs.extend(std::iter::repeat_n(bu, n));
        lhs.extend_from_slice(v_prev);
        rhs.extend(std::iter::repeat_n(bv, n));

        let prod = mul_vec(&lhs, &rhs, mesh).await?;
        let (u_prod, v_prod) = prod.split_at(n);

        let mut u_next = Vec::with_capacity(2 * n);
        let mut v_next = Vec::with_capacity(2 * n);
        for j in 0..n {
            u_next.push(sub(u_prev[j], u_prod[j]));
            u_next.push(u_prod[j]);
            v_next.push(sub(v_prev[j], v_prod[j]));
            v_next.push(v_prod[j]);
        }
        u_levels.push(u_next);
        v_levels.push(v_next);
    }

    // 3. Extract levels d = 8..15 locally (0 communication)
    let mut path_elements = [Rep3Share::zero_share(); MERKLE_DEPTH];
    for d in 8..16 {
        let u = &u_levels[15 - d];
        let lvl = &dense_tree[d];
        let mut acc = Rep3Share::zero_share();
        for (k, &uk) in u.iter().enumerate() {
            acc = add(acc, mul_public(uk, lvl[k ^ 1]));
        }
        path_elements[d] = acc;
    }

    // 4. Local inner-product reduction for levels d = 0..7 PLUS PPOI clean & flagged lookups (10 dot products in 1 round!)
    let u8 = &u_levels[7];
    let v8 = &v_levels[7];
    let masks = masking_field_elements::<Bn254Fr>(mesh, 10).await;
    let mut local_dots = Vec::with_capacity(10);

    for (d, &mask) in masks.iter().take(8).enumerate() {
        let m = 8 - d;
        let v = &v_levels[m - 1];
        let lvl = &dense_tree[d];
        let mut dot_a = Bn254Fr::zero();
        for (r, &ur) in u8.iter().enumerate() {
            let mut w_r = Rep3Share::zero_share();
            let row_base = r << m;
            for (c, &vc) in v.iter().enumerate() {
                w_r = add(w_r, mul_public(vc, lvl[row_base | (c ^ 1)]));
            }
            dot_a += ur.a * w_r.a + ur.a * w_r.b + ur.b * w_r.a;
        }
        local_dots.push(dot_a + mask);
    }

    // Oblivious PPOI clean-set lookup: dot(U8, W_clean) where W_clean[r] = sum_c V8[c] * clean_mask[256*r + c]
    let mut dot_clean = Bn254Fr::zero();
    let mut dot_flagged = Bn254Fr::zero();
    for (r, &ur) in u8.iter().enumerate() {
        let mut w_clean = Rep3Share::zero_share();
        let mut w_flagged = Rep3Share::zero_share();
        let row_base = r << 8;
        for (c, &vc) in v8.iter().enumerate() {
            let idx = row_base | c;
            if ppoi_clean_mask[idx] != 0 {
                w_clean = add(w_clean, vc);
            }
            if ppoi_flagged_mask[idx] != 0 {
                w_flagged = add(w_flagged, vc);
            }
        }
        dot_clean += ur.a * w_clean.a + ur.a * w_clean.b + ur.b * w_clean.a;
        dot_flagged += ur.a * w_flagged.a + ur.a * w_flagged.b + ur.b * w_flagged.a;
    }
    local_dots.push(dot_clean + masks[8]);
    local_dots.push(dot_flagged + masks[9]);

    let reshared = reshare_vec(&local_dots, mesh).await?;
    path_elements[..8].copy_from_slice(&reshared[..8]);

    // Open ONLY the 2 compliance booleans (never reveals leaf_index!)
    let flags = open_vec(&reshared[8..10], mesh).await?;
    let ppoi_is_clean = flags[0] == Bn254Fr::one();
    let ppoi_is_flagged = flags[1] == Bn254Fr::one();

    Ok(ObliviousMerkleAndPpoiOutput {
        path_elements,
        ppoi_is_clean,
        ppoi_is_flagged,
    })
}

/// In-MPC 120-bit solvency check: verifies `value_in >= gross_unshield` without revealing `value_in`.
/// Both values are strictly `< 2^120` in Railgun (`Num2Bits(120)`), so `value_in + 2^120 - gross_unshield`
/// has bit `120 == 1` iff `value_in >= gross_unshield`!
pub async fn mpc_check_solvency_120(
    value_in: Rep3Share<Bn254Fr>,
    gross_unshield: u128,
    mesh: &MtlsMesh,
) -> Result<bool, String> {
    let two_120 = Bn254Fr::from(1u128 << 120);
    let offset = two_120 - Bn254Fr::from(gross_unshield);
    let shifted = add_public(value_in, offset, mesh.party_id);
    let bins = a2b_many(&[shifted], mesh).await?;
    let bit120 = (bins[0].a.bit(120), bins[0].b.bit(120));
    let injected = bit_inject_bits_many::<Bn254Fr>(&[bit120], mesh).await?;
    let opened = open(injected[0], mesh).await?;
    Ok(opened == Bn254Fr::one())
}

// ---------- Stage 2B: In-MPC BabyJubJub EdDSA `sighash` Signing ----------

/// Secret-shared BabyJubJub EdDSA signature output `(R8.x, R8.y, S_fp)` ready for `01x02.circom`.
/// `S_fp` remains secret-shared and is NEVER reconstructed in plaintext!
#[derive(Debug, Clone, Copy)]
pub struct MpcEddsaSignature {
    pub r8: BjjPoint,
    pub s_fp_share: Rep3Share<Bn254Fr>,
}

/// Stage 2B: Compute a Railgun-valid BabyJubJub EdDSA signature over `sighash` inside 3-party Rep3 MPC.
/// Neither `spending_key_scalar` (`s_raw mod l`), nor `public_key` (`Ax, Ay`), nor `S` is ever reconstructed!
pub async fn mpc_eddsa_sign_sighash(
    spending_key_scalar: Rep3Share<BabyJubFr>,
    ax_share: Rep3Share<Bn254Fr>,
    ay_share: Rep3Share<Bn254Fr>,
    sighash: Bn254Fr,
    mesh: &MtlsMesh,
) -> Result<MpcEddsaSignature, String> {
    let id = mesh.party_id;

    // 1. Fresh random secret-shared nonce r in BabyJubFr (0 rounds!)
    let r_share = rand_share::<BabyJubFr>(mesh).await;

    // 2. Local scalar mult R8_i = r_i * BASE8 + 1-round broadcast to assemble public R8 = R8_0 + R8_1 + R8_2
    let r_local = BjjPoint::base8().mul_bjj_scalar(r_share.a);
    let my_pt_bytes = encode_fe_vec(&[r_local.x, r_local.y]);
    let (prev_bytes, next_bytes) = mesh.broadcast_round(&my_pt_bytes).await?;
    let prev_pt = decode_fe_vec::<Bn254Fr>(&prev_bytes, 2)?;
    let next_pt = decode_fe_vec::<Bn254Fr>(&next_bytes, 2)?;
    let r8 = r_local
        .add_point(BjjPoint {
            x: prev_pt[0],
            y: prev_pt[1],
        })
        .add_point(BjjPoint {
            x: next_pt[0],
            y: next_pt[1],
        });

    // 3. In-MPC Poseidon(5) over BN254 Fr: h = Poseidon5(R8.x, R8.y, Ax, Ay, sighash)
    let r8x_sh = promote_public(r8.x, id);
    let r8y_sh = promote_public(r8.y, id);
    let msg_sh = promote_public(sighash, id);
    let h_bn_share = mpc_poseidon5([r8x_sh, r8y_sh, ax_share, ay_share, msg_sh], mesh).await?;

    // 4. Cross-field F_p -> F_l: decompose h (254 bits) and inject into BabyJubFr (mod l for free!)
    let h_bins = a2b_many(&[h_bn_share], mesh).await?;
    let h_bits_254: Vec<(bool, bool)> = (0..254)
        .map(|k| (h_bins[0].a.bit(k), h_bins[0].b.bit(k)))
        .collect();
    let h_bits_fl = bit_inject_bits_many::<BabyJubFr>(&h_bits_254, mesh).await?;
    let mut h_l = Rep3Share::<BabyJubFr>::zero_share();
    let mut pow2 = BabyJubFr::one();
    for b in h_bits_fl {
        h_l = add(h_l, mul_public(b, pow2));
        pow2 += pow2;
    }

    // 5. In-MPC EdDSA scalar equation in BabyJubFr: S_l = (r + h_l * sk_sub) mod l
    let h_sk = mul(h_l, spending_key_scalar, mesh).await?;
    let s_l = add(r_share, h_sk);

    // 6. Cross-field F_l -> F_p: lift S_l in [0, l-1] (251 bits) into BN254 Fr for 01x02.circom
    let s_bins = a2b_many(&[s_l], mesh).await?;
    let s_bits_251: Vec<(bool, bool)> = (0..251)
        .map(|k| (s_bins[0].a.bit(k), s_bins[0].b.bit(k)))
        .collect();
    let s_bits_fp = bit_inject_bits_many::<Bn254Fr>(&s_bits_251, mesh).await?;
    let mut s_fp = Rep3Share::<Bn254Fr>::zero_share();
    let mut pow2_fp = Bn254Fr::one();
    for b in s_bits_fp {
        s_fp = add(s_fp, mul_public(b, pow2_fp));
        pow2_fp += pow2_fp;
    }

    Ok(MpcEddsaSignature {
        r8,
        s_fp_share: s_fp,
    })
}

/// Convert `Bn254Fr` to canonical 32-byte little-endian array (for `co-circom` JSON `Public`).
pub fn fr_to_le_bytes_32(x: Bn254Fr) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut slice = &mut out[..];
    x.serialize_uncompressed(&mut slice).expect("fe serialize");
    out
}

/// Helper to construct `Bn254Fr` from little-endian 4-limb `BigInt`.
pub fn limbs_to_bn254(limbs: [u64; 4]) -> Option<Bn254Fr> {
    Bn254Fr::from_bigint(BigInt(limbs))
}
