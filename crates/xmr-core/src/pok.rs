//! Domain-separated Schnorr proof of knowledge of `s` for `S = sG`, bound to one swap.
//!
//! Challenge: `c = H_s(POK_DOMAIN || swap_id || alice_sol || bob_sol || S_a || S_b || role || S || R)`.
//! Both parties' spend points are in the transcript, so points are announced first and the
//! proofs exchanged afterwards (see [`crate::swap`]).

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::monero::{hash_to_scalar_parts, keccak256_parts};
use crate::scalar::decode_prime_order_point;
use crate::{Error, Result};

pub const POK_DOMAIN: &[u8] = b"xmr-sol-ptlc/pok/v1";
const NONCE_DOMAIN: &[u8] = b"xmr-sol-ptlc/pok-nonce/v1";

/// Which side of the swap produced a proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Alice,
    Bob,
}

impl Role {
    pub const fn byte(self) -> u8 {
        match self {
            Role::Alice => 0x01,
            Role::Bob => 0x02,
        }
    }

    pub const fn other(self) -> Role {
        match self {
            Role::Alice => Role::Bob,
            Role::Bob => Role::Alice,
        }
    }
}

/// Public swap parameters every proof is bound to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapContext {
    pub swap_id: [u8; 32],
    pub alice_sol_pubkey: [u8; 32],
    pub bob_sol_pubkey: [u8; 32],
}

/// Full Fiat–Shamir transcript: swap context plus both announced spend points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PokTranscript {
    pub ctx: SwapContext,
    pub s_a: [u8; 32],
    pub s_b: [u8; 32],
}

impl PokTranscript {
    fn challenge(&self, role: Role, prover: &[u8; 32], r: &[u8; 32]) -> Scalar {
        hash_to_scalar_parts(&[
            POK_DOMAIN,
            &self.ctx.swap_id,
            &self.ctx.alice_sol_pubkey,
            &self.ctx.bob_sol_pubkey,
            &self.s_a,
            &self.s_b,
            &[role.byte()],
            prover,
            r,
        ])
    }

    /// The point the given role is expected to prove.
    pub fn point_for(&self, role: Role) -> &[u8; 32] {
        match role {
            Role::Alice => &self.s_a,
            Role::Bob => &self.s_b,
        }
    }
}

/// Schnorr proof `(R, z)` with `zG = R + cS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PokProof {
    pub r: [u8; 32],
    pub z: [u8; 32],
}

impl PokProof {
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.r);
        out[32..].copy_from_slice(&self.z);
        out
    }

    pub fn from_bytes(b: &[u8; 64]) -> Self {
        let mut r = [0u8; 32];
        let mut z = [0u8; 32];
        r.copy_from_slice(&b[..32]);
        z.copy_from_slice(&b[32..]);
        Self { r, z }
    }
}

/// Proves knowledge of `secret` for the transcript slot belonging to `role`.
/// The nonce is hedged: CSPRNG bytes mixed with the secret and transcript.
pub fn prove<R: RngCore + CryptoRng>(
    transcript: &PokTranscript,
    role: Role,
    secret: &Scalar,
    rng: &mut R,
) -> Result<PokProof> {
    let s_point = EdwardsPoint::mul_base(secret).compress().to_bytes();
    if &s_point != transcript.point_for(role) {
        return Err(Error::KeyMismatch);
    }
    let mut entropy = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(entropy.as_mut());
    let mut wide = Zeroizing::new([0u8; 64]);
    for (i, half) in wide.chunks_mut(32).enumerate() {
        let mut h = keccak256_parts(&[
            NONCE_DOMAIN,
            &[i as u8],
            secret.as_bytes(),
            entropy.as_ref(),
            &transcript.ctx.swap_id,
            &transcript.s_a,
            &transcript.s_b,
            &[role.byte()],
        ]);
        half.copy_from_slice(&h);
        h.zeroize();
    }
    let k = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));
    let r_point = EdwardsPoint::mul_base(&k).compress().to_bytes();
    let c = transcript.challenge(role, &s_point, &r_point);
    let z = *k + c * secret;
    Ok(PokProof { r: r_point, z: z.to_bytes() })
}

/// Verifies `proof` for the slot of `role`. Rejects invalid/identity/torsion `S`,
/// undecodable or identity `R`, and non-canonical `z`.
pub fn verify(transcript: &PokTranscript, role: Role, proof: &PokProof) -> Result<()> {
    let s_bytes = transcript.point_for(role);
    let s = decode_prime_order_point(s_bytes)?;
    let r = CompressedEdwardsY(proof.r)
        .decompress()
        .ok_or(Error::InvalidPok)?;
    if r.is_identity() || r.compress().to_bytes() != proof.r {
        return Err(Error::InvalidPok);
    }
    let z: Scalar = Option::from(Scalar::from_canonical_bytes(proof.z)).ok_or(Error::InvalidPok)?;
    let c = transcript.challenge(role, s_bytes, &proof.r);
    // zG - cS == R
    let lhs = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-c), &s, &z);
    if lhs == r {
        Ok(())
    } else {
        Err(Error::InvalidPok)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scalar::random_nonzero_scalar;
    use curve25519_dalek::constants::EIGHT_TORSION;
    use rand_core::OsRng;

    fn setup() -> (PokTranscript, Zeroizing<Scalar>, Zeroizing<Scalar>) {
        let sa = random_nonzero_scalar(&mut OsRng);
        let sb = random_nonzero_scalar(&mut OsRng);
        let t = PokTranscript {
            ctx: SwapContext { swap_id: [1; 32], alice_sol_pubkey: [2; 32], bob_sol_pubkey: [3; 32] },
            s_a: EdwardsPoint::mul_base(&sa).compress().to_bytes(),
            s_b: EdwardsPoint::mul_base(&sb).compress().to_bytes(),
        };
        (t, sa, sb)
    }

    #[test]
    fn valid_proofs_verify() {
        let (t, sa, sb) = setup();
        let pa = prove(&t, Role::Alice, &sa, &mut OsRng).unwrap();
        let pb = prove(&t, Role::Bob, &sb, &mut OsRng).unwrap();
        verify(&t, Role::Alice, &pa).unwrap();
        verify(&t, Role::Bob, &pb).unwrap();
        assert_eq!(PokProof::from_bytes(&pa.to_bytes()), pa);
    }

    #[test]
    fn wrong_secret_cannot_prove() {
        let (t, _sa, sb) = setup();
        assert_eq!(prove(&t, Role::Alice, &sb, &mut OsRng), Err(Error::KeyMismatch));
    }

    #[test]
    fn proof_is_bound_to_context_and_role() {
        let (t, sa, _sb) = setup();
        let p = prove(&t, Role::Alice, &sa, &mut OsRng).unwrap();
        // replay under a different role (with the same point in Bob's slot)
        let mut swapped = t;
        swapped.s_b = t.s_a;
        assert_eq!(verify(&swapped, Role::Bob, &p), Err(Error::InvalidPok));

        let mut other = t;
        other.ctx.swap_id[0] ^= 1;
        assert_eq!(verify(&other, Role::Alice, &p), Err(Error::InvalidPok));
        let mut other = t;
        other.ctx.alice_sol_pubkey[5] ^= 1;
        assert_eq!(verify(&other, Role::Alice, &p), Err(Error::InvalidPok));
        let mut other = t;
        other.ctx.bob_sol_pubkey[31] ^= 1;
        assert_eq!(verify(&other, Role::Alice, &p), Err(Error::InvalidPok));
        let mut other = t;
        other.s_b = EdwardsPoint::mul_base(&Scalar::from(99u64)).compress().to_bytes();
        assert_eq!(verify(&other, Role::Alice, &p), Err(Error::InvalidPok));
    }

    #[test]
    fn malformed_proofs_rejected() {
        let (t, sa, _) = setup();
        let p = prove(&t, Role::Alice, &sa, &mut OsRng).unwrap();
        let mut bad = p;
        bad.z = crate::scalar::L_BYTES; // non-canonical
        assert_eq!(verify(&t, Role::Alice, &bad), Err(Error::InvalidPok));
        let mut bad = p;
        bad.r = EdwardsPoint::default().compress().to_bytes();
        assert_eq!(verify(&t, Role::Alice, &bad), Err(Error::InvalidPok));
        let mut bad = p;
        bad.z[0] ^= 1;
        assert_eq!(verify(&t, Role::Alice, &bad), Err(Error::InvalidPok));
    }

    #[test]
    fn torsioned_statement_rejected() {
        let (mut t, sa, _) = setup();
        let p = prove(&t, Role::Alice, &sa, &mut OsRng).unwrap();
        let s = EdwardsPoint::mul_base(&sa);
        t.s_a = (s + EIGHT_TORSION[1]).compress().to_bytes();
        assert_eq!(verify(&t, Role::Alice, &p), Err(Error::TorsionPoint));
        t.s_a = EdwardsPoint::default().compress().to_bytes();
        assert_eq!(verify(&t, Role::Alice, &p), Err(Error::IdentityPoint));
    }
}
