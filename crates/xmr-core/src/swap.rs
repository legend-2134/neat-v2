//! Key-share handshake and the shared swap address.
//!
//! Flow: each party [`PartyKeys::generate`]s fresh `(s, v)` and sends an [`Announcement`] of
//! `(S, V)` (round 1). Once both announcements are in, each sends a [`HandshakeMsg`] carrying
//! its view share `v` and a PoK of `s` (round 2). The receiver runs [`verify_counterparty`],
//! which pins round 2 to the round-1 announcement, before deriving the [`SharedSwap`].
//!
//! Binding `V` in round 1 matters: otherwise whoever sends round 2 last could pick
//! `v_b = c − v_a` after seeing `v_a` and force a chosen (e.g. public) shared view key.

use core::fmt;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::monero::{MoneroAddress, Network};
use crate::pok::{self, PokProof, PokTranscript, Role, SwapContext};
use crate::scalar::{canonical_nonzero, decode_prime_order_point, random_nonzero_scalar};
use crate::{Error, Result};

/// One party's ephemeral key shares for a single swap.
pub struct PartyKeys {
    role: Role,
    s: Zeroizing<Scalar>,
    v: Zeroizing<Scalar>,
    spend_pub: EdwardsPoint,
    view_pub: EdwardsPoint,
}

impl fmt::Debug for PartyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartyKeys")
            .field("role", &self.role)
            .field("spend_pub", &hex::encode(self.spend_pub.compress().as_bytes()))
            .field("view_pub", &hex::encode(self.view_pub.compress().as_bytes()))
            .finish_non_exhaustive()
    }
}

impl PartyKeys {
    /// Fresh `s, v` in (0, L) from the CSPRNG.
    pub fn generate<R: RngCore + CryptoRng>(role: Role, rng: &mut R) -> Self {
        let s = random_nonzero_scalar(rng);
        let v = random_nonzero_scalar(rng);
        let spend_pub = EdwardsPoint::mul_base(&s);
        let view_pub = EdwardsPoint::mul_base(&v);
        Self { role, s, v, spend_pub, view_pub }
    }

    /// Rebuilds a party from journaled shares (crash recovery). Both shares must be
    /// canonical and non-zero, exactly as [`generate`](Self::generate) produces them.
    pub fn from_shares(role: Role, s: &[u8; 32], v: &[u8; 32]) -> Result<Self> {
        let s = Zeroizing::new(canonical_nonzero(s).ok_or(Error::InvalidScalar)?);
        let v = Zeroizing::new(canonical_nonzero(v).ok_or(Error::InvalidScalar)?);
        let spend_pub = EdwardsPoint::mul_base(&s);
        let view_pub = EdwardsPoint::mul_base(&v);
        Ok(Self { role, s, v, spend_pub, view_pub })
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// Compressed `S = sG`.
    pub fn spend_pub(&self) -> [u8; 32] {
        self.spend_pub.compress().to_bytes()
    }

    /// Compressed `V = vG`.
    pub fn view_pub(&self) -> [u8; 32] {
        self.view_pub.compress().to_bytes()
    }

    /// Round-1 commitment to `(S, V)`.
    pub fn announce(&self) -> Announcement {
        Announcement { spend_pub: self.spend_pub(), view_pub: self.view_pub() }
    }

    /// The secret spend share (revealed through the Solana-side adaptor flow).
    pub fn spend_share(&self) -> Zeroizing<Scalar> {
        self.s.clone()
    }

    pub fn view_share(&self) -> Zeroizing<Scalar> {
        self.v.clone()
    }

    fn transcript(&self, ctx: &SwapContext, counterparty_spend: &[u8; 32]) -> PokTranscript {
        let (s_a, s_b) = match self.role {
            Role::Alice => (self.spend_pub(), *counterparty_spend),
            Role::Bob => (*counterparty_spend, self.spend_pub()),
        };
        PokTranscript { ctx: *ctx, s_a, s_b }
    }

    /// Builds the handshake message once the counterparty's spend point is known.
    pub fn handshake_msg<R: RngCore + CryptoRng>(
        &self,
        ctx: &SwapContext,
        counterparty_spend: &[u8; 32],
        rng: &mut R,
    ) -> Result<HandshakeMsg> {
        let t = self.transcript(ctx, counterparty_spend);
        let proof = pok::prove(&t, self.role, &self.s, rng)?;
        Ok(HandshakeMsg {
            spend_pub: self.spend_pub(),
            view_pub: self.view_pub(),
            view_share: Zeroizing::new(self.v.to_bytes()),
            pok: Some(proof),
        })
    }

    /// Combines our shares with a verified counterparty into the shared swap keys.
    pub fn derive_shared(&self, cp: &VerifiedCounterparty, network: Network) -> Result<SharedSwap> {
        let p_swap = self.spend_pub + cp.spend_pub;
        let v_swap = Zeroizing::new(*self.v + *cp.view_share);
        if *v_swap == Scalar::ZERO {
            return Err(Error::InvalidScalar);
        }
        Ok(SharedSwap::new(p_swap, v_swap, network))
    }
}

/// Handshake message: announced points, the private view share, and the spend PoK.
/// Round-1 announcement of a party's public spend and view points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Announcement {
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
}

#[derive(Clone)]
pub struct HandshakeMsg {
    pub spend_pub: [u8; 32],
    pub view_pub: [u8; 32],
    pub view_share: Zeroizing<[u8; 32]>,
    pub pok: Option<PokProof>,
}

impl fmt::Debug for HandshakeMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandshakeMsg")
            .field("spend_pub", &hex::encode(self.spend_pub))
            .field("view_pub", &hex::encode(self.view_pub))
            .field("view_share", &"<redacted>")
            .field("pok", &self.pok)
            .finish()
    }
}

/// Counterparty data that has passed [`verify_counterparty`].
pub struct VerifiedCounterparty {
    pub role: Role,
    pub spend_pub: EdwardsPoint,
    pub view_pub: EdwardsPoint,
    view_share: Zeroizing<Scalar>,
}

impl fmt::Debug for VerifiedCounterparty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCounterparty")
            .field("role", &self.role)
            .field("spend_pub", &hex::encode(self.spend_pub.compress().as_bytes()))
            .finish_non_exhaustive()
    }
}

/// Validates the counterparty's handshake against our own spend point.
///
/// Rejects: a round-2 message whose `(S, V)` differs from the round-1 `announced` values,
/// missing/invalid PoK, invalid/identity/torsion points, `S_a == S_b`,
/// `S_a + S_b == identity`, and a view share that does not open `V`.
pub fn verify_counterparty(
    ctx: &SwapContext,
    my_role: Role,
    my_spend_pub: &[u8; 32],
    announced: &Announcement,
    msg: &HandshakeMsg,
) -> Result<VerifiedCounterparty> {
    if msg.spend_pub != announced.spend_pub || msg.view_pub != announced.view_pub {
        return Err(Error::AnnouncementMismatch);
    }
    let proof = msg.pok.as_ref().ok_or(Error::MissingPok)?;
    let mine = decode_prime_order_point(my_spend_pub)?;
    let theirs = decode_prime_order_point(&msg.spend_pub)?;
    if mine == theirs {
        return Err(Error::DuplicateSpendKey);
    }
    if (mine + theirs).is_identity() {
        return Err(Error::CancellingSpendKeys);
    }
    let view_pub = decode_prime_order_point(&msg.view_pub)?;
    let v = canonical_nonzero(&msg.view_share).ok_or(Error::InvalidScalar)?;
    let v = Zeroizing::new(v);
    if EdwardsPoint::mul_base(&v) != view_pub {
        return Err(Error::ViewKeyMismatch);
    }
    let cp_role = my_role.other();
    let (s_a, s_b) = match my_role {
        Role::Alice => (*my_spend_pub, msg.spend_pub),
        Role::Bob => (msg.spend_pub, *my_spend_pub),
    };
    pok::verify(&PokTranscript { ctx: *ctx, s_a, s_b }, cp_role, proof)?;
    Ok(VerifiedCounterparty { role: cp_role, spend_pub: theirs, view_pub, view_share: v })
}

/// Shared swap keys: `P_swap = S_a + S_b`, `v_swap = v_a + v_b`, `V_swap = v_swap G`.
pub struct SharedSwap {
    pub p_swap: EdwardsPoint,
    pub v_swap: Zeroizing<Scalar>,
    pub view_pub: EdwardsPoint,
    pub address: MoneroAddress,
}

impl fmt::Debug for SharedSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedSwap")
            .field("address", &self.address.to_base58())
            .finish_non_exhaustive()
    }
}

impl SharedSwap {
    pub fn new(p_swap: EdwardsPoint, v_swap: Zeroizing<Scalar>, network: Network) -> Self {
        let view_pub = EdwardsPoint::mul_base(&v_swap);
        let address = MoneroAddress::from_points(network, &p_swap, &view_pub);
        Self { p_swap, v_swap, view_pub, address }
    }
}

/// `x = (s_a + s_b) mod L`, checked against `P_swap`.
pub fn reconstruct_spend_key(
    s_a: &Scalar,
    s_b: &Scalar,
    p_swap: &EdwardsPoint,
) -> Result<Zeroizing<Scalar>> {
    let x = Zeroizing::new(s_a + s_b);
    if EdwardsPoint::mul_base(&x) == *p_swap {
        Ok(x)
    } else {
        Err(Error::KeyMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monero::MoneroKeys;
    use rand_core::OsRng;

    /// Announcement matching the message itself (tests of the round-2 checks).
    fn ann(m: &HandshakeMsg) -> Announcement {
        Announcement { spend_pub: m.spend_pub, view_pub: m.view_pub }
    }

    #[test]
    fn round2_must_match_round1_announcement() {
        // Bob sees Alice's view share first and tries to force v_swap = 1 by
        // swapping in a view share chosen after round 1.
        let c = ctx();
        let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
        let bob = PartyKeys::generate(Role::Bob, &mut OsRng);
        let announced_by_bob = bob.announce();
        let ma = alice.handshake_msg(&c, &bob.spend_pub(), &mut OsRng).unwrap();
        let v_a = Scalar::from_canonical_bytes(*ma.view_share).unwrap();
        let mut mb = bob.handshake_msg(&c, &alice.spend_pub(), &mut OsRng).unwrap();
        let forced_v_b = Scalar::ONE - v_a;
        mb.view_share = Zeroizing::new(forced_v_b.to_bytes());
        mb.view_pub = EdwardsPoint::mul_base(&forced_v_b).compress().to_bytes();
        assert_eq!(
            verify_counterparty(&c, Role::Alice, &alice.spend_pub(), &announced_by_bob, &mb).unwrap_err(),
            Error::AnnouncementMismatch
        );
        // Spend key swapped after round 1 is rejected the same way.
        let mut mb2 = bob.handshake_msg(&c, &alice.spend_pub(), &mut OsRng).unwrap();
        mb2.spend_pub = PartyKeys::generate(Role::Bob, &mut OsRng).spend_pub();
        assert_eq!(
            verify_counterparty(&c, Role::Alice, &alice.spend_pub(), &announced_by_bob, &mb2).unwrap_err(),
            Error::AnnouncementMismatch
        );
    }

    fn ctx() -> SwapContext {
        SwapContext { swap_id: [9; 32], alice_sol_pubkey: [0xa1; 32], bob_sol_pubkey: [0xb0; 32] }
    }

    #[test]
    fn from_shares_rebuilds_the_same_party() {
        let a = PartyKeys::generate(Role::Alice, &mut OsRng);
        let b = PartyKeys::from_shares(Role::Alice, &a.spend_share().to_bytes(), &a.view_share().to_bytes()).unwrap();
        assert_eq!(a.announce(), b.announce());
        assert_eq!(b.role(), Role::Alice);
        assert_eq!(PartyKeys::from_shares(Role::Bob, &[0; 32], &[1; 32]).unwrap_err(), Error::InvalidScalar);
        assert_eq!(PartyKeys::from_shares(Role::Bob, &[1; 32], &[0xff; 32]).unwrap_err(), Error::InvalidScalar);
    }

    #[test]
    fn honest_handshake_agrees() {
        let c = ctx();
        let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
        let bob = PartyKeys::generate(Role::Bob, &mut OsRng);
        let ma = alice.handshake_msg(&c, &bob.spend_pub(), &mut OsRng).unwrap();
        let mb = bob.handshake_msg(&c, &alice.spend_pub(), &mut OsRng).unwrap();
        let bob_seen_by_alice = verify_counterparty(&c, Role::Alice, &alice.spend_pub(), &bob.announce(), &mb).unwrap();
        let alice_seen_by_bob = verify_counterparty(&c, Role::Bob, &bob.spend_pub(), &alice.announce(), &ma).unwrap();
        let sa = alice.derive_shared(&bob_seen_by_alice, Network::Mainnet).unwrap();
        let sb = bob.derive_shared(&alice_seen_by_bob, Network::Mainnet).unwrap();
        assert_eq!(sa.address, sb.address);
        assert_eq!(*sa.v_swap, *sb.v_swap);

        let x = reconstruct_spend_key(&alice.spend_share(), &bob.spend_share(), &sa.p_swap).unwrap();
        // the reconstructed pair is a normal Monero wallet for the shared address
        let keys = MoneroKeys { spend: x, view: sa.v_swap.clone() };
        assert_eq!(keys.address(Network::Mainnet), sa.address);
        assert!(!format!("{alice:?}{ma:?}{sa:?}").contains(&hex::encode(alice.view_share().to_bytes())));
    }

    #[test]
    fn reconstruct_rejects_wrong_share() {
        let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
        let bob = PartyKeys::generate(Role::Bob, &mut OsRng);
        let p = alice.spend_pub + bob.spend_pub;
        let wrong = Scalar::from(5u64);
        assert_eq!(
            reconstruct_spend_key(&alice.spend_share(), &wrong, &p).map(|_| ()),
            Err(Error::KeyMismatch)
        );
    }

    #[test]
    fn handshake_rejections() {
        let c = ctx();
        let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
        let bob = PartyKeys::generate(Role::Bob, &mut OsRng);
        let good = bob.handshake_msg(&c, &alice.spend_pub(), &mut OsRng).unwrap();
        let check = |m: &HandshakeMsg| verify_counterparty(&c, Role::Alice, &alice.spend_pub(), &ann(m), m).map(|_| ());

        let mut m = good.clone();
        m.pok = None;
        assert_eq!(check(&m), Err(Error::MissingPok));

        let mut m = good.clone();
        m.spend_pub = alice.spend_pub();
        assert_eq!(check(&m), Err(Error::DuplicateSpendKey));

        let mut m = good.clone();
        m.spend_pub = (-alice.spend_pub).compress().to_bytes();
        assert_eq!(check(&m), Err(Error::CancellingSpendKeys));

        let mut m = good.clone();
        m.spend_pub = EdwardsPoint::default().compress().to_bytes();
        assert_eq!(check(&m), Err(Error::IdentityPoint));

        let mut m = good.clone();
        m.spend_pub = (bob.spend_pub + curve25519_dalek::constants::EIGHT_TORSION[2]).compress().to_bytes();
        assert_eq!(check(&m), Err(Error::TorsionPoint));

        let mut m = good.clone();
        m.view_share = Zeroizing::new(Scalar::from(3u64).to_bytes());
        assert_eq!(check(&m), Err(Error::ViewKeyMismatch));

        // proof made for a different swap id
        let mut c2 = c;
        c2.swap_id[0] ^= 0xff;
        let other = bob.handshake_msg(&c2, &alice.spend_pub(), &mut OsRng).unwrap();
        assert_eq!(check(&other), Err(Error::InvalidPok));

        // Bob's own message replayed back at Bob as if from Alice
        assert!(verify_counterparty(&c, Role::Bob, &bob.spend_pub(), &ann(&good), &good).is_err());

        check(&good).unwrap();
    }

    #[test]
    fn rogue_key_attack_is_blocked_by_pok() {
        let c = ctx();
        let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
        let s_a = alice.spend_pub;

        // Bob picks s'_b and announces S_b = s'_b G - S_a.
        let s_prime = random_nonzero_scalar(&mut OsRng);
        let rogue_s_b = EdwardsPoint::mul_base(&s_prime) - s_a;

        // The attack works on the raw sum: P_swap = s'_b G, fully controlled by Bob.
        assert_eq!(s_a + rogue_s_b, EdwardsPoint::mul_base(&s_prime));

        let transcript = PokTranscript { ctx: c, s_a: alice.spend_pub(), s_b: rogue_s_b.compress().to_bytes() };

        // Honest prover refuses: s'_b is not the dlog of S_b.
        assert_eq!(pok::prove(&transcript, Role::Bob, &s_prime, &mut OsRng), Err(Error::KeyMismatch));

        // Hand-forged proof using s'_b as the witness: R = kG, z = k + c*s'_b.
        let k = random_nonzero_scalar(&mut OsRng);
        let r = EdwardsPoint::mul_base(&k).compress().to_bytes();
        let ch = crate::monero::hash_to_scalar_parts(&[
            pok::POK_DOMAIN,
            &c.swap_id,
            &c.alice_sol_pubkey,
            &c.bob_sol_pubkey,
            &transcript.s_a,
            &transcript.s_b,
            &[Role::Bob.byte()],
            &transcript.s_b,
            &r,
        ]);
        let forged = PokProof { r, z: (*k + ch * *s_prime).to_bytes() };
        assert_eq!(pok::verify(&transcript, Role::Bob, &forged), Err(Error::InvalidPok));

        // A proof that is valid for s'_b G (a point Bob does know) does not transfer to S_b.
        let honest_t = PokTranscript { s_b: EdwardsPoint::mul_base(&s_prime).compress().to_bytes(), ..transcript };
        let real = pok::prove(&honest_t, Role::Bob, &s_prime, &mut OsRng).unwrap();
        assert!(pok::verify(&transcript, Role::Bob, &real).is_err());

        // End to end: the handshake rejects the rogue key.
        let v = random_nonzero_scalar(&mut OsRng);
        for proof in [forged, real] {
            let msg = HandshakeMsg {
                spend_pub: transcript.s_b,
                view_pub: EdwardsPoint::mul_base(&v).compress().to_bytes(),
                view_share: Zeroizing::new(v.to_bytes()),
                pok: Some(proof),
            };
            assert_eq!(
                verify_counterparty(&c, Role::Alice, &alice.spend_pub(), &ann(&msg), &msg).map(|_| ()),
                Err(Error::InvalidPok)
            );
        }
    }
}
