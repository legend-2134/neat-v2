//! Adversarial red-team suite: every attack must fail.

use curve25519_dalek::{
    constants::EIGHT_TORSION,
    edwards::CompressedEdwardsY,
    traits::IsIdentity,
    EdwardsPoint, Scalar,
};
use rand_core::OsRng;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;
use swap_sim::{
    chain::{tag, Chain, InitArgs, TxOutcome, ESCROW_LEN},
    sim::*,
};
use xmr_core::{
    pok::{self, PokProof, PokTranscript, Role, SwapContext},
    scalar::random_nonzero_scalar,
    swap::{verify_counterparty, PartyKeys},
    Error,
};

const WRONG_SIGNER: u32 = 1;
const BAD_STATE: u32 = 2;
const TOO_EARLY: u32 = 3;
const TOO_LATE: u32 = 4;
const BAD_POINT: u32 = 8;
const NON_CANONICAL: u32 = 9;
const SECRET_MISMATCH: u32 = 10;
const DEGENERATE: u32 = 12;
const INVALID_IX: u32 = 13;
const INVALID_ACCOUNT: u32 = 14;

const START: u64 = 1_000;
const AMOUNT: u64 = 1_500_000_000;

struct Env {
    chain: Chain,
    alice: Keypair,
    bob: Keypair,
    mallory: Keypair,
}

fn env() -> Env {
    let mut chain = Chain::new();
    let (alice, bob, mallory) = (Keypair::new(), Keypair::new(), Keypair::new());
    for k in [&alice, &bob, &mallory] {
        chain.fund(&k.pubkey(), 20_000_000_000);
    }
    chain.warp(START);
    Env { chain, alice, bob, mallory }
}

/// Negotiated + funded Open escrow.
fn open_escrow(e: &mut Env) -> (Negotiated, Timelocks) {
    let n = negotiate(&e.chain, &mut OsRng, &e.alice.pubkey(), &e.bob.pubkey());
    let tl = Timelocks::after(START);
    assert!(bob_init(&mut e.chain, &n, &e.bob, &e.alice.pubkey(), AMOUNT, &tl).is_ok());
    (n, tl)
}

fn code(o: TxOutcome) -> u32 {
    o.code().unwrap_or_else(|| panic!("expected custom error, got {o:?}"))
}

fn init_with_points(e: &mut Env, s_a: [u8; 32], s_b: [u8; 32]) -> TxOutcome {
    let tl = Timelocks::after(START);
    let mut swap_id = [0u8; 32];
    swap_id[..8].copy_from_slice(&s_a[..8]);
    swap_id[8..16].copy_from_slice(&s_b[..8]);
    let args = InitArgs { swap_id, alice: e.alice.pubkey(), s_a, s_b, amount: AMOUNT, t1c: tl.t1c, t1r: tl.t1r, t2: tl.t2 };
    let ix = e.chain.init_ix(&e.bob.pubkey(), &e.bob.pubkey(), &args);
    let bob = e.bob.insecure_clone();
    e.chain.send(ix, &[&bob])
}

fn swap_sim_ann(m: &xmr_core::swap::HandshakeMsg) -> xmr_core::swap::Announcement {
    xmr_core::swap::Announcement { spend_pub: m.spend_pub, view_pub: m.view_pub }
}

fn random_point() -> EdwardsPoint {
    EdwardsPoint::mul_base(&random_nonzero_scalar(&mut OsRng))
}

// ---------------------------------------------------------------- 1. rogue key

#[test]
fn rogue_key_attack_rejected_in_handshake() {
    let ctx = SwapContext { swap_id: [1; 32], alice_sol_pubkey: [2; 32], bob_sol_pubkey: [3; 32] };
    let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
    let s_a = CompressedEdwardsY(alice.spend_pub()).decompress().unwrap();

    // Mallory-Bob picks S_b = s'·G − S_a so that P_swap = s'·G (he would own the XMR alone).
    let s_prime = random_nonzero_scalar(&mut OsRng);
    let rogue_s_b = EdwardsPoint::mul_base(&s_prime) - s_a;
    assert_eq!(s_a + rogue_s_b, EdwardsPoint::mul_base(&s_prime), "the attack works on a bare sum");
    let rogue_bytes = rogue_s_b.compress().to_bytes();

    let honest_bob = PartyKeys::generate(Role::Bob, &mut OsRng);
    let mut msg = honest_bob.handshake_msg(&ctx, &alice.spend_pub(), &mut OsRng).unwrap();
    msg.spend_pub = rogue_bytes;
    // Mallory announced the rogue key in round 1, so the round-1 binding passes;
    // only the proof of knowledge can stop him.
    let ann = swap_sim_ann(&msg);

    // (a) No PoK at all.
    let mut no_pok = msg.clone();
    no_pok.pok = None;
    assert_eq!(verify_counterparty(&ctx, Role::Alice, &alice.spend_pub(), &ann, &no_pok).unwrap_err(), Error::MissingPok);

    // (b) Forged Schnorr proof using s' (the only scalar Mallory knows): z = k + c·s'.
    let t = PokTranscript { ctx, s_a: alice.spend_pub(), s_b: rogue_bytes };
    let k = random_nonzero_scalar(&mut OsRng);
    let r = EdwardsPoint::mul_base(&k).compress().to_bytes();
    let mut forged = msg.clone();
    for z in [*k + *s_prime, *k] {
        forged.pok = Some(PokProof { r, z: z.to_bytes() });
        assert_eq!(verify_counterparty(&ctx, Role::Alice, &alice.spend_pub(), &ann, &forged).unwrap_err(), Error::InvalidPok);
    }
    assert!(pok::verify(&t, Role::Bob, &forged.pok.unwrap()).is_err());

    // (c) Replaying the honest Bob's valid proof for a different key fails too.
    assert_eq!(verify_counterparty(&ctx, Role::Alice, &alice.spend_pub(), &ann, &msg).unwrap_err(), Error::InvalidPok);
}

// ------------------------------- 1b. claim without an XMR lock (audit finding C1)

#[test]
fn alice_cannot_claim_without_bobs_approval() {
    // Bob funded, Alice never locked XMR. Without Bob's co-signature on
    // lock_claim she cannot reach ClaimLocked, so she can never reveal s_a for SOL.
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    e.chain.warp(START + 10);
    let alice = e.alice.insecure_clone();
    let mallory = e.mallory.insecure_clone();
    // Alone (legacy 2-account form).
    assert_eq!(code(op(&mut e.chain, tag::LOCK_CLAIM, &e.alice, &n.escrow, None)), WRONG_SIGNER);
    // Bob listed but not signing.
    let mut ix = e.chain.lock_claim_ix(&alice.pubkey(), &n.escrow, &e.bob.pubkey());
    ix.accounts[2].is_signer = false;
    assert_eq!(code(e.chain.send(ix, &[&alice])), WRONG_SIGNER);
    // A sock-puppet co-signer.
    assert_eq!(code(lock_claim(&mut e.chain, &alice, &mallory, &n)), WRONG_SIGNER);
    // Alice self-co-signing.
    assert_eq!(code(lock_claim(&mut e.chain, &alice, &alice, &n)), WRONG_SIGNER);
    // finalize_claim is unreachable from Open.
    assert_eq!(code(finalize_claim(&mut e.chain, &alice, &n)), BAD_STATE);
    // Bob never approves → he cancels and refunds at t1c (revealing s_b is harmless: no XMR was locked).
    e.chain.warp(tl.t1c);
    assert!(lock_cancel(&mut e.chain, &e.bob, &n).is_ok());
    assert!(execute_refund(&mut e.chain, &e.bob, &n).is_ok());
}

// ------------------------------------------------- 2. cofactor-8 torsion injection

#[test]
fn torsion_and_identity_points_rejected_on_chain() {
    let mut e = env();
    let good_b = random_point().compress().to_bytes();
    let s_a = random_point();
    for (i, t) in EIGHT_TORSION.iter().enumerate().skip(1) {
        let poisoned = (s_a + t).compress().to_bytes();
        assert_eq!(code(init_with_points(&mut e, poisoned, good_b)), BAD_POINT, "S_a + T[{i}]");
        assert_eq!(code(init_with_points(&mut e, good_b, poisoned)), BAD_POINT, "S_b + T[{i}]");
        let pure = t.compress().to_bytes();
        assert_eq!(code(init_with_points(&mut e, pure, good_b)), BAD_POINT, "pure torsion T[{i}]");
    }
    let identity = EdwardsPoint::default().compress().to_bytes();
    assert_eq!(code(init_with_points(&mut e, identity, good_b)), BAD_POINT);
}

#[test]
fn non_canonical_point_encodings_rejected_on_chain() {
    let mut e = env();
    let good_b = random_point().compress().to_bytes();

    // Sign-bit-set identity: decompresses to 𝒪, is "torsion-free" and satisfies
    // (L-1)·P + P = 𝒪 — only the canonical-encoding check stops it.
    let mut neg_zero_identity = [0u8; 32];
    neg_zero_identity[0] = 1;
    neg_zero_identity[31] = 0x80;
    let p = CompressedEdwardsY(neg_zero_identity).decompress().expect("dalek accepts the alias");
    assert!(p.is_identity() && p.is_torsion_free());
    assert_eq!(code(init_with_points(&mut e, neg_zero_identity, good_b)), BAD_POINT);

    // y ≥ p aliases: y = y0 + p for small decodable y0.
    let mut aliases = 0;
    for y0 in 0u8..19 {
        let mut canon = [0u8; 32];
        canon[0] = y0;
        if CompressedEdwardsY(canon).decompress().is_none() {
            continue;
        }
        // y0 + p (p = 2^255 − 19), little-endian, sign bit clear.
        let mut alias = [0xffu8; 32];
        alias[31] = 0x7f;
        alias[0] = 0xed + y0; // 0xed + y0 ≤ 0xff for y0 < 19
        assert!(CompressedEdwardsY(alias).decompress().is_some(), "dalek decodes y ≥ p");
        assert_eq!(code(init_with_points(&mut e, alias, good_b)), BAD_POINT, "alias of y={y0}");
        aliases += 1;
    }
    assert!(aliases > 0);

    // Off-curve bytes.
    assert_eq!(code(init_with_points(&mut e, swap_sim::points::off_curve_bytes(), good_b)), BAD_POINT);
}

#[test]
fn degenerate_point_pairs_rejected_on_chain() {
    let mut e = env();
    let p = random_point();
    assert_eq!(code(init_with_points(&mut e, p.compress().to_bytes(), p.compress().to_bytes())), DEGENERATE);
    assert_eq!(code(init_with_points(&mut e, p.compress().to_bytes(), (-p).compress().to_bytes())), DEGENERATE);
}

// --------------------------------------------- 3. non-canonical scalar injection

#[test]
fn non_canonical_scalars_rejected_on_chain() {
    let mut e = env();
    let (n, _tl) = open_escrow(&mut e);
    e.chain.warp(START + 100);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());

    let s_a = n.alice_keys.spend_share().to_bytes();
    let plus_l = {
        let a = num_bigint::BigUint::from_bytes_le(&s_a);
        let l = num_bigint::BigUint::from_bytes_le(&swap_sim::points::dec_to_le32(
            "7237005577332262213973186563042994240857116359379907606001950938285454250989",
        ));
        let mut v = (a + l).to_bytes_le();
        v.resize(32, 0);
        <[u8; 32]>::try_from(v).unwrap()
    };
    assert_eq!(EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(plus_l)), EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(s_a)));
    let l_bytes = swap_sim::points::dec_to_le32("7237005577332262213973186563042994240857116359379907606001950938285454250989");
    for bad in [[0u8; 32], plus_l, l_bytes, [0xff; 32]] {
        assert_eq!(code(op(&mut e.chain, tag::FINALIZE_CLAIM, &e.alice, &n.escrow, Some(bad))), NON_CANONICAL);
    }
    // Canonical but wrong secret (Bob's).
    let s_b = n.bob_keys.spend_share().to_bytes();
    assert_eq!(code(op(&mut e.chain, tag::FINALIZE_CLAIM, &e.alice, &n.escrow, Some(s_b))), SECRET_MISMATCH);
    // Escrow untouched by all of the above.
    let ev = e.chain.escrow(&n.escrow).unwrap();
    assert_eq!((ev.state, ev.revealed_secret), (1, [0u8; 32]));
}

// ------------------------------------------------------- 4. boundary races

#[test]
fn boundary_race_attempts_rejected_on_chain() {
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    // execute_refund straight from Open.
    e.chain.warp(tl.t1c);
    assert_eq!(code(execute_refund(&mut e.chain, &e.bob, &n)), BAD_STATE);
    // lock_claim at exactly t1_cancel_start is too late for Alice...
    assert_eq!(code(lock_claim(&mut e.chain, &e.alice, &e.bob, &n)), TOO_LATE);

    // ...but one slot earlier Alice wins the lock, and Bob's lock_cancel fails forever.
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    e.chain.warp(tl.t1c - 1);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());
    for slot in [tl.t1c, tl.t1r - 1, tl.t1r, tl.t2 - 1] {
        e.chain.warp(slot);
        assert_eq!(code(lock_cancel(&mut e.chain, &e.bob, &n)), BAD_STATE, "slot {slot}");
        assert_eq!(code(execute_refund(&mut e.chain, &e.bob, &n)), BAD_STATE, "slot {slot}");
    }
    // Bob cannot jump the claim window either.
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    e.chain.warp(tl.t1c - 1);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());
    e.chain.warp(tl.t1r - 1);
    assert_eq!(code(expire_claim_lock(&mut e.chain, &e.bob, &n)), TOO_EARLY);
    assert!(finalize_claim(&mut e.chain, &e.alice, &n).is_ok());
}

// --------------------------------- 5. premature / unauthorized close (secret erasure)

#[test]
fn premature_or_unauthorized_close_rejected() {
    // Claimed: only Bob (who needs s_a) may close.
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    for who in [&e.alice, &e.bob, &e.mallory] {
        assert_eq!(code(close_escrow(&mut e.chain, who, &n)), BAD_STATE, "Open");
    }
    e.chain.warp(START + 10);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());
    for who in [&e.alice, &e.bob] {
        assert_eq!(code(close_escrow(&mut e.chain, who, &n)), BAD_STATE, "ClaimLocked");
    }
    assert!(finalize_claim(&mut e.chain, &e.alice, &n).is_ok());
    assert_eq!(code(close_escrow(&mut e.chain, &e.alice, &n)), WRONG_SIGNER, "Alice erasing s_a");
    assert_eq!(code(close_escrow(&mut e.chain, &e.mallory, &n)), WRONG_SIGNER);
    assert_eq!(e.chain.escrow(&n.escrow).unwrap().revealed_secret, n.alice_keys.spend_share().to_bytes());
    assert!(close_escrow(&mut e.chain, &e.bob, &n).is_ok());
    let _ = tl;

    // Refunded: only Alice (who needs s_b) may close.
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    e.chain.warp(tl.t1c);
    assert!(lock_cancel(&mut e.chain, &e.bob, &n).is_ok());
    for who in [&e.alice, &e.bob] {
        assert_eq!(code(close_escrow(&mut e.chain, who, &n)), BAD_STATE, "CancelLocked");
    }
    assert!(execute_refund(&mut e.chain, &e.bob, &n).is_ok());
    assert_eq!(code(close_escrow(&mut e.chain, &e.bob, &n)), WRONG_SIGNER, "Bob erasing s_b");
    assert_eq!(code(close_escrow(&mut e.chain, &e.mallory, &n)), WRONG_SIGNER);
    assert_eq!(e.chain.escrow(&n.escrow).unwrap().revealed_secret, n.bob_keys.spend_share().to_bytes());
    assert!(close_escrow(&mut e.chain, &e.alice, &n).is_ok());

    // Slashed: only Alice.
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    e.chain.warp(tl.t2);
    assert!(slash_grief(&mut e.chain, &e.alice, &n).is_ok());
    assert_eq!(code(close_escrow(&mut e.chain, &e.bob, &n)), WRONG_SIGNER);
    assert!(close_escrow(&mut e.chain, &e.alice, &n).is_ok());
}

// ----------------------------------------------- 6. Alice lock-and-vanish grief

#[test]
fn alice_lock_and_vanish_bob_recovers_alice_still_gets_xmr() {
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    let bob_before = e.chain.lamports(&e.bob.pubkey());
    let out = alice_locks_xmr(&n, 1_000_000_000_000, 10, &mut OsRng);
    let scanned = xmr_core::l1::scan_output(&n.alice_view.v_swap, &n.alice_view.p_swap, &out).unwrap();

    e.chain.warp(START + 50);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());
    // Alice vanishes. Bob escapes after t1_claim_reveal_end.
    e.chain.warp(tl.t1r);
    assert!(expire_claim_lock(&mut e.chain, &e.bob, &n).is_ok());
    assert!(execute_refund(&mut e.chain, &e.bob, &n).is_ok());
    assert_eq!(e.chain.lamports(&e.bob.pubkey()), bob_before + AMOUNT);

    // Alice comes back, reads s_b, recovers her XMR, then closes.
    let s_b = revealed_scalar(&e.chain.escrow(&n.escrow).unwrap());
    let x_out = sweep_key(&scanned, &n.alice_keys.spend_share(), &s_b, &n.p_swap());
    assert_eq!(EdwardsPoint::mul_base(&x_out).compress().to_bytes(), out.one_time_key);
    assert!(close_escrow(&mut e.chain, &e.alice, &n).is_ok());
    assert!(e.chain.escrow(&n.escrow).is_none());
}

// ----------------------------------- 7. Bob passive-Open and CancelLocked ransom

#[test]
fn bob_ransom_both_variants_slashed_without_leaking_sa() {
    for cancel_first in [false, true] {
        let mut e = env();
        let (n, tl) = open_escrow(&mut e);
        let alice_before = e.chain.lamports(&e.alice.pubkey());
        if cancel_first {
            e.chain.warp(tl.t1c);
            assert!(lock_cancel(&mut e.chain, &e.bob, &n).is_ok());
        }
        e.chain.warp(tl.t2 - 1);
        assert_eq!(code(slash_grief(&mut e.chain, &e.alice, &n)), TOO_EARLY);
        assert_eq!(code(slash_grief(&mut e.chain, &e.bob, &n)), WRONG_SIGNER);
        e.chain.warp(tl.t2);
        assert_eq!(code(lock_cancel(&mut e.chain, &e.bob, &n)), if cancel_first { BAD_STATE } else { TOO_LATE });
        assert!(slash_grief(&mut e.chain, &e.alice, &n).is_ok());
        let ev = e.chain.escrow(&n.escrow).unwrap();
        assert_eq!((ev.state, ev.revealed_secret), (5, [0u8; 32]));
        assert_eq!(e.chain.lamports(&e.alice.pubkey()), alice_before + AMOUNT);
        assert!(close_escrow(&mut e.chain, &e.alice, &n).is_ok());
    }
}

// ------------------------------------- 8. terminal replay / double-spend / double-close

#[test]
fn terminal_replay_double_spend_double_close_rejected() {
    let mut e = env();
    let (n, tl) = open_escrow(&mut e);
    e.chain.warp(START + 10);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());
    assert!(finalize_claim(&mut e.chain, &e.alice, &n).is_ok());
    let alice_after_claim = e.chain.lamports(&e.alice.pubkey());
    // Replays on the terminal (not yet closed) escrow.
    assert_eq!(code(finalize_claim(&mut e.chain, &e.alice, &n)), BAD_STATE);
    assert_eq!(code(lock_claim(&mut e.chain, &e.alice, &e.bob, &n)), BAD_STATE);
    e.chain.warp(tl.t2);
    assert_eq!(code(slash_grief(&mut e.chain, &e.alice, &n)), BAD_STATE, "no second payout");
    assert_eq!(code(lock_cancel(&mut e.chain, &e.bob, &n)), BAD_STATE);
    assert_eq!(code(execute_refund(&mut e.chain, &e.bob, &n)), BAD_STATE);
    // Re-init over a live terminal escrow.
    assert_eq!(code(bob_init(&mut e.chain, &n, &e.bob, &e.alice.pubkey(), AMOUNT, &Timelocks::after(tl.t2))), BAD_STATE);
    assert_eq!(e.chain.lamports(&e.alice.pubkey()), alice_after_claim);
    // Close once, then everything is dead.
    assert!(close_escrow(&mut e.chain, &e.bob, &n).is_ok());
    assert_eq!(code(close_escrow(&mut e.chain, &e.bob, &n)), INVALID_ACCOUNT);
    assert_eq!(code(finalize_claim(&mut e.chain, &e.alice, &n)), INVALID_ACCOUNT);
    assert_eq!(code(slash_grief(&mut e.chain, &e.alice, &n)), INVALID_ACCOUNT);
}

// ------------------------------------------------ 9. account substitution (Rust-only)

#[test]
fn forged_escrow_accounts_and_unsigned_parties_rejected() {
    let mut e = env();
    let (n, _tl) = open_escrow(&mut e);
    // Copy the real escrow's bytes into an attacker-owned (system) account.
    let real = e.chain.svm.get_account(&n.escrow).unwrap();
    let fake = Address::new_unique();
    e.chain.svm.set_account(fake, Account { owner: Address::new_from_array([0; 32]), ..real.clone() }).unwrap();
    assert_eq!(code(op(&mut e.chain, tag::LOCK_CLAIM, &e.alice, &fake, None)), INVALID_ACCOUNT);
    // Escrow passed read-only.
    let ix = Instruction {
        program_id: e.chain.program_id,
        accounts: vec![AccountMeta::new(e.alice.pubkey(), true), AccountMeta::new_readonly(n.escrow, false)],
        data: vec![tag::LOCK_CLAIM],
    };
    let alice = e.alice.insecure_clone();
    assert_eq!(code(e.chain.send(ix, &[&alice])), INVALID_ACCOUNT);
    // Alice's key present but not signing.
    let ix = Instruction {
        program_id: e.chain.program_id,
        accounts: vec![AccountMeta::new(e.alice.pubkey(), false), AccountMeta::new(n.escrow, false)],
        data: vec![tag::LOCK_CLAIM],
    };
    assert_eq!(code(e.chain.send(ix, &[])), WRONG_SIGNER);
    // Malformed instruction data.
    for data in [vec![], vec![tag::LOCK_CLAIM, 0], vec![tag::FINALIZE_CLAIM; 5], vec![99]] {
        let ix = Instruction {
            program_id: e.chain.program_id,
            accounts: vec![AccountMeta::new(e.alice.pubkey(), true), AccountMeta::new(n.escrow, false)],
            data,
        };
        assert_eq!(code(e.chain.send(ix, &[&alice])), INVALID_IX);
    }
    assert_eq!(e.chain.escrow(&n.escrow).unwrap().state, 0);
}

/// Anyone can `Allocate` + `Assign` their own keypair account to the program via
/// the System program. Such an account is program-owned and 232 bytes long but
/// its data is zero (only the owner program can write it), so `version == 0`
/// and every instruction rejects it. This is why owner + length + version
/// suffice after init (which verifies the canonical PDA).
#[test]
fn self_assigned_program_owned_account_rejected() {
    use solana_system_interface::instruction as sys_ix;
    let mut e = env();
    let (n, _tl) = open_escrow(&mut e);
    let fake = Keypair::new();
    e.chain.fund(&fake.pubkey(), 10_000_000);
    let ix_alloc = sys_ix::allocate(&fake.pubkey(), ESCROW_LEN as u64);
    let ix_assign = sys_ix::assign(&fake.pubkey(), &e.chain.program_id);
    assert!(e.chain.send(ix_alloc, &[&fake]).is_ok());
    assert!(e.chain.send(ix_assign, &[&fake]).is_ok());
    let acc = e.chain.svm.get_account(&fake.pubkey()).unwrap();
    assert_eq!((acc.owner, acc.data.len()), (e.chain.program_id, ESCROW_LEN));
    let alice = e.alice.insecure_clone();
    let bob = e.bob.insecure_clone();
    let ix = e.chain.lock_claim_ix(&alice.pubkey(), &fake.pubkey(), &bob.pubkey());
    assert_eq!(code(e.chain.send(ix, &[&alice, &bob])), INVALID_ACCOUNT);
    for t in [tag::FINALIZE_CLAIM, tag::EXECUTE_REFUND] {
        let ix = e.chain.op_ix(t, &alice.pubkey(), &fake.pubkey(), Some(n.alice_keys.spend_share().to_bytes()));
        assert_eq!(code(e.chain.send(ix, &[&alice])), INVALID_ACCOUNT);
    }
    for t in [tag::SLASH_GRIEF, tag::CLOSE_ESCROW, tag::LOCK_CANCEL, tag::EXPIRE_CLAIM_LOCK] {
        assert_eq!(code(op(&mut e.chain, t, &alice, &fake.pubkey(), None)), INVALID_ACCOUNT);
    }
    // Wrong length: a 231-byte program-owned account.
    let short = Keypair::new();
    e.chain.fund(&short.pubkey(), 10_000_000);
    assert!(e.chain.send(sys_ix::allocate(&short.pubkey(), 231), &[&short]).is_ok());
    assert!(e.chain.send(sys_ix::assign(&short.pubkey(), &e.chain.program_id), &[&short]).is_ok());
    assert_eq!(code(op(&mut e.chain, tag::SLASH_GRIEF, &alice, &short.pubkey(), None)), INVALID_ACCOUNT);
}

#[test]
fn init_with_wrong_pda_rejected() {
    let mut e = env();
    let n = negotiate(&e.chain, &mut OsRng, &e.alice.pubkey(), &e.bob.pubkey());
    let tl = Timelocks::after(START);
    let mut ix = e.chain.init_ix(&e.bob.pubkey(), &e.bob.pubkey(), &init_args(&n, &e.alice.pubkey(), AMOUNT, &tl));
    // PDA for a different maker.
    ix.accounts[1].pubkey = e.chain.escrow_pda(&n.swap_id, &e.mallory.pubkey()).0;
    let bob = e.bob.insecure_clone();
    assert_eq!(code(e.chain.send(ix, &[&bob])), INVALID_ACCOUNT);
}

#[test]
fn prefunded_pda_grief_does_not_block_init_and_lamports_are_conserved() {
    let mut e = env();
    let n = negotiate(&e.chain, &mut OsRng, &e.alice.pubkey(), &e.bob.pubkey());
    let tl = Timelocks::after(START);
    // Mallory front-runs by dusting the PDA address so CreateAccount would fail.
    e.chain.fund(&n.escrow, 12_345);
    let bob_before = e.chain.lamports(&e.bob.pubkey());
    assert!(bob_init(&mut e.chain, &n, &e.bob, &e.alice.pubkey(), AMOUNT, &tl).is_ok());
    let rent = e.chain.rent_exempt_escrow();
    let ev = e.chain.escrow(&n.escrow).unwrap();
    assert_eq!(ev.lamports, rent + AMOUNT + 12_345);
    assert_eq!(e.chain.svm.get_account(&n.escrow).unwrap().data.len(), ESCROW_LEN);
    assert_eq!(e.chain.lamports(&e.bob.pubkey()), bob_before - rent - AMOUNT);
    // Full happy path still works; the closer receives rent + dust.
    e.chain.warp(START + 10);
    assert!(lock_claim(&mut e.chain, &e.alice, &e.bob, &n).is_ok());
    assert!(finalize_claim(&mut e.chain, &e.alice, &n).is_ok());
    assert!(close_escrow(&mut e.chain, &e.bob, &n).is_ok());
    assert_eq!(e.chain.lamports(&e.bob.pubkey()), bob_before - AMOUNT + 12_345);
}
