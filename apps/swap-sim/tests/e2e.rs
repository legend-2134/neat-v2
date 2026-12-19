//! End-to-end swaps with real Curve25519 keys, RFQ quotes, Monero L1 output
//! crypto watched through the LWS stub, and the SBPFv3 escrow in LiteSVM.

use curve25519_dalek::{EdwardsPoint, Scalar};
use rand_core::{OsRng, RngCore};
use rfq_engine::{verify_quote, Direction, QuoteRequest, Tier};
use solana_keypair::Keypair;
use solana_signer::Signer;
use swap_sim::{chain::Chain, sim::*};
use xmr_core::lws::LocalLwsStub;

const START: u64 = 1_000;
const BAL_A: u64 = 3_000_000_000;
const BAL_B: u64 = 50_000_000_000;

struct World {
    chain: Chain,
    alice: Keypair,
    bob: Keypair,
    lws: LocalLwsStub,
}

fn world() -> World {
    let mut chain = Chain::new();
    let (alice, bob) = (Keypair::new(), Keypair::new());
    chain.fund(&alice.pubkey(), BAL_A);
    chain.fund(&bob.pubkey(), BAL_B);
    chain.warp(START);
    World { chain, alice, bob, lws: LocalLwsStub::new() }
}

/// RFQ: Alice sells 1 XMR; maker Bob quotes; Alice verifies the signed quote.
fn rfq_quote() -> (u64, u64, u64) {
    let maker = test_maker(7);
    let mut request_id = [0u8; 32];
    OsRng.fill_bytes(&mut request_id);
    let req = QuoteRequest {
        direction: Direction::XmrToSol,
        base_amount: 1_000_000_000_000,
        max_slippage_bps: 50,
        desired_tier: None,
        request_id,
    };
    let now_ms = 1_700_000_000_000;
    let q = maker.quote(&req, &reference_mid(), now_ms).unwrap();
    verify_quote(&q, &req, &reference_mid(), now_ms).unwrap();
    assert_eq!(q.tier, Tier::FastTrack, "1 XMR ≈ 1.5 SOL is under the 25 SOL fast-fill cap");
    assert!(q.fee_bps <= 35);
    (q.input_amount, q.output_amount, q.required_xmr_confs as u64)
}

/// Common prefix: negotiate, Bob funds, Alice verifies the escrow, Alice locks
/// XMR, both watch it reach the quoted confirmations with the shared view key.
fn setup(w: &mut World) -> (Negotiated, Timelocks, u64, xmr_core::l1::ScannedOutput) {
    let (piconero, lamports, confs) = rfq_quote();
    let n = negotiate(&w.chain, &mut OsRng, &w.alice.pubkey(), &w.bob.pubkey());
    let tl = Timelocks::after(START);
    assert!(bob_init(&mut w.chain, &n, &w.bob, &w.alice.pubkey(), lamports, &tl).is_ok());
    assert!(alice_verifies_escrow(&w.chain, &n, &w.alice.pubkey(), &w.bob.pubkey(), lamports, &tl));
    assert_eq!(w.chain.lamports(&w.bob.pubkey()), BAL_B - w.chain.rent_exempt_escrow() - lamports);

    let out = alice_locks_xmr(&n, piconero, 3_000_000, &mut OsRng);
    w.lws.push_output(out, [0xaa; 32]);
    w.lws.set_tip_height(3_000_000);
    assert!(watch_lock(&w.lws, &n.bob_view, piconero, confs).is_err(), "1 conf < quoted confs");
    w.lws.set_tip_height(3_000_000 + confs - 1);
    let seen_by_bob = watch_lock(&w.lws, &n.bob_view, piconero, confs).expect("Bob sees exact amount");
    let seen_by_alice = watch_lock(&w.lws, &n.alice_view, piconero, confs).expect("Alice sees exact amount");
    assert_eq!(seen_by_bob.output, seen_by_alice.output);
    // A view key alone never yields the spend key.
    assert!(seen_by_bob.one_time_spend_key(&n.bob_keys.spend_share()).is_err());
    (n, tl, lamports, seen_by_bob)
}

fn assert_closed(w: &World, n: &Negotiated) {
    assert!(w.chain.escrow(&n.escrow).is_none());
    assert_eq!(w.chain.lamports(&n.escrow), 0);
}

fn p_out(scanned: &xmr_core::l1::ScannedOutput) -> [u8; 32] {
    scanned.output.one_time_key
}

#[test]
fn happy_claim_bob_sweeps_xmr_and_reclaims_all_rent() {
    let mut w = world();
    let (n, tl, amount, scanned) = setup(&mut w);

    let plan = rfq_engine::TimelockPlan {
        t1_cancel_start: tl.t1c,
        t1_claim_reveal_end: tl.t1r,
        t2_slash_start: tl.t2,
    };
    plan.validate(START).unwrap();
    w.chain.warp(START + 2_000);
    assert!(plan.alice_may_broadcast_lock_claim(START + 2_000));
    // Bob co-signs only because watch_lock verified the XMR lock in setup().
    assert!(lock_claim(&mut w.chain, &w.alice, &w.bob, &n).is_ok());
    // Client rule: Alice reveals s_a only after ClaimLocked is final, before the guard cutoff.
    assert_eq!(w.chain.escrow(&n.escrow).unwrap().state, 1);
    assert!(plan.alice_may_broadcast_finalize(START + 2_000, true));
    assert!(finalize_claim(&mut w.chain, &w.alice, &n).is_ok());
    assert_eq!(w.chain.lamports(&w.alice.pubkey()), BAL_A + amount);

    // Bob reads s_a from the escrow and reconstructs the Monero spend key.
    let e = w.chain.escrow(&n.escrow).unwrap();
    assert_eq!(e.state, 3);
    let s_a = revealed_scalar(&e);
    let x_out = sweep_key(&scanned, &s_a, &n.bob_keys.spend_share(), &n.p_swap());
    assert_eq!(EdwardsPoint::mul_base(&x_out).compress().to_bytes(), p_out(&scanned));
    assert_eq!(*n.alice_keys.spend_share() + *n.bob_keys.spend_share(), s_a + *n.bob_keys.spend_share());

    assert!(close_escrow(&mut w.chain, &w.bob, &n).is_ok());
    assert_closed(&w, &n);
    // Zero net rent: Bob is down exactly `amount`.
    assert_eq!(w.chain.lamports(&w.bob.pubkey()), BAL_B - amount);
}

#[test]
fn clean_two_step_refund_alice_recovers_xmr() {
    let mut w = world();
    let (n, tl, _amount, scanned) = setup(&mut w);

    // Alice never claims; Bob cancels in two phases.
    w.chain.warp(tl.t1c);
    assert!(lock_cancel(&mut w.chain, &w.bob, &n).is_ok());
    assert_eq!(w.chain.escrow(&n.escrow).unwrap().state, 2);
    assert!(execute_refund(&mut w.chain, &w.bob, &n).is_ok());

    let e = w.chain.escrow(&n.escrow).unwrap();
    assert_eq!(e.state, 4);
    let s_b = revealed_scalar(&e);
    let x_out = sweep_key(&scanned, &n.alice_keys.spend_share(), &s_b, &n.p_swap());
    assert_eq!(EdwardsPoint::mul_base(&x_out).compress().to_bytes(), p_out(&scanned));

    assert!(close_escrow(&mut w.chain, &w.alice, &n).is_ok());
    assert_closed(&w, &n);
    // Bob got his SOL back; Alice received the rent reserve for closing.
    assert_eq!(w.chain.lamports(&w.bob.pubkey()), BAL_B - w.chain.rent_exempt_escrow());
    assert_eq!(w.chain.lamports(&w.alice.pubkey()), BAL_A + w.chain.rent_exempt_escrow());
}

fn assert_no_secret_leaked(w: &World, n: &Negotiated) {
    let e = w.chain.escrow(&n.escrow).unwrap();
    assert_eq!(e.state, 5);
    assert_eq!(e.revealed_secret, [0u8; 32], "slash reveals no scalar");
    assert_ne!(e.revealed_secret, n.alice_keys.spend_share().to_bytes());
}

#[test]
fn anti_griefing_slash_from_passive_open() {
    let mut w = world();
    let (n, tl, amount, _scanned) = setup(&mut w);
    // Alice is not ready to claim; Bob goes passive and never cancels.
    w.chain.warp(tl.t2 - 1);
    assert_eq!(slash_grief(&mut w.chain, &w.alice, &n).code(), Some(3), "too early");
    w.chain.warp(tl.t2);
    assert!(slash_grief(&mut w.chain, &w.alice, &n).is_ok());
    assert_no_secret_leaked(&w, &n);
    assert_eq!(w.chain.lamports(&w.alice.pubkey()), BAL_A + amount);
    assert!(close_escrow(&mut w.chain, &w.alice, &n).is_ok());
    assert_closed(&w, &n);
}

#[test]
fn anti_griefing_slash_from_stalled_cancel_locked() {
    let mut w = world();
    let (n, tl, amount, _scanned) = setup(&mut w);
    w.chain.warp(tl.t1c + 10);
    assert!(lock_cancel(&mut w.chain, &w.bob, &n).is_ok());
    // Bob ransoms: never calls execute_refund. At t2 his refund window is gone.
    w.chain.warp(tl.t2);
    assert_eq!(execute_refund(&mut w.chain, &w.bob, &n).code(), Some(4), "too late");
    assert!(slash_grief(&mut w.chain, &w.alice, &n).is_ok());
    assert_no_secret_leaked(&w, &n);
    assert_eq!(w.chain.lamports(&w.alice.pubkey()), BAL_A + amount);
    assert!(close_escrow(&mut w.chain, &w.alice, &n).is_ok());
    assert_closed(&w, &n);
    assert_eq!(w.chain.lamports(&w.alice.pubkey()), BAL_A + amount + w.chain.rent_exempt_escrow());
}

/// Audit H1: a reveal that lands too late fails on-chain but still publishes the
/// secret in its instruction data. The client guards refuse to broadcast inside
/// the danger zone, for both parties.
#[test]
fn late_reveal_guards_close_the_failed_tx_leak() {
    let mut w = world();
    let (n, tl, _amount, _scanned) = setup(&mut w);
    let plan = rfq_engine::TimelockPlan { t1_cancel_start: tl.t1c, t1_claim_reveal_end: tl.t1r, t2_slash_start: tl.t2 };
    w.chain.warp(START + 10);
    assert!(lock_claim(&mut w.chain, &w.alice, &w.bob, &n).is_ok());
    // The danger: a finalize landing at t1r fails yet carries s_a.
    w.chain.warp(tl.t1r);
    let late = w.chain.op_ix(swap_sim::chain::tag::FINALIZE_CLAIM, &w.alice.pubkey(), &n.escrow, Some(n.alice_keys.spend_share().to_bytes()));
    assert_eq!(&late.data[1..], &n.alice_keys.spend_share().to_bytes()[..], "secret is in the instruction data");
    assert_eq!(finalize_claim(&mut w.chain, &w.alice, &n).code(), Some(4), "TooLate, but s_a was broadcast");
    // The guard: Alice's client stops broadcasting ALICE_REVEAL_GUARD_SLOTS before t1r,
    // and Bob's stops 1,500 slots before t2.
    assert!(plan.alice_may_broadcast_finalize(tl.t1r - rfq_engine::ALICE_REVEAL_GUARD_SLOTS - 1, true));
    assert!(!plan.alice_may_broadcast_finalize(tl.t1r - rfq_engine::ALICE_REVEAL_GUARD_SLOTS, true));
    assert!(!plan.alice_may_broadcast_finalize(tl.t1r - 1_000, false), "never before ClaimLocked is final");
    assert!(plan.bob_may_broadcast_refund(tl.t2 - 1_501));
    assert!(!plan.bob_may_broadcast_refund(tl.t2 - 1_500));
}

#[test]
fn key_reconstruction_is_exactly_sa_plus_sb_mod_l() {
    let w = world();
    let n = negotiate(&w.chain, &mut OsRng, &w.alice.pubkey(), &w.bob.pubkey());
    let x: Scalar = *n.alice_keys.spend_share() + *n.bob_keys.spend_share();
    assert_eq!(EdwardsPoint::mul_base(&x), n.p_swap());
    assert_eq!(n.alice_view.address.to_base58(), n.bob_view.address.to_base58());
    assert!(n.alice_view.address.to_base58().starts_with('4'), "mainnet standard address");
}
