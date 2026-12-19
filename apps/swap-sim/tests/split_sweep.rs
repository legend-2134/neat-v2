//! Full 2-leg Split & Sweep:
//! SOL_in → Maker A (leg-1 PTLC, SOL→XMR) → local native Monero vault →
//! 3 randomized splits → Makers B, C, D (leg-2 PTLCs, XMR→SOL) → 3 fresh SOL outputs.
//! Makers are chosen by the signed RFQ auction; the plan is audited; every swap
//! runs on the real escrow; SOL and XMR are conserved exactly.

use std::collections::{BTreeMap, BTreeSet};

use rand_core::{OsRng, RngCore};
use rfq_engine::{rank_quotes, select_disjoint, verify_quote, Direction, Maker, QuoteRequest, SignedQuote};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use swap_sim::{chain::Chain, sim::*};
use xmr_core::{
    l1,
    lws::LocalLwsStub,
    monero::Network,
    split::{audit, plan, Disclosure, Leg, SplitRequest},
    vault::{HotVault, KdfParams, VaultCredentials},
};

const NOW_MS: u64 = 1_700_000_000_000;
const MONERO_FEE: u64 = 30_000_000; // piconero per Monero tx (lock or sweep)
const SOL_IN: u64 = 10_000_000_000;
const K: usize = 3;

struct MakerNode {
    rfq: Maker,
    sol: Keypair,
}

fn request(direction: Direction, base_amount: u64) -> QuoteRequest {
    let mut request_id = [0u8; 32];
    OsRng.fill_bytes(&mut request_id);
    QuoteRequest { direction, base_amount, max_slippage_bps: 60, desired_tier: None, request_id }
}

fn quotes(makers: &[MakerNode], req: &QuoteRequest) -> Vec<SignedQuote> {
    let all: Vec<SignedQuote> = makers.iter().map(|m| m.rfq.quote(req, &reference_mid(), NOW_MS).unwrap()).collect();
    let ranked = rank_quotes(req, &all, &reference_mid(), NOW_MS);
    assert_eq!(ranked.len(), makers.len(), "every honest quote verifies");
    ranked.into_iter().map(|r| r.quote).collect()
}

fn node<'a>(makers: &'a [MakerNode], q: &SignedQuote) -> &'a MakerNode {
    makers.iter().find(|m| m.rfq.pubkey() == q.maker_pubkey).unwrap()
}

/// One PTLC on the real escrow. `alice` sells XMR (locks it), `bob` funds SOL.
/// Returns the one-time key that the XMR buyer (Bob) can now spend, and Bob's sweep key.
#[allow(clippy::too_many_arguments)]
fn run_ptlc(
    chain: &mut Chain,
    lws: &LocalLwsStub,
    slot: &mut u64,
    alice: &Keypair,
    bob: &Keypair,
    lamports: u64,
    piconero: u64,
    confs: u64,
    observed: &mut Vec<(Address, Address)>,
) -> (l1::TxOutput, zeroize::Zeroizing<curve25519_dalek::Scalar>) {
    chain.warp(*slot);
    let n = negotiate(chain, &mut OsRng, &alice.pubkey(), &bob.pubkey());
    let tl = Timelocks::after(*slot);
    assert!(bob_init(chain, &n, bob, &alice.pubkey(), lamports, &tl).is_ok());
    assert!(alice_verifies_escrow(chain, &n, &alice.pubkey(), &bob.pubkey(), lamports, &tl));
    let height = lws.tip_height() + 1;
    let out = alice_locks_xmr(&n, piconero, height, &mut OsRng);
    lws.push_output(out, [height as u8; 32]);
    lws.set_tip_height(height + confs.max(1) - 1);
    // Bob approves the claim path only after verifying the lock.
    let scanned = watch_lock(lws, &n.bob_view, piconero, confs.max(1)).expect("lock verified");
    chain.warp(*slot + 10);
    assert!(lock_claim(chain, alice, bob, &n).is_ok());
    assert!(finalize_claim(chain, alice, &n).is_ok());
    let e = chain.escrow(&n.escrow).unwrap();
    observed.push((Address::new_from_array(e.bob), Address::new_from_array(e.alice)));
    let x_out = sweep_key(&scanned, &revealed_scalar(&e), &n.bob_keys.spend_share(), &n.p_swap());
    chain.warp(*slot + 20);
    assert!(close_escrow(chain, bob, &n).is_ok());
    assert!(chain.escrow(&n.escrow).is_none());
    *slot += 100;
    (out, x_out)
}

#[test]
fn two_leg_split_and_sweep_is_unlinkable_and_conserving() {
    let mut chain = Chain::new();
    let lws = LocalLwsStub::new();
    lws.set_tip_height(3_000_000);
    let mut slot = 10_000u64;

    let makers: Vec<MakerNode> = (1..=5u8).map(|i| MakerNode { rfq: test_maker(i), sol: Keypair::new() }).collect();
    for m in &makers {
        chain.fund(&m.sol.pubkey(), 100_000_000_000);
    }
    let sol_in = Keypair::new();
    chain.fund(&sol_in.pubkey(), 20_000_000_000);
    let outs: Vec<Keypair> = (0..K).map(|_| Keypair::new()).collect();
    let participants: Vec<Address> = makers
        .iter()
        .map(|m| m.sol.pubkey())
        .chain([sol_in.pubkey()])
        .chain(outs.iter().map(|o| o.pubkey()))
        .collect();
    let total_before: u64 = participants.iter().map(|a| chain.lamports(a)).sum();
    let before: BTreeMap<Address, u64> = participants.iter().map(|a| (*a, chain.lamports(a))).collect();

    // ---- RFQ leg 1 (SOL → XMR). Requests carry no addresses.
    let req1 = request(Direction::SolToXmr, SOL_IN);
    let leg1_quotes = quotes(&makers, &req1);
    let best1 = leg1_quotes[0].clone();
    verify_quote(&best1, &req1, &reference_mid(), NOW_MS).unwrap();
    assert!(best1.fee_bps <= 35);
    let xmr_from_leg1 = best1.output_amount;

    // ---- Plan leg 2 from the XMR that will land in the vault.
    let vault_amount = xmr_from_leg1 - MONERO_FEE; // one sweep tx
    let leg2_total = vault_amount - K as u64 * MONERO_FEE; // one lock tx per split
    let mut split_req = SplitRequest {
        sol_in_lamports: SOL_IN,
        sol_in_address: sol_in.pubkey().to_bytes(),
        leg2_input_amount: leg2_total,
        k: K,
        dust_floor: 50_000_000_000, // 0.05 XMR
        round_unit: 1_000_000_000,
        makers: makers.iter().map(|m| m.rfq.pubkey()).collect(),
        fresh_outputs: outs.iter().map(|o| o.pubkey().to_bytes()).collect(),
        jitter_secs: (30, 600),
    };
    let mut p = plan(&split_req, &mut OsRng).unwrap();
    assert_eq!(p.splits.iter().map(|s| s.amount).sum::<u64>(), leg2_total);
    assert!(p.splits.windows(2).all(|w| w[0].start_offset_secs <= w[1].start_offset_secs));

    // ---- RFQ leg 2: quote each split; pick disjoint makers by the auction.
    let leg2_reqs: Vec<QuoteRequest> = p.splits.iter().map(|s| request(Direction::XmrToSol, s.amount)).collect();
    let leg2_sets: Vec<Vec<SignedQuote>> = leg2_reqs.iter().map(|r| quotes(&makers, r)).collect();
    let sel = select_disjoint(&leg1_quotes, &leg2_sets).unwrap();
    assert_eq!(sel.leg1, best1, "the best leg-1 maker is feasible");
    for (q, r) in sel.leg2.iter().zip(&leg2_reqs) {
        verify_quote(q, r, &reference_mid(), NOW_MS).unwrap();
    }
    // Bind the plan to the auction's makers and re-audit.
    p.leg1.maker = sel.leg1.maker_pubkey;
    for (s, q) in p.splits.iter_mut().zip(&sel.leg2) {
        s.maker = q.maker_pubkey;
    }
    p.disclosures = std::iter::once(Disclosure { maker: p.leg1.maker, leg: Leg::One, sol_address: p.leg1.sol_in_address })
        .chain(p.splits.iter().map(|s| Disclosure { maker: s.maker, leg: Leg::Two, sol_address: s.sol_out_address }))
        .collect();
    audit(&p).unwrap();
    split_req.makers.clear(); // no longer needed

    // ---- Execute leg 1: user is the SOL funder (Bob role), Maker A locks XMR (Alice role).
    let mut observed: Vec<(Address, Address)> = Vec::new();
    let maker_a = node(&makers, &sel.leg1);
    let (leg1_out, x_leg1) = run_ptlc(
        &mut chain, &lws, &mut slot, &maker_a.sol, &sol_in, best1.input_amount, best1.output_amount, 1, &mut observed,
    );
    assert_eq!(best1.input_amount, SOL_IN);

    // ---- Sweep into the local encrypted vault (seed never derived from a wallet signature).
    let vault = HotVault::generate(&mut OsRng);
    let creds = VaultCredentials { pin: b"483920", wallet_sig_entropy: &[7u8; 64], prf_secret: None };
    let sealed = vault.seal(&creds, KdfParams::insecure_low_cost_for_tests(), &mut OsRng).unwrap();
    let vault = HotVault::unseal(&sealed, &creds).unwrap();
    let vk = vault.keys();
    assert_eq!(
        curve25519_dalek::EdwardsPoint::mul_base(&x_leg1).compress().to_bytes(),
        leg1_out.one_time_key,
        "user controls the leg-1 XMR"
    );
    let sweep = l1::create_output(&xmr_core::scalar::random_nonzero_scalar(&mut OsRng), &vk.spend_pub(), &vk.view_pub(), 0, vault_amount, lws.tip_height() + 1);
    let in_vault = l1::scan_output(&vk.view, &vk.spend_pub(), &sweep).unwrap();
    assert_eq!(in_vault.amount, vault_amount);
    assert!(vault.address(Network::Mainnet).to_base58().starts_with('4'));

    // ---- Execute leg 2: user (Alice role, fresh SOL address each) sells XMR splits to B, C, D.
    let mut xmr_locked_leg2 = 0u64;
    for (split, q) in p.splits.iter().zip(&sel.leg2) {
        let out_kp = outs.iter().find(|o| o.pubkey().to_bytes() == split.sol_out_address).unwrap();
        let m = node(&makers, q);
        assert_eq!(q.input_amount, split.amount);
        let (_o, _x) = run_ptlc(
            &mut chain, &lws, &mut slot, out_kp, &m.sol, q.output_amount, q.input_amount, q.required_xmr_confs as u64, &mut observed,
        );
        xmr_locked_leg2 += q.input_amount;
        assert_eq!(chain.lamports(&out_kp.pubkey()), before[&out_kp.pubkey()] + q.output_amount);
    }

    // ---- Unlinkability: what each maker saw on-chain.
    let mut seen_by: BTreeMap<Address, BTreeSet<Address>> = BTreeMap::new();
    for (bob, alice) in &observed {
        let (maker, user_addr) = if *bob == sol_in.pubkey() { (*alice, *bob) } else { (*bob, *alice) };
        seen_by.entry(maker).or_default().insert(user_addr);
    }
    assert_eq!(seen_by.len(), 1 + K, "four distinct makers");
    let out_set: BTreeSet<Address> = outs.iter().map(|o| o.pubkey()).collect();
    for (maker, addrs) in &seen_by {
        assert_eq!(addrs.len(), 1, "maker {maker} saw exactly one user address");
        let a = addrs.iter().next().unwrap();
        assert!(!(addrs.contains(&sol_in.pubkey()) && addrs.iter().any(|x| out_set.contains(x))));
        assert!(*a == sol_in.pubkey() || out_set.contains(a));
    }

    // ---- Exact conservation.
    let total_after: u64 = participants.iter().map(|a| chain.lamports(a)).sum();
    assert_eq!(total_after, total_before, "SOL conserved across all participants (fees paid by a separate payer)");
    assert_eq!(chain.lamports(&sol_in.pubkey()), before[&sol_in.pubkey()] - SOL_IN, "all escrow rent returned");
    let sol_out_total: u64 = sel.leg2.iter().map(|q| q.output_amount).sum();
    assert_eq!(outs.iter().map(|o| chain.lamports(&o.pubkey())).sum::<u64>(), sol_out_total);
    assert_eq!(xmr_from_leg1, MONERO_FEE + vault_amount);
    assert_eq!(vault_amount, xmr_locked_leg2 + K as u64 * MONERO_FEE, "XMR conserved");

    // All-in cost of the round trip vs mid (two quotes ⇒ two spreads), for the report.
    let mid_out = (SOL_IN as u128 * 2_000 / 3) as u64; // piconero at mid
    println!(
        "split&sweep: {SOL_IN} lamports in → {sol_out_total} lamports out over {K} fresh wallets; \
         leg-1 fee {} bps, leg-2 fees {:?} bps; leg-1 XMR {xmr_from_leg1} (mid {mid_out})",
        best1.fee_bps,
        sel.leg2.iter().map(|q| q.fee_bps).collect::<Vec<_>>()
    );
}
