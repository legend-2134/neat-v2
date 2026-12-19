use ed25519_dalek::{Signer, SigningKey};

use crate::*;

const NOW: u64 = 1_800_000_000_000;
const CAP: u64 = 25_000_000_000; // 25 SOL

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn cfg(seed: u8) -> MakerConfig {
    MakerConfig {
        signing_key: key(seed),
        fast_fill_cap_lamports: CAP,
        base_spread_bps: 20,
        fast_fill_premium_bps: 12,
        instant_spread_bps: 20,
        fast_confs: 2,
        standard_confs: 10,
        max_fee_bps: 32,
        quote_ttl_ms: 5_000,
    }
}

fn maker(seed: u8) -> Maker {
    Maker::new(cfg(seed)).unwrap()
}

/// 1 XMR = 2.5 SOL -> 400 piconero per lamport.
fn mid() -> Price {
    Price::new(1_000_000_000_000, 2_500_000_000).unwrap()
}

fn req(direction: Direction, base_amount: u64, desired_tier: Option<Tier>) -> QuoteRequest {
    QuoteRequest { direction, base_amount, max_slippage_bps: 50, desired_tier, request_id: [7u8; 32] }
}

fn resign(mut q: SignedQuote, k: &SigningKey) -> SignedQuote {
    q.maker_pubkey = k.verifying_key().to_bytes();
    q.signature = k.sign(&q.signing_bytes()).to_bytes();
    q
}

const SOL_10: u64 = 10_000_000_000;
const XMR_4: u64 = 4_000_000_000_000; // 4 XMR = 10 SOL, under the cap
const XMR_40: u64 = 40_000_000_000_000; // 40 XMR = 100 SOL, above the cap

fn instant_pair() -> (QuoteRequest, SignedQuote) {
    let r = req(Direction::SolToXmr, SOL_10, None);
    let q = maker(1).quote(&r, &mid(), NOW).unwrap();
    (r, q)
}
fn fast_pair() -> (QuoteRequest, SignedQuote) {
    let r = req(Direction::XmrToSol, XMR_4, None);
    let q = maker(1).quote(&r, &mid(), NOW).unwrap();
    (r, q)
}
fn whale_pair() -> (QuoteRequest, SignedQuote) {
    let r = req(Direction::XmrToSol, XMR_40, None);
    let q = maker(1).quote(&r, &mid(), NOW).unwrap();
    (r, q)
}

// ---------- fee math ----------

#[test]
fn fee_math_clears_under_35_bps_for_every_tier() {
    let (ri, qi) = instant_pair();
    let (rf, qf) = fast_pair();
    let (rw, qw) = whale_pair();
    assert_eq!((qi.tier, qi.fee_bps, qi.required_xmr_confs), (Tier::Instant, 20, 0));
    assert_eq!((qf.tier, qf.fee_bps, qf.required_xmr_confs), (Tier::FastTrack, 32, 2));
    assert_eq!((qw.tier, qw.fee_bps, qw.required_xmr_confs), (Tier::WhaleStandard, 20, 10));

    // Exact outputs: 10 SOL * 400 * 0.998 piconero; 4 XMR / 400 * 0.9968 lamports.
    assert_eq!(qi.output_amount, 3_992_000_000_000);
    assert_eq!(qf.output_amount, 9_968_000_000);
    assert_eq!(qw.output_amount, 99_800_000_000);

    for (r, q, router) in [(&ri, &qi, 5u16), (&rf, &qf, 3), (&rw, &qw, 5)] {
        let all_in = all_in_bps(q.fee_bps, router).unwrap();
        assert!(all_in <= MAX_ALL_IN_BPS, "{:?} all-in {all_in}", q.tier);
        verify_quote_with_router_fee(q, r, &mid(), NOW, router).unwrap();
    }
    assert!(all_in_bps(qf.fee_bps, 2).unwrap() < MAX_ALL_IN_BPS);
    // FastTrack 32 + router 4 = 36 breaks the ceiling.
    assert!(matches!(all_in_bps(32, 4), Err(Error::FeeAboveCap { fee_bps: 36, .. })));
    assert!(verify_quote_with_router_fee(&qf, &rf, &mid(), NOW, 4).is_err());
    assert_eq!(all_in_bps(0, 6), Err(Error::RouterFeeTooHigh(6)));
    assert_eq!(all_in_bps(30, DEFAULT_ROUTER_FEE_BPS), Ok(30));
}

#[test]
fn maker_config_bounds() {
    let mut c = cfg(1);
    c.max_fee_bps = 36;
    assert!(Maker::new(c).is_err());
    let mut c = cfg(1);
    c.fast_confs = 3;
    assert!(Maker::new(c).is_err());
    let mut c = cfg(1);
    c.fast_confs = 0;
    assert!(Maker::new(c).is_err());
    let mut c = cfg(1);
    c.standard_confs = 9;
    assert!(Maker::new(c).is_err());
    let mut c = cfg(1);
    c.fast_fill_premium_bps = 13; // 20 + 13 > max_fee 32
    assert!(Maker::new(c).is_err());
}

#[test]
fn slippage_bound_is_all_in_vs_reference_mid() {
    let (rw, qw) = whale_pair();

    // Slippage is all-in: exactly at the fee passes (exact amounts), one bps tighter fails.
    let mut r = rw.clone();
    r.max_slippage_bps = 20;
    verify_quote(&qw, &r, &mid(), NOW).unwrap();
    r.max_slippage_bps = 19;
    assert_eq!(verify_quote(&qw, &r, &mid(), NOW), Err(Error::SlippageExceeded));
    // Mid moved 1% against the maker's quote -> outside 50 bps tolerance.
    let moved = Price::new(1_000_000_000_000, 2_525_000_000).unwrap();
    assert_eq!(verify_quote(&qw, &rw, &moved, NOW), Err(Error::SlippageExceeded));
    // Maker's own mid 10 bps off the router's: 20 bps fee + 10 bps drift fits in 50.
    let drift = Price::new(1_000_000_000_000, 2_502_500_000).unwrap();
    verify_quote(&qw, &rw, &drift, NOW).unwrap();
}

#[test]
fn router_fee_counts_toward_slippage() {
    let (rw, qw) = whale_pair();
    // Output is exactly 20 bps under mid: passes at 20 bps tolerance with no router fee,
    // fails once any router fee comes off the taker's side.
    let mut r = rw.clone();
    r.max_slippage_bps = 20;
    verify_quote_with_router_fee(&qw, &r, &mid(), NOW, 0).unwrap();
    assert_eq!(verify_quote_with_router_fee(&qw, &r, &mid(), NOW, 1), Err(Error::SlippageExceeded));
    // 99_800_000_000 * 9_995 / 10_000 = 99_750_100_000 net, vs 25 bps floor 99_750_000_000.
    r.max_slippage_bps = 25;
    verify_quote_with_router_fee(&qw, &r, &mid(), NOW, 5).unwrap();
    r.max_slippage_bps = 24;
    verify_quote_with_router_fee(&qw, &r, &mid(), NOW, 0).unwrap();
    assert_eq!(verify_quote_with_router_fee(&qw, &r, &mid(), NOW, 5), Err(Error::SlippageExceeded));
}

// ---------- signatures ----------

#[test]
fn every_wire_byte_flip_is_rejected() {
    for (r, q) in [instant_pair(), fast_pair(), whale_pair()] {
        verify_quote(&q, &r, &mid(), NOW).unwrap();
        let wire = q.to_wire_bytes();
        assert_eq!(SignedQuote::from_wire_bytes(&wire).unwrap(), q);
        let mut checked = 0;
        for i in 0..wire.len() {
            for mask in [0x01u8, 0x80] {
                let mut w = wire;
                w[i] ^= mask;
                let Ok(t) = SignedQuote::from_wire_bytes(&w) else { continue };
                assert!(verify_signature(&t).is_err(), "byte {i} mask {mask:#x} passed sig");
                assert!(verify_quote(&t, &r, &mid(), NOW).is_err());
                checked += 1;
            }
        }
        assert!(checked > 2 * (QUOTE_WIRE_LEN - 2));
    }
}

#[test]
fn field_tampering_is_rejected() {
    let (r, q) = fast_pair();
    type Mutation = Box<dyn Fn(&mut SignedQuote)>;
    let mutations: Vec<(&str, Mutation)> = vec![
        ("input_amount", Box::new(|q| q.input_amount += 1)),
        ("output_amount", Box::new(|q| q.output_amount += 1)),
        ("confs", Box::new(|q| q.required_xmr_confs = 1)),
        ("expiry", Box::new(|q| q.expiry_unix_ms += 60_000)),
        ("fee", Box::new(|q| q.fee_bps -= 1)),
        ("tier", Box::new(|q| q.tier = Tier::WhaleStandard)),
        ("quote_id", Box::new(|q| q.quote_id[31] ^= 1)),
        ("maker_key", Box::new(|q| q.maker_pubkey = key(2).verifying_key().to_bytes())),
        ("signature", Box::new(|q| q.signature[0] ^= 1)),
    ];
    for (name, m) in mutations {
        let mut t = q.clone();
        m(&mut t);
        assert!(verify_signature(&t).is_err(), "{name} tamper passed");
        assert!(verify_quote(&t, &r, &mid(), NOW).is_err());
    }
    // Garbage key bytes are rejected outright.
    let mut t = q.clone();
    t.maker_pubkey = [0xff; 32];
    assert!(verify_signature(&t).is_err());
}

#[test]
fn expired_quote_rejected() {
    let (r, q) = instant_pair();
    verify_quote(&q, &r, &mid(), q.expiry_unix_ms - 1).unwrap();
    assert_eq!(verify_quote(&q, &r, &mid(), q.expiry_unix_ms), Err(Error::Expired));
    assert_eq!(verify_quote(&q, &r, &mid(), q.expiry_unix_ms + 1), Err(Error::Expired));
}

#[test]
fn wrong_request_binding_rejected() {
    let (r, q) = fast_pair();
    let mut other = r.clone();
    other.request_id[0] ^= 1;
    assert_eq!(verify_quote(&q, &other, &mid(), NOW), Err(Error::RequestIdMismatch));
    let mut other = r.clone();
    other.direction = Direction::SolToXmr;
    assert_eq!(verify_quote(&q, &other, &mid(), NOW), Err(Error::DirectionMismatch));
    let mut other = r.clone();
    other.base_amount += 1;
    assert_eq!(verify_quote(&q, &other, &mid(), NOW), Err(Error::AmountMismatch));
    let mut other = r.clone();
    other.desired_tier = Some(Tier::WhaleStandard);
    assert!(matches!(verify_quote(&q, &other, &mid(), NOW), Err(Error::TierInconsistent(_))));
}

#[test]
fn inconsistent_tier_confs_rejected_even_if_signed() {
    let k = key(1);
    let (rf, qf) = fast_pair();
    let (rw, qw) = whale_pair();
    let (ri, qi) = instant_pair();
    let bad = |mut q: SignedQuote, f: &dyn Fn(&mut SignedQuote)| {
        f(&mut q);
        resign(q, &k)
    };
    for confs in [0u8, 3, 10] {
        let t = bad(qf.clone(), &|q| q.required_xmr_confs = confs);
        assert!(matches!(verify_quote(&t, &rf, &mid(), NOW), Err(Error::TierInconsistent(_))));
    }
    let t = bad(qf.clone(), &|q| q.required_xmr_confs = 1);
    verify_quote(&t, &rf, &mid(), NOW).unwrap();
    let t = bad(qw.clone(), &|q| q.required_xmr_confs = 9);
    assert!(matches!(verify_quote(&t, &rw, &mid(), NOW), Err(Error::TierInconsistent(_))));
    let t = bad(qf.clone(), &|q| q.tier = Tier::Instant);
    assert!(matches!(verify_quote(&t, &rf, &mid(), NOW), Err(Error::TierInconsistent(_))));
    let t = bad(qi.clone(), &|q| q.required_xmr_confs = 1);
    assert!(matches!(verify_quote(&t, &ri, &mid(), NOW), Err(Error::TierInconsistent(_))));
    let t = bad(qi.clone(), &|q| q.fee_bps = 36);
    assert!(matches!(verify_quote(&t, &ri, &mid(), NOW), Err(Error::FeeAboveCap { .. })));
}

// ---------- tier selection / fast-fill cap ----------

#[test]
fn fast_fill_cap_boundary() {
    let m = maker(1);
    // 1000 piconero per lamport: cap in piconero is exactly CAP * 1000.
    let p = Price::new(1_000, 1).unwrap();
    let at = m.quote(&req(Direction::XmrToSol, CAP * 1_000, None), &p, NOW).unwrap();
    assert_eq!((at.tier, at.required_xmr_confs, at.fee_bps), (Tier::FastTrack, 2, 32));
    let over = m.quote(&req(Direction::XmrToSol, CAP * 1_000 + 1, None), &p, NOW).unwrap();
    assert_eq!((over.tier, over.required_xmr_confs, over.fee_bps), (Tier::WhaleStandard, 10, 20));
    assert_eq!(
        m.quote(&req(Direction::XmrToSol, CAP * 1_000 + 1, Some(Tier::FastTrack)), &p, NOW),
        Err(Error::FastFillCapExceeded)
    );
    let ok = m.quote(&req(Direction::XmrToSol, CAP * 1_000, Some(Tier::FastTrack)), &p, NOW);
    assert_eq!(ok.unwrap().tier, Tier::FastTrack);

    // Same boundary at the realistic 400 piconero/lamport mid.
    let at = m.quote(&req(Direction::XmrToSol, CAP * 400, None), &mid(), NOW).unwrap();
    assert_eq!(at.tier, Tier::FastTrack);
    let over = m.quote(&req(Direction::XmrToSol, CAP * 400 + 1, None), &mid(), NOW).unwrap();
    assert_eq!(over.tier, Tier::WhaleStandard);

    // Voluntary WhaleStandard below cap is allowed; Instant is SOL->XMR only.
    let w = m.quote(&req(Direction::XmrToSol, XMR_4, Some(Tier::WhaleStandard)), &mid(), NOW);
    assert_eq!(w.unwrap().tier, Tier::WhaleStandard);
    assert!(matches!(
        m.quote(&req(Direction::XmrToSol, XMR_4, Some(Tier::Instant)), &mid(), NOW),
        Err(Error::TierNotAllowed { .. })
    ));
    assert!(matches!(
        m.quote(&req(Direction::SolToXmr, SOL_10, Some(Tier::FastTrack)), &mid(), NOW),
        Err(Error::TierNotAllowed { .. })
    ));
    // SOL->XMR is always Instant regardless of size.
    let big = m.quote(&req(Direction::SolToXmr, CAP * 10, None), &mid(), NOW).unwrap();
    assert_eq!((big.tier, big.required_xmr_confs), (Tier::Instant, 0));
}

#[test]
fn quote_request_has_no_address_fields() {
    let r = req(Direction::XmrToSol, XMR_4, Some(Tier::FastTrack));
    // Exhaustive destructure: adding any field (e.g. an address) fails to compile.
    let QuoteRequest { direction, base_amount, max_slippage_bps, desired_tier, request_id } =
        r.clone();
    let bytes = r.to_canonical_bytes();
    assert_eq!(bytes.len(), REQUEST_CANONICAL_LEN);
    assert_eq!(REQUEST_CANONICAL_LEN, 1 + 8 + 2 + 1 + 32);
    assert_eq!(bytes[0], 1);
    assert_eq!(&bytes[1..9], &base_amount.to_le_bytes());
    assert_eq!(&bytes[9..11], &max_slippage_bps.to_le_bytes());
    assert_eq!(bytes[11], 1);
    assert_eq!(&bytes[12..], &request_id);
    let _ = (direction, desired_tier);
}

// ---------- ranking ----------

fn shuffle<T: Clone>(v: &[T], seed: u64) -> Vec<T> {
    let mut out = v.to_vec();
    let mut s = seed;
    for i in (1..out.len()).rev() {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        out.swap(i, (s >> 33) as usize % (i + 1));
    }
    out
}

fn makers_with(spec: &[(u8, u16, u16, u8)]) -> Vec<Maker> {
    spec.iter()
        .map(|&(seed, base, prem, fast_confs)| {
            let mut c = cfg(seed);
            c.base_spread_bps = base;
            c.fast_fill_premium_bps = prem;
            c.fast_confs = fast_confs;
            c.max_fee_bps = 35;
            Maker::new(c).unwrap()
        })
        .collect()
}

#[test]
fn ranking_is_deterministic_and_ordered() {
    let r = req(Direction::XmrToSol, XMR_4, None);
    let ms = makers_with(&[
        (10, 20, 12, 2), // fee 32, 2 confs
        (11, 20, 12, 1), // fee 32, 1 conf  -> beats seed 10 on confs
        (12, 18, 10, 2), // fee 28          -> best output
        (13, 20, 12, 1), // ties seed 11 exactly -> pubkey breaks it
        (14, 25, 10, 2), // fee 35          -> worst
    ]);
    let mut quotes: Vec<SignedQuote> = ms.iter().map(|m| m.quote(&r, &mid(), NOW).unwrap()).collect();
    // Invalid entries that must be filtered out.
    let mut wrong = r.clone();
    wrong.request_id = [9u8; 32];
    quotes.push(ms[0].quote(&wrong, &mid(), NOW).unwrap());
    quotes.push(ms[2].quote(&r, &mid(), NOW - 10_000).unwrap()); // expired
    let mut forged = quotes[2].clone();
    forged.output_amount += 1_000;
    quotes.push(forged);

    let base = rank_quotes(&r, &quotes, &mid(), NOW);
    assert_eq!(base.len(), 5);
    for seed in 0..50 {
        assert_eq!(rank_quotes(&r, &shuffle(&quotes, seed), &mid(), NOW), base);
    }
    let order: Vec<[u8; 32]> = base.iter().map(|rq| rq.quote.maker_pubkey).collect();
    let pk = |s: u8| key(s).verifying_key().to_bytes();
    let (lo, hi) = if pk(11) < pk(13) { (11, 13) } else { (13, 11) };
    assert_eq!(order, vec![pk(12), pk(lo), pk(hi), pk(10), pk(14)]);
    assert!(base.iter().enumerate().all(|(i, rq)| rq.rank == i));
}

// ---------- Split & Sweep disjoint selection ----------

fn quotes_for(seeds: &[(u8, u16)], request_byte: u8) -> Vec<SignedQuote> {
    let mut r = req(Direction::XmrToSol, XMR_4, None);
    r.request_id = [request_byte; 32];
    seeds
        .iter()
        .map(|&(seed, base)| {
            let mut c = cfg(seed);
            c.base_spread_bps = base;
            c.max_fee_bps = 35;
            Maker::new(c).unwrap().quote(&r, &mid(), NOW).unwrap()
        })
        .collect()
}

#[test]
fn disjoint_selection_falls_back_when_same_maker_is_best() {
    // Maker 1 is best everywhere, then 2, then 3, then 4.
    let all = [(1u8, 10u16), (2, 12), (3, 14), (4, 16)];
    let leg1 = quotes_for(&all, 0xa0);
    let leg2 = vec![quotes_for(&all, 0xb0), quotes_for(&all, 0xb1)];
    let sel = select_disjoint(&leg1, &leg2).unwrap();
    let pk = |s: u8| key(s).verifying_key().to_bytes();
    assert_eq!(sel.leg1.maker_pubkey, pk(1));
    assert_eq!(sel.leg2.iter().map(|q| q.maker_pubkey).collect::<Vec<_>>(), vec![pk(2), pk(3)]);

    // Input order is irrelevant.
    let leg2_shuffled: Vec<_> = leg2.iter().enumerate().map(|(i, v)| shuffle(v, i as u64 + 3)).collect();
    assert_eq!(select_disjoint(&shuffle(&leg1, 99), &leg2_shuffled).unwrap(), sel);

    // Greedy dead end: leg1's best (maker 1) is the only maker for slot 1, so leg 1
    // must fall back to maker 2.
    let leg1 = quotes_for(&[(1, 10), (2, 12)], 0xa0);
    let leg2 = vec![quotes_for(&[(1, 10)], 0xb0)];
    let sel = select_disjoint(&leg1, &leg2).unwrap();
    assert_eq!(sel.leg1.maker_pubkey, pk(2));
    assert_eq!(sel.leg2[0].maker_pubkey, pk(1));
}

#[test]
fn disjoint_selection_impossible_errors() {
    let leg1 = quotes_for(&[(1, 10)], 0xa0);
    assert_eq!(select_disjoint(&leg1, &[quotes_for(&[(1, 10)], 0xb0)]), Err(Error::NoDisjointSelection));
    // Two slots but only one maker other than leg 1's.
    let two = quotes_for(&[(1, 10), (2, 12)], 0xb0);
    assert_eq!(select_disjoint(&leg1, &[two.clone(), two]), Err(Error::NoDisjointSelection));
    assert_eq!(select_disjoint(&[], &[]), Err(Error::NoDisjointSelection));
    assert_eq!(select_disjoint(&leg1, &[vec![]]), Err(Error::NoDisjointSelection));
}

#[test]
fn disjoint_selection_dedups_maker_quotes() {
    // Maker 1 floods leg 1 with extra, worse quotes; only its best one is considered.
    let base = quotes_for(&[(1, 10), (2, 12)], 0xa0);
    let mut leg1 = base.clone();
    for n in 1..20u64 {
        let mut q = base[0].clone();
        q.output_amount -= n;
        q.quote_id[0] ^= n as u8;
        leg1.push(resign(q, &key(1)));
    }
    let leg2 = vec![quotes_for(&[(1, 10), (3, 14)], 0xb0)];
    let sel = select_disjoint(&leg1, &leg2).unwrap();
    assert_eq!(sel.leg1, base[0]);
    assert_eq!(sel.leg2[0].maker_pubkey, key(3).verifying_key().to_bytes());
}

/// Exhaustive lexicographic backtracking over every quote: the reference semantics.
fn brute_force_select(legs: &[Vec<SignedQuote>]) -> Option<Vec<SignedQuote>> {
    fn go(legs: &[Vec<SignedQuote>], picks: &mut Vec<SignedQuote>) -> bool {
        let Some(leg) = legs.get(picks.len()) else { return true };
        let mut sorted = leg.clone();
        sorted.sort_by(rank_cmp);
        for cand in sorted {
            if picks.iter().any(|p| p.maker_pubkey == cand.maker_pubkey) {
                continue;
            }
            picks.push(cand);
            if go(legs, picks) {
                return true;
            }
            picks.pop();
        }
        false
    }
    let mut picks = Vec::new();
    go(legs, &mut picks).then_some(picks)
}

#[test]
fn disjoint_selection_matches_brute_force() {
    let pool: Vec<Vec<SignedQuote>> = (0..5u8)
        .map(|leg| quotes_for(&[(1, 10), (2, 12), (3, 14), (4, 16), (5, 18)], 0xc0 + leg))
        .collect();
    let mut s = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        s >> 33
    };
    let (mut feasible, mut infeasible) = (0, 0);
    for _ in 0..400 {
        let n_legs = 1 + next() as usize % 5;
        let legs: Vec<Vec<SignedQuote>> = (0..n_legs)
            .map(|l| pool[l].iter().filter(|_| next() % 5 < 2).cloned().collect())
            .collect();
        let got = select_disjoint(&legs[0], &legs[1..]);
        match brute_force_select(&legs) {
            Some(want) => {
                feasible += 1;
                let sel = got.unwrap();
                assert_eq!(sel.leg1, want[0]);
                assert_eq!(sel.leg2, want[1..]);
            }
            None => {
                infeasible += 1;
                assert_eq!(got, Err(Error::NoDisjointSelection));
            }
        }
    }
    assert!(feasible > 50 && infeasible > 50, "{feasible} / {infeasible}");
}

#[test]
fn disjoint_selection_infeasible_flood_is_fast() {
    // 9 legs but only 8 makers, each signing 10 distinct quotes per leg. Exhaustive
    // backtracking over this is exponential; the matching check rejects it at once.
    let n_makers = 8u8;
    let legs: Vec<Vec<SignedQuote>> = (0..9u8)
        .map(|leg| {
            let base = quotes_for(&(1..=n_makers).map(|m| (m, 10)).collect::<Vec<_>>(), 0xd0 + leg);
            base.iter()
                .zip(1..=n_makers)
                .flat_map(|(q, seed)| {
                    (0..10u64).map(move |n| {
                        let mut t = q.clone();
                        t.output_amount -= n;
                        t.quote_id[0] ^= n as u8;
                        resign(t, &key(seed))
                    })
                })
                .collect()
        })
        .collect();
    assert!(legs.iter().all(|l| l.len() == 80));
    let start = std::time::Instant::now();
    assert_eq!(select_disjoint(&legs[0], &legs[1..]), Err(Error::NoDisjointSelection));
    let elapsed = start.elapsed();
    assert!(elapsed < std::time::Duration::from_secs(1), "took {elapsed:?}");
    // One more maker makes it feasible, still fast.
    let mut legs = legs;
    for (leg, l) in legs.iter_mut().enumerate() {
        l.extend(quotes_for(&[(n_makers + 1, 22)], 0xd0 + leg as u8));
    }
    let start = std::time::Instant::now();
    let sel = select_disjoint(&legs[0], &legs[1..]).unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    // Best output everywhere is n = 0 quotes; the worst maker (base 22) lands in the last slot.
    assert_eq!(sel.leg2[7].maker_pubkey, key(n_makers + 1).verifying_key().to_bytes());
}

// ---------- timelocks ----------

fn plan(cancel: u64, reveal: u64, slash: u64) -> TimelockPlan {
    TimelockPlan { t1_cancel_start: cancel, t1_claim_reveal_end: reveal, t2_slash_start: slash }
}

#[test]
fn timelock_validation_edges() {
    let created = 100;
    // Exactly at both minimum gaps.
    plan(1_000, 2_500, 20_500).validate(created).unwrap();
    // One slot short on each gap.
    assert!(plan(1_000, 2_499, 20_499).validate(created).is_err());
    assert!(plan(1_000, 2_500, 20_499).validate(created).is_err());
    assert!(plan(1_000, 2_499, 20_500).validate(created).is_err());
    // Ordering violations.
    assert!(plan(1_000, 900, 20_000).validate(created).is_err());
    assert!(plan(1_000, 20_000, 2_500).validate(created).is_err());
    assert!(plan(100, 1_600, 19_600).validate(created).is_err()); // cancel == created
    plan(101, 1_601, 19_601).validate(created).unwrap();
    // Overflow-safe at the top of the range.
    assert!(plan(u64::MAX, u64::MAX, u64::MAX).validate(0).is_err());
}

#[test]
fn bob_refund_cutoff_boundary() {
    let p = plan(1_000, 2_500, 20_500);
    assert_eq!(p.bob_refund_cutoff(), 19_000);
    assert!(p.bob_may_broadcast_refund(18_999));
    assert!(!p.bob_may_broadcast_refund(19_000));
    assert!(!p.bob_may_broadcast_refund(20_500));
    // The cutoff always sits inside the punish gap of a valid plan.
    assert!(p.bob_refund_cutoff() > p.t1_claim_reveal_end);
    assert_eq!(plan(0, 0, 10).bob_refund_cutoff(), 0);
}

#[test]
fn conf_window_covers_required_confs() {
    assert_eq!(min_slots_for_confs(0), 0);
    assert_eq!(min_slots_for_confs(2), 600);
    assert_eq!(min_slots_for_confs(WHALE_CONFS), 3_000);
    let need = 3_000 + DEFAULT_CONF_MARGIN_SLOTS;
    let ok = plan(need, need + 1_500, need + 19_500);
    ok.validate(0).unwrap();
    ok.check_conf_window(0, WHALE_CONFS, DEFAULT_CONF_MARGIN_SLOTS).unwrap();
    let short = plan(need - 1, need + 1_500, need + 19_500);
    assert!(short.check_conf_window(0, WHALE_CONFS, DEFAULT_CONF_MARGIN_SLOTS).is_err());
    short.check_conf_window(0, 2, DEFAULT_CONF_MARGIN_SLOTS).unwrap();
    assert!(short.check_conf_window(need, 0, 0).is_err());
}

#[test]
fn alice_reveal_guard_boundaries() {
    let p = plan(1_000, 2_500, 20_500);
    // finalize_claim: needs a finalized lock and current < t1r - 300.
    assert_eq!(p.alice_finalize_cutoff(), 2_200);
    assert!(p.alice_may_broadcast_finalize(2_199, true));
    assert!(!p.alice_may_broadcast_finalize(2_200, true));
    assert!(!p.alice_may_broadcast_finalize(2_500, true));
    assert!(!p.alice_may_broadcast_finalize(2_199, false));
    assert!(!p.alice_may_broadcast_finalize(0, false));
    // lock_claim: current + 300 < t1c.
    assert!(p.alice_may_broadcast_lock_claim(699));
    assert!(!p.alice_may_broadcast_lock_claim(700));
    assert!(!p.alice_may_broadcast_lock_claim(1_000));
    assert!(!p.alice_may_broadcast_lock_claim(u64::MAX));
    // Saturation on unvalidated plans.
    assert_eq!(plan(0, 100, 200).alice_finalize_cutoff(), 0);
    assert!(!plan(0, 100, 200).alice_may_broadcast_finalize(0, true));
}

#[test]
fn alice_guard_fits_every_valid_plan() {
    const { assert!(MIN_CANCEL_WINDOW_SLOTS > ALICE_REVEAL_GUARD_SLOTS) };
    // Tightest valid plan: the finalize cutoff still sits strictly inside the claim window.
    let p = plan(1_000, 1_000 + MIN_CANCEL_WINDOW_SLOTS, 1_000 + MIN_CANCEL_WINDOW_SLOTS + 18_000);
    p.validate(0).unwrap();
    assert!(p.t1_claim_reveal_end - p.t1_cancel_start > ALICE_REVEAL_GUARD_SLOTS);
    assert!(p.alice_finalize_cutoff() > p.t1_cancel_start);
    assert!(p.alice_may_broadcast_finalize(p.t1_cancel_start, true));
    // Alice's guard ends well before Bob's.
    assert!(p.alice_finalize_cutoff() < p.bob_refund_cutoff());
}
