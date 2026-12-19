//! Client-side two-leg Split & Sweep planner.
//!
//! Leg 1: the user sells `sol_in` to exactly one maker A for XMR into the local vault.
//! Leg 2: the vault balance is split into K randomized amounts, each sold to a distinct maker
//! (never A) paying a fresh SOL address. [`audit`] checks the plan's explicit disclosure list
//! so the unlinkability guarantees are machine-checkable.

use rand_core::{CryptoRng, RngCore};

use crate::{Error, Result};

pub type MakerId = [u8; 32];
pub type SolAddress = [u8; 32];

pub const MIN_SPLITS: usize = 2;
pub const MAX_SPLITS: usize = 8;

/// Planner input. `leg2_input_amount` and `dust_floor` share units (e.g. piconero received
/// in leg 1, or lamport-equivalent if the caller plans in SOL terms).
#[derive(Debug, Clone)]
pub struct SplitRequest {
    pub sol_in_lamports: u64,
    pub sol_in_address: SolAddress,
    pub leg2_input_amount: u64,
    pub k: usize,
    pub dust_floor: u64,
    /// Amounts divisible by this are treated as "round" and avoided when possible.
    pub round_unit: u64,
    pub makers: Vec<MakerId>,
    pub fresh_outputs: Vec<SolAddress>,
    /// Inclusive range for the delay between consecutive leg-2 starts, in seconds.
    pub jitter_secs: (u64, u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leg {
    One,
    Two,
}

/// What a maker learns about the user's SOL side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disclosure {
    pub maker: MakerId,
    pub leg: Leg,
    pub sol_address: SolAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leg1 {
    pub maker: MakerId,
    pub sol_in_address: SolAddress,
    pub sol_in_lamports: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leg2Split {
    pub maker: MakerId,
    pub amount: u64,
    pub sol_out_address: SolAddress,
    /// Seconds after leg 1 settles; non-decreasing across splits.
    pub start_offset_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitPlan {
    pub leg1: Leg1,
    pub leg2_input_amount: u64,
    pub dust_floor: u64,
    pub splits: Vec<Leg2Split>,
    pub disclosures: Vec<Disclosure>,
}

/// Uniform in `[0, bound)` by rejection sampling.
fn uniform<R: RngCore>(rng: &mut R, bound: u64) -> u64 {
    debug_assert!(bound > 0);
    let zone = u64::MAX - (u64::MAX % bound);
    loop {
        let x = rng.next_u64();
        if x < zone {
            return x % bound;
        }
    }
}

fn uniform_incl<R: RngCore>(rng: &mut R, lo: u64, hi: u64) -> u64 {
    if hi == u64::MAX && lo == 0 {
        return rng.next_u64();
    }
    lo + uniform(rng, hi - lo + 1)
}

fn shuffle<T, R: RngCore>(v: &mut [T], rng: &mut R) {
    for i in (1..v.len()).rev() {
        let j = uniform(rng, i as u64 + 1) as usize;
        v.swap(i, j);
    }
}

fn has_duplicates<T: PartialEq>(v: &[T]) -> bool {
    v.iter().enumerate().any(|(i, a)| v[i + 1..].contains(a))
}

/// Random split of `total` into `k` parts, each >= `floor`, summing exactly to `total`.
fn random_parts<R: RngCore>(rng: &mut R, total: u64, k: usize, floor: u64) -> Vec<u64> {
    let free = total - floor * k as u64;
    let mut cuts: Vec<u64> = (0..k - 1).map(|_| uniform_incl(rng, 0, free)).collect();
    cuts.sort_unstable();
    let mut parts = Vec::with_capacity(k);
    let mut prev = 0;
    for c in cuts.into_iter().chain(core::iter::once(free)) {
        parts.push(floor + (c - prev));
        prev = c;
    }
    parts
}

/// Builds a randomized plan. Fails on too few makers, bad K, dust floor violations, or
/// non-fresh / duplicate output addresses.
pub fn plan<R: RngCore + CryptoRng>(req: &SplitRequest, rng: &mut R) -> Result<SplitPlan> {
    if !(MIN_SPLITS..=MAX_SPLITS).contains(&req.k) {
        return Err(Error::Split("k out of range"));
    }
    if req.sol_in_lamports == 0 {
        return Err(Error::Split("zero sol_in"));
    }
    if req.dust_floor == 0 {
        return Err(Error::Split("dust floor must be positive"));
    }
    let needed = req
        .dust_floor
        .checked_mul(req.k as u64)
        .ok_or(Error::Split("dust floor overflow"))?;
    if req.leg2_input_amount < needed {
        return Err(Error::Split("amount too small for k splits above dust floor"));
    }
    if req.fresh_outputs.len() != req.k {
        return Err(Error::Split("need exactly k fresh outputs"));
    }
    if has_duplicates(&req.fresh_outputs) {
        return Err(Error::Split("duplicate output addresses"));
    }
    if req.fresh_outputs.contains(&req.sol_in_address) {
        return Err(Error::Split("output equals sol_in address"));
    }
    let (jmin, jmax) = req.jitter_secs;
    if jmin > jmax {
        return Err(Error::Split("bad jitter range"));
    }

    let mut makers: Vec<MakerId> = Vec::with_capacity(req.makers.len());
    for m in &req.makers {
        if !makers.contains(m) {
            makers.push(*m);
        }
    }
    if makers.len() < req.k + 1 {
        return Err(Error::Split("not enough distinct makers"));
    }
    shuffle(&mut makers, rng);
    let leg1_maker = makers[0];
    let leg2_makers = &makers[1..=req.k];

    // Prefer amounts that are pairwise distinct and not round; give up after a few tries
    // (hard constraints hold regardless).
    let mut parts = random_parts(rng, req.leg2_input_amount, req.k, req.dust_floor);
    for _ in 0..64 {
        let round = req.round_unit > 1 && parts.iter().any(|p| p % req.round_unit == 0);
        if !round && !has_duplicates(&parts) {
            break;
        }
        parts = random_parts(rng, req.leg2_input_amount, req.k, req.dust_floor);
    }

    let mut outputs = req.fresh_outputs.clone();
    shuffle(&mut outputs, rng);

    let mut t = 0u64;
    let mut splits = Vec::with_capacity(req.k);
    for i in 0..req.k {
        t = t.saturating_add(uniform_incl(rng, jmin, jmax));
        splits.push(Leg2Split {
            maker: leg2_makers[i],
            amount: parts[i],
            sol_out_address: outputs[i],
            start_offset_secs: t,
        });
    }

    let mut disclosures = vec![Disclosure { maker: leg1_maker, leg: Leg::One, sol_address: req.sol_in_address }];
    disclosures.extend(splits.iter().map(|s| Disclosure { maker: s.maker, leg: Leg::Two, sol_address: s.sol_out_address }));

    let plan = SplitPlan {
        leg1: Leg1 { maker: leg1_maker, sol_in_address: req.sol_in_address, sol_in_lamports: req.sol_in_lamports },
        leg2_input_amount: req.leg2_input_amount,
        dust_floor: req.dust_floor,
        splits,
        disclosures,
    };
    audit(&plan)?;
    Ok(plan)
}

/// Checks the plan's privacy and conservation invariants.
pub fn audit(plan: &SplitPlan) -> Result<()> {
    let k = plan.splits.len();
    if !(MIN_SPLITS..=MAX_SPLITS).contains(&k) {
        return Err(Error::Audit("split count out of range"));
    }
    let a = plan.leg1.maker;
    let leg2_makers: Vec<MakerId> = plan.splits.iter().map(|s| s.maker).collect();
    if leg2_makers.contains(&a) {
        return Err(Error::Audit("leg-1 maker also used in leg 2"));
    }
    if has_duplicates(&leg2_makers) {
        return Err(Error::Audit("maker used twice in leg 2"));
    }
    let outs: Vec<SolAddress> = plan.splits.iter().map(|s| s.sol_out_address).collect();
    if outs.contains(&plan.leg1.sol_in_address) {
        return Err(Error::Audit("sol_in address reused as output"));
    }
    if has_duplicates(&outs) {
        return Err(Error::Audit("output addresses not pairwise distinct"));
    }
    if plan.splits.iter().any(|s| s.amount < plan.dust_floor) {
        return Err(Error::Audit("split below dust floor"));
    }
    let sum = plan
        .splits
        .iter()
        .try_fold(0u64, |acc, s| acc.checked_add(s.amount))
        .ok_or(Error::Audit("split sum overflow"))?;
    if sum != plan.leg2_input_amount {
        return Err(Error::Audit("split sum != leg-2 input"));
    }
    if plan.splits.windows(2).any(|w| w[1].start_offset_secs < w[0].start_offset_secs) {
        return Err(Error::Audit("start times decrease"));
    }

    // Disclosure: A sees only sol_in; each leg-2 maker sees only its own output.
    if plan.disclosures.len() != k + 1 {
        return Err(Error::Audit("unexpected disclosure count"));
    }
    for d in &plan.disclosures {
        let ok = if d.maker == a {
            d.leg == Leg::One && d.sol_address == plan.leg1.sol_in_address
        } else {
            d.leg == Leg::Two
                && plan
                    .splits
                    .iter()
                    .any(|s| s.maker == d.maker && s.sol_out_address == d.sol_address)
        };
        if !ok {
            return Err(Error::Audit("maker disclosed an address it should not see"));
        }
    }
    let disclosed_makers: Vec<MakerId> = plan.disclosures.iter().map(|d| d.maker).collect();
    if has_duplicates(&disclosed_makers) {
        return Err(Error::Audit("maker received more than one disclosure"));
    }
    Ok(())
}

impl SplitPlan {
    /// Every SOL address a given maker learns.
    pub fn disclosed_to(&self, maker: &MakerId) -> Vec<SolAddress> {
        self.disclosures.iter().filter(|d| &d.maker == maker).map(|d| d.sol_address).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn id(n: u8) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[0] = n;
        a[31] = 0xee;
        a
    }

    fn req(k: usize, makers: usize) -> SplitRequest {
        SplitRequest {
            sol_in_lamports: 12_345_678_901,
            sol_in_address: id(200),
            leg2_input_amount: 3_141_592_653_589,
            k,
            dust_floor: 10_000_000,
            round_unit: 1_000_000,
            makers: (1..=makers as u8).map(id).collect(),
            fresh_outputs: (100..100 + k as u8).map(id).collect(),
            jitter_secs: (30, 900),
        }
    }

    #[test]
    fn plans_pass_audit_for_all_k() {
        for k in MIN_SPLITS..=MAX_SPLITS {
            for _ in 0..20 {
                let r = req(k, k + 3);
                let p = plan(&r, &mut OsRng).unwrap();
                audit(&p).unwrap();
                assert_eq!(p.splits.iter().map(|s| s.amount).sum::<u64>(), r.leg2_input_amount);
                assert!(p.splits.iter().all(|s| s.amount >= r.dust_floor && s.amount % r.round_unit != 0));
                assert_eq!(p.disclosed_to(&p.leg1.maker), vec![r.sol_in_address]);
                for s in &p.splits {
                    assert_eq!(p.disclosed_to(&s.maker), vec![s.sol_out_address]);
                    assert!(s.start_offset_secs >= 30);
                }
                let mut amounts: Vec<u64> = p.splits.iter().map(|s| s.amount).collect();
                amounts.sort_unstable();
                amounts.dedup();
                assert_eq!(amounts.len(), k);
            }
        }
    }

    #[test]
    fn exact_dust_boundary() {
        let mut r = req(4, 5);
        r.leg2_input_amount = r.dust_floor * 4;
        let p = plan(&r, &mut OsRng).unwrap();
        assert!(p.splits.iter().all(|s| s.amount == r.dust_floor));
    }

    #[test]
    fn rejections() {
        assert_eq!(plan(&req(3, 3), &mut OsRng), Err(Error::Split("not enough distinct makers")));
        let mut r = req(3, 6);
        r.makers = vec![id(1), id(1), id(2), id(2), id(3)];
        assert_eq!(plan(&r, &mut OsRng), Err(Error::Split("not enough distinct makers")));
        let mut r = req(3, 6);
        r.leg2_input_amount = r.dust_floor * 3 - 1;
        assert!(plan(&r, &mut OsRng).is_err());
        let mut r = req(3, 6);
        r.fresh_outputs[2] = r.fresh_outputs[0];
        assert_eq!(plan(&r, &mut OsRng), Err(Error::Split("duplicate output addresses")));
        let mut r = req(3, 6);
        r.fresh_outputs[1] = r.sol_in_address;
        assert!(plan(&r, &mut OsRng).is_err());
        assert!(plan(&req(1, 6), &mut OsRng).is_err());
        assert!(plan(&req(9, 12), &mut OsRng).is_err());
        let mut r = req(3, 6);
        r.fresh_outputs.pop();
        assert!(plan(&r, &mut OsRng).is_err());
    }

    #[test]
    fn audit_catches_tampered_plans() {
        let good = plan(&req(4, 8), &mut OsRng).unwrap();

        let mut p = good.clone();
        p.splits[1].maker = p.leg1.maker;
        assert_eq!(audit(&p), Err(Error::Audit("leg-1 maker also used in leg 2")));

        let mut p = good.clone();
        p.splits[2].maker = p.splits[0].maker;
        assert_eq!(audit(&p), Err(Error::Audit("maker used twice in leg 2")));

        let mut p = good.clone();
        p.splits[3].sol_out_address = p.splits[0].sol_out_address;
        assert_eq!(audit(&p), Err(Error::Audit("output addresses not pairwise distinct")));

        let mut p = good.clone();
        p.splits[0].sol_out_address = p.leg1.sol_in_address;
        assert_eq!(audit(&p), Err(Error::Audit("sol_in address reused as output")));

        let mut p = good.clone();
        p.splits[0].amount += 1;
        assert_eq!(audit(&p), Err(Error::Audit("split sum != leg-2 input")));

        let mut p = good.clone();
        let moved = p.splits[0].amount - (p.dust_floor - 1);
        p.splits[0].amount -= moved;
        p.splits[1].amount += moved;
        assert_eq!(audit(&p), Err(Error::Audit("split below dust floor")));

        // leg-2 maker additionally learns sol_in
        let mut p = good.clone();
        p.disclosures[1].sol_address = p.leg1.sol_in_address;
        assert_eq!(audit(&p), Err(Error::Audit("maker disclosed an address it should not see")));

        // leg-1 maker learns an output
        let mut p = good.clone();
        p.disclosures.push(Disclosure { maker: p.leg1.maker, leg: Leg::Two, sol_address: p.splits[0].sol_out_address });
        assert!(audit(&p).is_err());

        let mut p = good.clone();
        p.splits.swap(0, 1);
        if p.splits[0].start_offset_secs != p.splits[1].start_offset_secs {
            assert_eq!(audit(&p), Err(Error::Audit("start times decrease")));
        }
    }
}
