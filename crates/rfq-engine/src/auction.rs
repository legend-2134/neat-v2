use core::cmp::Ordering;

use crate::{verify_quote, Error, Price, QuoteRequest, Result, SignedQuote};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedQuote {
    /// 0 = best.
    pub rank: usize,
    pub quote: SignedQuote,
}

/// Total order used for ranking (Less = better): higher output, then fewer confs, then
/// lower fee, then maker_pubkey ascending. `quote_id` breaks the last tie (same maker,
/// several quotes) so the order is total and ranking never depends on input order.
pub fn rank_cmp(a: &SignedQuote, b: &SignedQuote) -> Ordering {
    b.output_amount
        .cmp(&a.output_amount)
        .then(a.required_xmr_confs.cmp(&b.required_xmr_confs))
        .then(a.fee_bps.cmp(&b.fee_bps))
        .then(a.maker_pubkey.cmp(&b.maker_pubkey))
        .then(a.quote_id.cmp(&b.quote_id))
}

/// Drops every quote that fails [`verify_quote`], then sorts the rest by [`rank_cmp`].
pub fn rank_quotes(
    req: &QuoteRequest,
    quotes: &[SignedQuote],
    mid: &Price,
    now_ms: u64,
) -> Vec<RankedQuote> {
    let mut valid: Vec<&SignedQuote> =
        quotes.iter().filter(|q| verify_quote(q, req, mid, now_ms).is_ok()).collect();
    valid.sort_by(|a, b| rank_cmp(a, b));
    valid.dedup_by(|a, b| a == b);
    valid
        .into_iter()
        .enumerate()
        .map(|(rank, q)| RankedQuote { rank, quote: q.clone() })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub leg1: SignedQuote,
    /// One quote per leg-2 slot, in slot order.
    pub leg2: Vec<SignedQuote>,
}

/// Split & Sweep maker selection: one leg-1 maker plus one maker per leg-2 slot, all
/// pairwise distinct (so no single maker sees both sides or more than one slice).
///
/// Inputs must already be verified (e.g. the `quote`s from [`rank_quotes`]); each set is
/// re-sorted by [`rank_cmp`] so input order does not matter. The search is greedy by rank
/// with backtracking: leg 1 gets its best maker, each slot its best remaining maker, and
/// on a dead end the previous choice falls back to its next-best. The result is the
/// lexicographically best feasible assignment; `NoDisjointSelection` means none exists.
pub fn select_disjoint(
    leg1_quotes: &[SignedQuote],
    leg2_quote_sets: &[Vec<SignedQuote>],
) -> Result<Selection> {
    let sorted = |v: &[SignedQuote]| {
        let mut s: Vec<SignedQuote> = v.to_vec();
        s.sort_by(rank_cmp);
        s
    };
    let mut legs: Vec<Vec<SignedQuote>> = Vec::with_capacity(leg2_quote_sets.len() + 1);
    legs.push(sorted(leg1_quotes));
    legs.extend(leg2_quote_sets.iter().map(|v| sorted(v)));

    let mut picks: Vec<usize> = Vec::with_capacity(legs.len());
    if !search(&legs, &mut picks) {
        return Err(Error::NoDisjointSelection);
    }
    let mut chosen = picks.iter().zip(&legs).map(|(&i, leg)| leg[i].clone());
    let leg1 = chosen.next().ok_or(Error::NoDisjointSelection)?;
    Ok(Selection { leg1, leg2: chosen.collect() })
}

fn search(legs: &[Vec<SignedQuote>], picks: &mut Vec<usize>) -> bool {
    let depth = picks.len();
    if depth == legs.len() {
        return true;
    }
    for (i, cand) in legs[depth].iter().enumerate() {
        let taken = picks
            .iter()
            .enumerate()
            .any(|(leg, &p)| legs[leg][p].maker_pubkey == cand.maker_pubkey);
        if taken {
            continue;
        }
        picks.push(i);
        if search(legs, picks) {
            return true;
        }
        picks.pop();
    }
    false
}
