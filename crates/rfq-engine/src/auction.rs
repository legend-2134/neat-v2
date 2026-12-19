use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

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
/// re-sorted by [`rank_cmp`] and cut to each maker's best quote, so input order and
/// duplicate quotes from one maker do not matter. The result is the lexicographically
/// best feasible assignment: leg 1 gets its best maker such that every slot can still be
/// filled, then slot 1 its best remaining such maker, and so on. Feasibility is a
/// bipartite perfect-matching check (augmenting paths), so the cost is polynomial in
/// legs x makers. `NoDisjointSelection` means no assignment exists.
pub fn select_disjoint(
    leg1_quotes: &[SignedQuote],
    leg2_quote_sets: &[Vec<SignedQuote>],
) -> Result<Selection> {
    let mut makers: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut legs: Vec<Vec<(usize, &SignedQuote)>> = Vec::with_capacity(leg2_quote_sets.len() + 1);
    for set in core::iter::once(leg1_quotes).chain(leg2_quote_sets.iter().map(Vec::as_slice)) {
        let mut s: Vec<&SignedQuote> = set.iter().collect();
        s.sort_by(|a, b| rank_cmp(a, b));
        // Sorted, so the first quote seen per maker is its best.
        let mut seen = BTreeSet::new();
        s.retain(|q| seen.insert(q.maker_pubkey));
        let mut leg = Vec::with_capacity(s.len());
        for q in s {
            let n = makers.len();
            leg.push((*makers.entry(q.maker_pubkey).or_insert(n), q));
        }
        legs.push(leg);
    }

    let mut used = vec![false; makers.len()];
    let mut chosen: Vec<&SignedQuote> = Vec::with_capacity(legs.len());
    for depth in 0..legs.len() {
        let pick = legs[depth].iter().find(|&&(m, _)| {
            if used[m] {
                return false;
            }
            used[m] = true;
            let ok = has_perfect_matching(&legs[depth + 1..], &used);
            used[m] = false;
            ok
        });
        let &(m, q) = pick.ok_or(Error::NoDisjointSelection)?;
        used[m] = true;
        chosen.push(q);
    }
    let mut chosen = chosen.into_iter().cloned();
    let leg1 = chosen.next().ok_or(Error::NoDisjointSelection)?;
    Ok(Selection { leg1, leg2: chosen.collect() })
}

/// Kuhn's algorithm: can every leg get a distinct maker not already `used`?
fn has_perfect_matching(legs: &[Vec<(usize, &SignedQuote)>], used: &[bool]) -> bool {
    let mut owner: Vec<Option<usize>> = vec![None; used.len()];
    for leg in 0..legs.len() {
        let mut visited = vec![false; used.len()];
        if !augment(leg, legs, used, &mut owner, &mut visited) {
            return false;
        }
    }
    true
}

fn augment(
    leg: usize,
    legs: &[Vec<(usize, &SignedQuote)>],
    used: &[bool],
    owner: &mut [Option<usize>],
    visited: &mut [bool],
) -> bool {
    for &(m, _) in &legs[leg] {
        if used[m] || visited[m] {
            continue;
        }
        visited[m] = true;
        if owner[m].is_none_or(|other| augment(other, legs, used, owner, visited)) {
            owner[m] = Some(leg);
            return true;
        }
    }
    false
}
