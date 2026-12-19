//! Decoy selection matching Monero `wallet2` (see SOURCES.md for the pinned file + commit).
//!
//! `gamma_picker`: `x = exp(Gamma(shape = 19.28, scale = 1/1.61))` seconds of output age. If
//! `x > DEFAULT_UNLOCK_TIME` (10 blocks * 120 s) it is shifted down by that much, otherwise it is
//! replaced by a uniform draw in `[0, RECENT_SPEND_WINDOW)` (15 * 120 s). The age becomes an
//! output count via the average output time over the last year of blocks, counted back from the
//! newest *spendable* output (the 10-block rule), and the final index is uniform within the block
//! that count lands in.
//!
//! Note on the gamma parameter: wallet2 defines `GAMMA_SCALE (1/1.61)` and constructs
//! `std::gamma_distribution(shape, scale)`, i.e. scale = 1/1.61 (rate = 1.61). The phase spec
//! text says "rate = 1/1.61"; that value is the *scale*. wallet2 semantics are implemented.
//!
//! Per real input, wallet2 requests `(15 + 1) * 1.5 + 1 + (60 - 10) = 75` outputs including the
//! real one (74 gamma picks + real). All inputs' candidates are merged, deduplicated and sorted
//! into ONE `/get_outs` request. The response is validated fail-closed and then each ring takes
//! the real output plus its first 15 picks in secret picking order (as wallet2 does).

use std::collections::HashSet;

use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};
use rand_distr::{Distribution, Gamma};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::json::{hex32, malformed, node_result};
use crate::{Error, Result};

pub const RING_SIZE: usize = 16;
pub const DECOYS_PER_RING: usize = RING_SIZE - 1;
/// `CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE`.
pub const SPENDABLE_AGE: usize = 10;
/// `CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW`.
pub const MINED_MONEY_UNLOCK_WINDOW: usize = 60;
/// `DIFFICULTY_TARGET_V2`.
pub const DIFFICULTY_TARGET: u64 = 120;
pub const GAMMA_SHAPE: f64 = 19.28;
pub const GAMMA_SCALE: f64 = 1.0 / 1.61;
const DEFAULT_UNLOCK_TIME: f64 = (SPENDABLE_AGE as u64 * DIFFICULTY_TARGET) as f64;
const RECENT_SPEND_WINDOW: u64 = 15 * DIFFICULTY_TARGET;
const BLOCKS_IN_A_YEAR: usize = (86_400 * 365 / DIFFICULTY_TARGET) as usize;
/// `base_requested_outputs_count + MINED_MONEY_UNLOCK_WINDOW - SPENDABLE_AGE`, real included.
pub const REQUESTED_PER_INPUT: usize = (RING_SIZE * 3).div_ceil(2) + 1 + MINED_MONEY_UNLOCK_WINDOW - SPENDABLE_AGE;
/// Hard cap on gamma draws per input so a hostile distribution can't spin forever.
const MAX_DRAWS_PER_INPUT: usize = 100_000;

const _: () = assert!(REQUESTED_PER_INPUT == 75);

/// Cumulative rct output counts per block (`get_output_distribution`, amount 0, cumulative).
///
/// `cumulative[k]` is the number of rct outputs created up to and including block
/// `start_height + k`; `base` is the count before `start_height` (0 when fetched from height 0,
/// which is what wallet2 does).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputDistribution {
    start_height: u64,
    base: u64,
    cumulative: Vec<u64>,
}

impl OutputDistribution {
    pub fn new(start_height: u64, base: u64, cumulative: Vec<u64>) -> Result<Self> {
        if cumulative.len() < SPENDABLE_AGE {
            return Err(Error::Distribution("fewer than 10 blocks"));
        }
        if cumulative[0] < base || cumulative.windows(2).any(|w| w[1] < w[0]) {
            return Err(Error::Distribution("non-monotonic"));
        }
        Ok(Self { start_height, base, cumulative })
    }

    /// JSON-RPC body for monerod `/json_rpc` `get_output_distribution`. `from_height = 0`
    /// reproduces wallet2 exactly; a later height trades parity on very old picks for size (picks
    /// that land before the window are treated as bad picks and redrawn). Keep the window at least
    /// a year + 1 block so the average output time matches wallet2.
    pub fn request_json(from_height: u64) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": "get_output_distribution",
            "params": {
                "amounts": [0],
                "from_height": from_height,
                "cumulative": true,
                "binary": false,
                "compress": false
            }
        })
        .to_string()
    }

    /// Parses a `get_output_distribution` response requested with `cumulative: true`.
    pub fn from_rpc_json(body: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct D {
            amount: u64,
            #[serde(default)]
            base: u64,
            distribution: Vec<u64>,
            start_height: u64,
        }
        let r = node_result(body)?;
        let ds: Vec<D> = serde_json::from_value(r.get("distributions").cloned().unwrap_or(Value::Null))
            .map_err(|e| malformed(format!("distributions: {e}")))?;
        let [d] = <[D; 1]>::try_from(ds).map_err(|_| Error::Distribution("expected exactly one distribution"))?;
        if d.amount != 0 {
            return Err(Error::Distribution("not the rct (amount 0) distribution"));
        }
        Self::new(d.start_height, d.base, d.distribution)
    }

    pub fn tip_height(&self) -> u64 {
        self.start_height + self.cumulative.len() as u64 - 1
    }

    /// Outputs with a global index below this are past the 10-block spendable age.
    pub fn num_spendable(&self) -> u64 {
        self.cumulative[self.cumulative.len() - SPENDABLE_AGE]
    }

    /// Block height that created rct output `index`, if it is inside the distribution.
    pub fn height_of(&self, index: u64) -> Option<u64> {
        if index < self.base || index >= *self.cumulative.last()? {
            return None;
        }
        let k = self.cumulative.partition_point(|&c| c <= index);
        Some(self.start_height + k as u64)
    }
}

/// wallet2 `gamma_picker`, over the distribution's spendable prefix.
pub struct GammaPicker<'a> {
    dist: &'a OutputDistribution,
    end: usize,
    num_rct_outputs: u64,
    average_output_time: f64,
    gamma: Gamma<f64>,
}

impl<'a> GammaPicker<'a> {
    pub fn new(dist: &'a OutputDistribution) -> Result<Self> {
        let offsets = &dist.cumulative;
        let len = offsets.len();
        let blocks_to_consider = len.min(BLOCKS_IN_A_YEAR);
        let before = if blocks_to_consider < len { offsets[len - blocks_to_consider - 1] } else { dist.base };
        let outputs_to_consider = offsets[len - 1] - before;
        let end = len - (SPENDABLE_AGE - 1);
        let num_rct_outputs = offsets[end - 1];
        if num_rct_outputs <= dist.base {
            return Err(Error::Distribution("no spendable rct outputs"));
        }
        if outputs_to_consider == 0 {
            return Err(Error::Distribution("no outputs in the consideration window"));
        }
        let average_output_time = (DIFFICULTY_TARGET as f64) * blocks_to_consider as f64 / outputs_to_consider as f64;
        let gamma = Gamma::new(GAMMA_SHAPE, GAMMA_SCALE).expect("constant gamma params are valid");
        Ok(Self { dist, end, num_rct_outputs, average_output_time, gamma })
    }

    pub fn num_rct_outputs(&self) -> u64 {
        self.num_rct_outputs
    }

    pub fn average_output_time(&self) -> f64 {
        self.average_output_time
    }

    /// One wallet2 `pick()`. `None` is wallet2's "bad pick" (`uint64_t::max`), redrawn by callers.
    pub fn pick<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Option<u64> {
        let mut x = self.gamma.sample(rng).exp();
        if x > DEFAULT_UNLOCK_TIME {
            x -= DEFAULT_UNLOCK_TIME;
        } else {
            x = rand_idx(rng, RECENT_SPEND_WINDOW) as f64;
        }
        // C++ `uint64_t output_index = x / average_output_time` truncates; Rust `as` saturates.
        let output_index = (x / self.average_output_time) as u64;
        if output_index >= self.num_rct_outputs {
            return None;
        }
        let output_index = self.num_rct_outputs - 1 - output_index;
        let offsets = &self.dist.cumulative[..self.end];
        // std::lower_bound (first offset >= output_index), including wallet2's boundary quirk
        let index = offsets.partition_point(|&c| c < output_index);
        debug_assert!(index < self.end, "offsets[end - 1] == num_rct_outputs > output_index");
        let first_rct = if index == 0 {
            // outside a windowed distribution: treat as a bad pick (from height 0, base == 0)
            if output_index < self.dist.base {
                return None;
            }
            self.dist.base
        } else {
            offsets[index - 1]
        };
        let n_rct = offsets[index] - first_rct;
        if n_rct == 0 {
            return None;
        }
        Some(first_rct + rand_idx(rng, n_rct))
    }
}

/// Uniform in `[0, n)` without modulo bias (`crypto::rand_idx`).
fn rand_idx<R: RngCore>(rng: &mut R, n: u64) -> u64 {
    debug_assert!(n > 0);
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let v = rng.next_u64();
        if v < zone {
            return v % n;
        }
    }
}

/// What the wallet already knows about an output it is spending.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize)]
pub struct RealOutput {
    pub global_index: u64,
    pub key: [u8; 32],
    pub commitment: [u8; 32],
}

/// One finished ring: 16 members sorted by global index, with the real member's position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ring {
    pub positions: Vec<u64>,
    pub members: Vec<[[u8; 32]; 2]>,
    pub real_index: u8,
}

/// A planned `/get_outs` batch. It is deliberately not `Clone`: [`DecoyRequest::select`] consumes
/// it, so one plan can be answered by exactly one response and there is no retry path.
///
/// ```compile_fail
/// # fn f(req: xmr_signer_wasm::decoys::DecoyRequest, a: &str, b: &str) {
/// let _ = req.select(a);
/// let _ = req.select(b); // error[E0382]: use of moved value: `req`
/// # }
/// ```
/// ```compile_fail
/// # fn f(req: xmr_signer_wasm::decoys::DecoyRequest) {
/// let again = req.clone(); // DecoyRequest is not Clone
/// # }
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DecoyRequest {
    reals: Vec<RealOutput>,
    /// Per input: real index first, then picks in secret picking order.
    picks: Vec<Vec<u64>>,
    indices: Vec<u64>,
    heights: Vec<u64>,
}

impl core::fmt::Debug for DecoyRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecoyRequest").field("indices", &self.indices.len()).finish_non_exhaustive()
    }
}

/// One `/get_outs` entry (monerod `COMMAND_RPC_GET_OUTPUTS::outkey`). `index` is not part of
/// monerod's reply; it is checked when a proxy includes it.
#[derive(Debug, Clone, Deserialize)]
pub struct OutKey {
    pub key: String,
    pub mask: String,
    pub unlocked: bool,
    pub height: u64,
    #[serde(default)]
    pub index: Option<u64>,
}

impl DecoyRequest {
    pub fn new<R: RngCore + CryptoRng>(
        rng: &mut R,
        dist: &OutputDistribution,
        reals: Vec<RealOutput>,
    ) -> Result<Self> {
        if reals.is_empty() {
            return Err(malformed("no inputs"));
        }
        let picker = GammaPicker::new(dist)?;
        let num_outs = picker.num_rct_outputs();
        if num_outs - dist.base <= REQUESTED_PER_INPUT as u64 {
            return Err(Error::InsufficientOutputs { available: num_outs - dist.base });
        }
        let mut seen_reals = HashSet::new();
        for r in &reals {
            if !seen_reals.insert(r.global_index) {
                return Err(Error::DuplicateInput(r.global_index));
            }
            if r.global_index < dist.base || r.global_index >= num_outs {
                return Err(Error::RealOutputNotSpendable { global_index: r.global_index });
            }
        }

        let mut picks = Vec::with_capacity(reals.len());
        for r in &reals {
            let mut order = Vec::with_capacity(REQUESTED_PER_INPUT);
            let mut seen = HashSet::with_capacity(REQUESTED_PER_INPUT);
            order.push(r.global_index);
            seen.insert(r.global_index);
            let mut draws = 0usize;
            while order.len() < REQUESTED_PER_INPUT {
                draws += 1;
                if draws > MAX_DRAWS_PER_INPUT {
                    return Err(Error::PickLimit);
                }
                let Some(i) = picker.pick(rng) else { continue };
                if seen.insert(i) {
                    order.push(i);
                }
            }
            picks.push(order);
        }

        let mut indices: Vec<u64> = picks.iter().flatten().copied().collect();
        indices.sort_unstable();
        indices.dedup();
        let heights = indices
            .iter()
            .map(|&i| dist.height_of(i).ok_or(Error::Distribution("pick outside distribution")))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self { reals, picks, indices, heights })
    }

    /// Sorted, deduplicated global indices of the single batch.
    pub fn indices(&self) -> &[u64] {
        &self.indices
    }

    /// Body for monerod `POST /get_outs` (numbers, not strings: monerod's parser needs them).
    pub fn get_outs_body(&self) -> String {
        let outputs: Vec<Value> = self.indices.iter().map(|&i| json!({"amount": 0, "index": i})).collect();
        json!({"outputs": outputs, "get_txid": false}).to_string()
    }

    /// Validates the one response and builds the rings. Consumes the request.
    pub fn select(self, response_body: &str) -> Result<Vec<Ring>> {
        let r = node_result(response_body)?;
        let outs: Vec<OutKey> = match r.get("outs") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => serde_json::from_value(v.clone()).map_err(|e| malformed(format!("outs: {e}")))?,
        };
        self.select_outs(&outs)
    }

    fn select_outs(self, outs: &[OutKey]) -> Result<Vec<Ring>> {
        if outs.is_empty() {
            return Err(Error::EmptyResponse);
        }
        if outs.len() != self.indices.len() {
            return Err(Error::ResponseLength { expected: self.indices.len(), got: outs.len() });
        }
        let mut members = Vec::with_capacity(outs.len());
        for (position, (o, (&index, &height))) in outs.iter().zip(self.indices.iter().zip(&self.heights)).enumerate() {
            if let Some(got) = o.index {
                if got != index {
                    return Err(Error::IndexMismatch { position, expected: index, got });
                }
            }
            // global indices are assigned in chain order: the distribution fixes each height,
            // which catches dropped, shifted or reordered entries
            if o.height != height {
                return Err(Error::HeightMismatch { index, expected: height, got: o.height });
            }
            // every entry is point-validated, locked or not: a malformed reply aborts
            let key = valid_point(&o.key, index, "key")?;
            let mask = valid_point(&o.mask, index, "commitment")?;
            members.push(([key, mask], o.unlocked));
        }
        let lookup = |i: u64| -> ([[u8; 32]; 2], bool) {
            let p = self.indices.binary_search(&i).expect("every pick is in the batch");
            members[p]
        };

        let mut rings = Vec::with_capacity(self.reals.len());
        for (real, order) in self.reals.iter().zip(&self.picks) {
            let ([key, commitment], real_unlocked) = lookup(real.global_index);
            if !real_unlocked {
                return Err(Error::LockedOutput { index: real.global_index });
            }
            if key != real.key || commitment != real.commitment {
                return Err(Error::RealOutputMismatch { index: real.global_index });
            }
            // Locked spares (e.g. young coinbase) are discarded, as wallet2 does; the ring
            // takes the first 15 unlocked decoys in secret picking order. No refetch.
            let mut ring: Vec<u64> = Vec::with_capacity(RING_SIZE);
            ring.push(real.global_index);
            ring.extend(order[1..].iter().copied().filter(|&i| lookup(i).1).take(DECOYS_PER_RING));
            if ring.len() < RING_SIZE {
                return Err(Error::InsufficientDecoys { index: real.global_index, unlocked: ring.len() - 1 });
            }
            ring.sort_unstable();
            let real_index = ring.binary_search(&real.global_index).expect("real is in its ring");
            rings.push(Ring {
                members: ring.iter().map(|&i| lookup(i).0).collect(),
                positions: ring,
                real_index: u8::try_from(real_index).expect("ring of 16"),
            });
        }
        Ok(rings)
    }
}

/// Canonical encoding, not the identity, no torsion component.
fn valid_point(hex_str: &str, index: u64, field: &'static str) -> Result<[u8; 32]> {
    let bad = || Error::InvalidPoint { index, field };
    let bytes = hex32(hex_str).map_err(|_| bad())?;
    let p = xmr_core::crypto::decode_point(&bytes).ok_or_else(bad)?;
    if p.is_identity() || !p.is_torsion_free() {
        return Err(bad());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_count_matches_wallet2_formula() {
        // (size_t)((fake_outputs_count + 1) * 1.5 + 1) + 60 - 10
        assert_eq!(((15.0 + 1.0) * 1.5 + 1.0) as usize + 60 - 10, REQUESTED_PER_INPUT);
    }

    #[test]
    fn height_of_brackets_blocks() {
        let d = OutputDistribution::new(100, 5, vec![7, 7, 10, 12, 20, 21, 22, 23, 24, 25]).unwrap();
        assert_eq!(d.height_of(4), None);
        assert_eq!(d.height_of(5), Some(100));
        assert_eq!(d.height_of(6), Some(100));
        assert_eq!(d.height_of(7), Some(102));
        assert_eq!(d.height_of(24), Some(109));
        assert_eq!(d.height_of(25), None);
        assert_eq!(d.num_spendable(), 7);
    }

    #[test]
    fn rejects_bad_distributions() {
        assert!(OutputDistribution::new(0, 0, vec![1; 9]).is_err());
        assert!(OutputDistribution::new(0, 0, vec![1, 2, 3, 2, 5, 6, 7, 8, 9, 10]).is_err());
        assert!(OutputDistribution::new(0, 3, vec![2; 10]).is_err());
    }
}
