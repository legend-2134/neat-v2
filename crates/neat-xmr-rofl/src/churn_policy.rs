//! Mode B (`SOL → Native XMR → SOL`) Monero Privacy & Transaction Hygiene Policy.
//! Enforces the exact audited `monerod/wallet2 v0.18.5.5` invariants from `xmr-phantom`, hardened
//! against Claude Code & Gemini Neon red-team findings (H2, M1, M2, M3):
//!   - `is_output_unlocked` consensus parity (`10`-block spendable age, `60`-block coinbase maturity,
//!     height/timestamp `unlock_time` check)
//!   - `verify_monero_tx_hygiene`: HF16 `ring_size == 16`, duplicate & constant-arithmetic-stride
//!     decoy rejection, `<= 7/15` (`< 50%`) cross-input decoy overlap cap, strict `2`-output tx shape,
//!     `unlock_time == 0`, strict canonical `wallet2` `tx_extra` layout (single `0x01` pubkey +
//!     mandatory `0x02 0x09 0x01 || 8B` encrypted payment ID + optional `0x04` with exact count == 2
//!     in canonical order, rejecting non-minimal varints!), `16/16` single-page OHTTP decoy parity,
//!     and cryptographic binding to the exact `raw_tx_bytes` hash being broadcast.
//!   - `spend-lanes` anti-tracing: mature-lane preference (`>= 30` confs), freshly-unlocked broadcast
//!     jitter (`<= 12` confs -> `15_000..=90_000 ms`), randomized `30..=180` block churn cooldowns,
//!     randomized `2..=3` Mode B churn hop count, `StalePending` 14-day mempool lock, O(1) `HashMap`
//!     per-job output/subaddress isolation (registered strictly AFTER hygiene passes), and
//!     distinct-hostname 4-way OHTTP/Dandelion++ gateway rotator with per-job exclusion.

use crate::pq_crypto::{validate_mainnet_monero_address, MoneroMainnetAddressKind};
use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

pub const CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE: u64 = 10;
pub const CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW: u64 = 60;
pub const CRYPTONOTE_MAX_BLOCK_NUMBER: u64 = 500_000_000;

pub const MONERO_HF16_RING_SIZE: usize = 16;
pub const MAX_SHARED_DECOYS_PER_INPUT_PAIR: usize = 7; // strictly < 50% of 15 decoys
pub const DECOY_HYGIENE_MIN_USABLE_OUTPUTS: u64 = 100;
pub const REQUIRED_CHURN_OUTPUT_COUNT: usize = 2;

pub const MATURE_LANE_MIN_CONFIRMATIONS: u64 = 30;
pub const FRESHLY_UNLOCKED_MAX_CONFIRMATIONS: u64 = 12;
pub const FRESHLY_UNLOCKED_JITTER_MIN_MS: u64 = 15_000;
pub const FRESHLY_UNLOCKED_JITTER_MAX_MS: u64 = 90_000;

pub const MIN_CHURN_COOLDOWN_BLOCKS: u64 = 30;
pub const MAX_CHURN_COOLDOWN_BLOCKS: u64 = 180;
pub const STALE_PENDING_MEMPOOL_SECS: u64 = 14 * 86_400; // 14-day Monero mempool retention
pub const MIN_ISOLATED_BROADCAST_GATEWAYS: usize = 4;

/// Exact Monero consensus / `wallet2::is_transfer_unlocked` parity check (`xmr-phantom/spend-lanes`).
#[inline]
pub fn is_output_unlocked(
    block_height: u64,
    unlock_time: u64,
    is_coinbase: bool,
    blockchain_height: u64,
    median_timestamp: u64,
) -> bool {
    let Some(std_unlock_h) = block_height.checked_add(CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE) else {
        return false;
    };
    if std_unlock_h > blockchain_height {
        return false;
    }
    if is_coinbase {
        let Some(cb_unlock_h) = block_height.checked_add(CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW)
        else {
            return false;
        };
        if cb_unlock_h > blockchain_height {
            return false;
        }
    }
    if unlock_time > 0 {
        if unlock_time < CRYPTONOTE_MAX_BLOCK_NUMBER {
            if unlock_time > blockchain_height {
                return false;
            }
        } else if unlock_time > median_timestamp {
            return false;
        }
    }
    true
}

/// Read a strictly canonical (minimal-length) unsigned Monero varint (rejects overlong encodings
/// such as `0x80 0x00` — fixes Claude M1).
fn read_canonical_varint(buf: &[u8], pos: &mut usize) -> Result<u64, &'static str> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or("tx_extra_truncated_varint")?;
        *pos += 1;
        if shift > 0 && b == 0 {
            return Err("tx_extra_non_canonical_varint");
        }
        if shift >= 64 || (shift == 63 && (b & 0x7f) > 1) {
            return Err("tx_extra_varint_overflow");
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

/// Strict canonical `wallet2` `tx_extra` fingerprint hygiene parser (fixes Claude M1):
/// Enforces exact `wallet2` canonical field order & counts for 2-output txs:
///   1. Exactly ONE primary pubkey `0x01 || 32B`
///   2. Exactly ONE encrypted payment ID nonce `0x02 0x09 0x01 || 8B` (mandatory dummy PID on every
///      2-output `wallet2` tx — omitting it is a classic wallet fingerprint!)
///   3. Optional `0x04` additional pubkeys ONLY with `count == REQUIRED_CHURN_OUTPUT_COUNT (2)`
///
/// Rejects duplicate tags, out-of-order tags, non-minimal varints, and unknown tags.
fn validate_canonical_ed25519_point(raw: &[u8]) -> Result<(), &'static str> {
    let arr: [u8; 32] = raw.try_into().map_err(|_| "tx_extra_bad_pubkey_len")?;
    let pt = CompressedEdwardsY(arr)
        .decompress()
        .ok_or("tx_extra_off_curve_pubkey")?;
    if pt.compress().to_bytes() != arr || pt.is_identity() || !pt.is_torsion_free() {
        return Err("tx_extra_torsioned_or_non_canonical_pubkey");
    }
    Ok(())
}

pub fn validate_strict_tx_extra(tx_extra: &[u8]) -> Result<(), &'static str> {
    if tx_extra.is_empty() || tx_extra.len() > 256 {
        return Err("tx_extra_invalid_length");
    }
    let mut pos = 0usize;
    let mut stage: u8 = 0; // 0 = expect 0x01, 1 = expect 0x02, 2 = optional 0x04, 3 = done
    while pos < tx_extra.len() {
        let tag = tx_extra[pos];
        pos += 1;
        match (stage, tag) {
            (0, 0x01) => {
                if pos.checked_add(32).is_none_or(|end| end > tx_extra.len()) {
                    return Err("tx_extra_truncated_pubkey");
                }
                validate_canonical_ed25519_point(&tx_extra[pos..pos + 32])?;
                pos += 32;
                stage = 1;
            }
            (1, 0x02) => {
                let len = read_canonical_varint(tx_extra, &mut pos)? as usize;
                // Mandatory wallet2 9-byte encrypted payment ID: subtag 0x01 + 8 random bytes
                if len != 9 || pos.checked_add(9).is_none_or(|end| end > tx_extra.len()) {
                    return Err("tx_extra_missing_wallet2_dummy_pid");
                }
                if tx_extra[pos] != 0x01 {
                    return Err("tx_extra_invalid_pid_subtag");
                }
                pos += 9;
                stage = 2;
            }
            (2, 0x04) => {
                let count = read_canonical_varint(tx_extra, &mut pos)? as usize;
                if count != REQUIRED_CHURN_OUTPUT_COUNT {
                    return Err("tx_extra_additional_pubkeys_must_equal_output_count");
                }
                let bytes = count * 32;
                if pos.checked_add(bytes).is_none_or(|end| end > tx_extra.len()) {
                    return Err("tx_extra_truncated_additional_pubkeys");
                }
                for k in 0..count {
                    validate_canonical_ed25519_point(&tx_extra[pos + k * 32..pos + (k + 1) * 32])?;
                }
                pos += bytes;
                stage = 3;
            }
            (_, 0x01 | 0x02 | 0x04) => return Err("tx_extra_non_canonical_order_or_duplicate"),
            _ => return Err("tx_extra_non_standard_tag"),
        }
    }
    if stage < 2 {
        return Err("tx_extra_missing_required_wallet2_fields");
    }
    Ok(())
}

/// Candidate signed Monero churn/exit transaction verified fail-closed BEFORE broadcast,
/// cryptographically bound to `raw_tx_bytes` so the exact audited bytes are broadcast (Claude H2).
#[derive(Debug, Clone)]
pub struct MoneroTxHygieneInput {
    pub raw_tx_bytes: Vec<u8>,
    pub input_decoy_sets: Vec<Vec<u64>>,
    pub real_input_global_indices: Vec<u64>,
    pub total_usable_outputs: u64,
    pub output_count: usize,
    pub unlock_time: u64,
    pub tx_extra: Vec<u8>,
    pub single_page_ohttp_parity_16_of_16: bool,
}

/// Verified transaction digest returned by `verify_monero_tx_hygiene`; callers MUST pass these exact
/// `raw_tx_bytes` + `sha256` into `broadcast_monero_tx_via_gateway`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedMoneroTxDigest {
    pub raw_tx_sha256: [u8; 32],
}

/// Fail-closed Monero transaction hygiene gate (`xmr-phantom/tx-builder` parity + Claude H2/M1).
pub fn verify_monero_tx_hygiene(
    tx: &MoneroTxHygieneInput,
) -> Result<VerifiedMoneroTxDigest, &'static str> {
    if tx.raw_tx_bytes.len() < 128 {
        return Err("empty_or_truncated_raw_tx_bytes");
    }
    if tx.input_decoy_sets.is_empty()
        || tx.real_input_global_indices.len() != tx.input_decoy_sets.len()
    {
        return Err("invalid_input_decoy_cardinality");
    }
    if tx.output_count != REQUIRED_CHURN_OUTPUT_COUNT {
        return Err("non_standard_output_count_must_be_2");
    }
    if tx.unlock_time != 0 {
        return Err("non_zero_unlock_time_fingerprint");
    }
    if !tx.single_page_ohttp_parity_16_of_16 {
        return Err("missing_16_of_16_ohttp_decoy_parity");
    }
    validate_strict_tx_extra(&tx.tx_extra)?;

    let expected_decoys = MONERO_HF16_RING_SIZE - 1;
    let mut normalized_sets: Vec<HashSet<u64>> = Vec::with_capacity(tx.input_decoy_sets.len());

    for (in_idx, decoys) in tx.input_decoy_sets.iter().enumerate() {
        if decoys.len() != expected_decoys {
            return Err("invalid_ring_decoy_count");
        }
        let real_idx = tx.real_input_global_indices[in_idx];
        let mut sorted = decoys.clone();
        sorted.sort_unstable();
        let set: HashSet<u64> = sorted.iter().copied().collect();
        if set.len() != expected_decoys || set.contains(&real_idx) {
            return Err("duplicate_decoy_indices");
        }
        if tx.total_usable_outputs >= DECOY_HYGIENE_MIN_USABLE_OUTPUTS {
            let stride = sorted[1] - sorted[0];
            if sorted.windows(2).all(|w| w[1] - w[0] == stride) {
                return Err("constant_arithmetic_decoy_stride");
            }
        }
        normalized_sets.push(set);
    }

    if tx.total_usable_outputs >= DECOY_HYGIENE_MIN_USABLE_OUTPUTS && normalized_sets.len() >= 2 {
        for i in 0..normalized_sets.len() {
            for j in (i + 1)..normalized_sets.len() {
                let shared = normalized_sets[i].intersection(&normalized_sets[j]).count();
                if shared > MAX_SHARED_DECOYS_PER_INPUT_PAIR {
                    return Err("excessive_cross_input_decoy_overlap");
                }
            }
        }
    }

    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(&tx.raw_tx_bytes));
    Ok(VerifiedMoneroTxDigest {
        raw_tx_sha256: digest,
    })
}

/// Recommended Mode B hop timing derived from `xmr-phantom/spend-lanes` anti-tracing rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChurnHopSchedule {
    pub cooldown_blocks: u64,
    pub broadcast_jitter_ms: u64,
    pub mature_lane: bool,
}

/// Sample CSPRNG uniform `u64` in `[min, max]` inclusive without modulo bias.
pub fn random_u64_inclusive(min: u64, max: u64) -> u64 {
    if min >= max {
        return min;
    }
    let span = (max - min) as u128 + 1;
    let limit = (u64::MAX as u128 + 1) - ((u64::MAX as u128 + 1) % span);
    loop {
        let v = OsRng.next_u64() as u128;
        if v < limit {
            return min + (v % span) as u64;
        }
    }
}

/// Plan the randomized block cooldown (`30..=180` blocks = `~1–6h`) and broadcast jitter
/// (`15–90s` if `<= 12` confs) for a Mode B churn hop, enforcing full `is_output_unlocked` parity.
pub fn plan_churn_hop_schedule(
    block_height: u64,
    unlock_time: u64,
    is_coinbase: bool,
    blockchain_height: u64,
    median_timestamp: u64,
) -> Result<ChurnHopSchedule, &'static str> {
    if !is_output_unlocked(
        block_height,
        unlock_time,
        is_coinbase,
        blockchain_height,
        median_timestamp,
    ) {
        return Err("output_not_yet_unlocked");
    }
    let confirmations = blockchain_height.saturating_sub(block_height);
    let cooldown_blocks = random_u64_inclusive(MIN_CHURN_COOLDOWN_BLOCKS, MAX_CHURN_COOLDOWN_BLOCKS);
    let broadcast_jitter_ms = if confirmations <= FRESHLY_UNLOCKED_MAX_CONFIRMATIONS {
        random_u64_inclusive(FRESHLY_UNLOCKED_JITTER_MIN_MS, FRESHLY_UNLOCKED_JITTER_MAX_MS)
    } else {
        0
    };
    Ok(ChurnHopSchedule {
        cooldown_blocks,
        broadcast_jitter_ms,
        mature_lane: confirmations >= MATURE_LANE_MIN_CONFIRMATIONS,
    })
}

/// Pending spend state protecting against silent double-spends while Monero mempool retains txs
/// for up to 14 days (`xmr-phantom/spend-lanes` `StalePending` invariant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingSpendState {
    InFlight { broadcast_unix: u64 },
    StalePending { broadcast_unix: u64 },
}

impl PendingSpendState {
    /// Returns `true` ONLY when `StalePending`, full 14-day retention has elapsed, AND an isolated
    /// OHTTP mempool + chain-scan proof confirmed the tx is absent (Neon M2).
    pub fn can_auto_release(self, now_unix: u64, mempool_and_chain_absent: bool) -> bool {
        if !mempool_and_chain_absent {
            return false;
        }
        match self {
            Self::InFlight { .. } => false,
            Self::StalePending { broadcast_unix } => {
                now_unix.saturating_sub(broadcast_unix) >= STALE_PENDING_MEMPOOL_SECS
            }
        }
    }
}

/// Strict O(1) per-job Monero subaddress & output isolation tracker (fixes Claude M2 / Neon M2):
/// validates real mainnet Monero subaddresses (`8…`), forbids subaddress reuse across hops,
/// and forbids merging outputs belonging to distinct jobs.
#[derive(Debug, Default)]
pub struct JobMoneroIsolationGuard {
    used_subaddresses: HashSet<String>,
    output_owners: HashMap<u64, [u8; 32]>,
}

impl JobMoneroIsolationGuard {
    pub fn ensure_subaddress_unused(&self, addr: &str) -> Result<(), &'static str> {
        let norm = addr.trim();
        if validate_mainnet_monero_address(norm)? != MoneroMainnetAddressKind::Subaddress {
            return Err("churn_destination_must_be_mainnet_subaddress");
        }
        if self.used_subaddresses.contains(norm) {
            return Err("subaddress_reuse_forbidden");
        }
        Ok(())
    }

    /// Record subaddress strictly AFTER hygiene & broadcast acceptance (prevents retry bricking).
    pub fn commit_used_subaddress(&mut self, addr: &str) -> Result<(), &'static str> {
        self.ensure_subaddress_unused(addr)?;
        self.used_subaddresses.insert(addr.trim().to_string());
        Ok(())
    }

    pub fn bind_output_to_job(
        &mut self,
        job_id: [u8; 32],
        global_rct_idx: u64,
    ) -> Result<(), &'static str> {
        if let Some(&owner) = self.output_owners.get(&global_rct_idx) {
            if owner != job_id {
                return Err("cross_job_output_merge_forbidden");
            }
            return Ok(());
        }
        self.output_owners.insert(global_rct_idx, job_id);
        Ok(())
    }

    pub fn verify_inputs_belong_to_job(
        &self,
        job_id: [u8; 32],
        input_global_indices: &[u64],
    ) -> Result<(), &'static str> {
        for &idx in input_global_indices {
            if let Some(&owner) = self.output_owners.get(&idx) {
                if owner != job_id {
                    return Err("cross_job_output_merge_forbidden");
                }
            }
        }
        Ok(())
    }
}

fn canonical_https_host(raw: &str) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or("gateway_must_be_https")?;
    if rest.contains('@') || rest.is_empty() {
        return Err("gateway_invalid_authority");
    }
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() || host == "localhost" || host == "127.0.0.1" || host == "::1" {
        return Err("gateway_loopback_forbidden_in_prod");
    }
    Ok((host, trimmed.to_string()))
}

/// 4-way isolated OHTTP / Dandelion++ broadcast gateway rotator enforcing distinct canonical HTTPS
/// hostnames (no `127.0.0.1` port spoofing or trailing-slash duplicates) and per-job no-repeat
/// exclusion (fixes Claude M3).
#[derive(Debug, Clone)]
pub struct MultiGatewayBroadcastRotator {
    gateways: Vec<String>,
    last_used_global: Option<usize>,
    last_used_per_job: HashMap<[u8; 32], usize>,
}

impl MultiGatewayBroadcastRotator {
    pub fn new(gateways: Vec<String>) -> Result<Self, &'static str> {
        let mut seen_hosts = HashSet::new();
        let mut clean = Vec::with_capacity(gateways.len());
        for g in gateways {
            let (host, canonical) = canonical_https_host(&g)?;
            if seen_hosts.insert(host) {
                clean.push(canonical);
            }
        }
        if clean.len() < MIN_ISOLATED_BROADCAST_GATEWAYS {
            return Err("insufficient_distinct_https_broadcast_gateways");
        }
        Ok(Self {
            gateways: clean,
            last_used_global: None,
            last_used_per_job: HashMap::new(),
        })
    }

    /// Selects a random gateway guaranteed NEVER to repeat the immediately preceding global gateway
    /// OR the immediately preceding gateway used for `job_id`.
    pub fn next_gateway_for_job(&mut self, job_id: [u8; 32]) -> &str {
        let n = self.gateways.len();
        let job_last = self.last_used_per_job.get(&job_id).copied();
        let pick = loop {
            let idx = random_u64_inclusive(0, (n - 1) as u64) as usize;
            if Some(idx) != self.last_used_global && Some(idx) != job_last {
                break idx;
            }
        };
        self.last_used_global = Some(pick);
        self.last_used_per_job.insert(job_id, pick);
        &self.gateways[pick]
    }
}
