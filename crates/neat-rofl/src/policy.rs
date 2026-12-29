//! Hard enclave policy validator enforced inside TDX RAM before any signing or proving.

use crate::crypto::{RoflJobPayload, ShieldForwarderJob};
use crate::router::{
    predict_shield_forwarder_address, query_predict_forwarder_address, ShieldParamsAbi,
};
use neat_coprover::config::{
    parse_bytes32, parse_evm_address, SupportedChain, MAX_EXIT_JITTER_SECS, MIN_DWELL_SECS,
    MIN_EXIT_JITTER_SECS, NEAT_V2_MAYAN_REFERRER_HEX,
};

/// Protocol arithmetic ceiling (`$1,000,000,000` in 6-decimal USDC micro-units — strictly uncapped
/// in practice while remaining inside JS `Number.MAX_SAFE_INTEGER` and Railgun `uint120` bounds).
pub const MAX_BETA_TRANCHE_USDC: u128 = 1_000_000_000_000_000;
/// Hard cap on Leg 1 `ShieldForwarderFactory` keeper tip (`$5.00` in 6-decimal USDC).
pub const MAX_SHIELD_KEEPER_TIP_USDC: u128 = 5_000_000;
/// Minimum 24-hour escape hatch delay (`refund_after >= created_at_unix + 86400`).
pub const MIN_SHIELD_REFUND_DELAY_SECS: u64 = 86_400;

/// Neat v2.4.0 "True Any-Amount" sensible minimums & auto-stagger `1 -> 1` thresholds (6-dec USDC).
pub const MIN_ANY_AMOUNT_ARB_USDC: u128 = 10_000_000; // $10.00 on Arbitrum One
pub const MIN_ANY_AMOUNT_ETH_USDC: u128 = 50_000_000; // $50.00 on Ethereum Mainnet
pub const MIN_SPLIT_LEG_ARB_USDC: u128 = 5_000_000; // $5.00 per-leg floor on Arbitrum One
pub const MIN_SPLIT_LEG_ETH_USDC: u128 = 15_000_000; // $15.00 per-leg floor on Ethereum Mainnet
pub const AUTO_STAGGER_1TO1_ARB_MIN_USDC: u128 = 20_000_000; // $20.00 Arbitrum auto-stagger threshold
pub const AUTO_STAGGER_1TO1_ETH_MIN_USDC: u128 = 50_000_000; // $50.00 Ethereum auto-stagger threshold
pub const AUTO_STAGGER_1TO1_MAX_LEGS: usize = 3;

pub fn min_any_amount_usdc_for_chain(chain_id: u64) -> u128 {
    if chain_id == neat_coprover::config::CHAIN_ID_ETHEREUM {
        MIN_ANY_AMOUNT_ETH_USDC
    } else {
        MIN_ANY_AMOUNT_ARB_USDC
    }
}

pub fn min_split_leg_usdc_for_chain(chain_id: u64) -> u128 {
    if chain_id == neat_coprover::config::CHAIN_ID_ETHEREUM {
        MIN_SPLIT_LEG_ETH_USDC
    } else {
        MIN_SPLIT_LEG_ARB_USDC
    }
}

pub fn auto_stagger_threshold_usdc_for_chain(chain_id: u64) -> u128 {
    if chain_id == neat_coprover::config::CHAIN_ID_ETHEREUM {
        AUTO_STAGGER_1TO1_ETH_MIN_USDC
    } else {
        AUTO_STAGGER_1TO1_ARB_MIN_USDC
    }
}

/// Normalize arbitrary positive weights into basis points summing to exactly `10_000`
/// (giving any integer rounding remainder to the final leg), enforcing `min_bps_per_leg`
/// when feasible.
pub fn normalize_weights_to_bps(weights: &[u128], min_bps_per_leg: u16) -> Result<Vec<u16>, &'static str> {
    let n = weights.len();
    if n == 0 || n > crate::crypto::MAX_SPLIT_LEGS {
        return Err("invalid_bps_leg_count");
    }
    let total_w: u128 = weights
        .iter()
        .try_fold(0u128, |acc, &w| acc.checked_add(w))
        .ok_or("bps_weight_overflow")?;
    if total_w == 0 {
        return Err("zero_bps_weights");
    }

    let eff_min = if (min_bps_per_leg as usize) * n <= 10_000 {
        min_bps_per_leg as u128
    } else {
        0u128
    };
    let distributable = 10_000u128 - eff_min * (n as u128);
    let mut out = Vec::with_capacity(n);
    let mut used = 0u128;
    for (i, &w) in weights.iter().enumerate() {
        if i + 1 == n {
            let rem = 10_000u128
                .checked_sub(used)
                .ok_or("bps_remainder_underflow")?;
            out.push(rem as u16);
        } else {
            let share = eff_min + (distributable * w) / total_w;
            used += share;
            out.push(share as u16);
        }
    }
    Ok(out)
}

/// Partition an actual on-chain shielded note (`actual_shielded_usdc`) proportionally across `bps`
/// (`sum(bps) == 10_000`), assigning any integer rounding remainder to the final leg so
/// `sum(gross_legs) == actual_shielded_usdc` with zero stranded `0zk` dust (Lean Theorem 19).
pub fn allocate_proportional_gross_by_bps(
    actual_shielded_usdc: u128,
    bps: &[u16],
) -> Result<Vec<u128>, &'static str> {
    if bps.is_empty() || bps.len() > crate::crypto::MAX_SPLIT_LEGS {
        return Err("invalid_bps_leg_count");
    }
    let bps_sum: u32 = bps.iter().map(|&b| b as u32).sum();
    if bps_sum != 10_000 {
        return Err("bps_sum_not_10000");
    }
    if actual_shielded_usdc == 0 {
        return Err("zero_shielded_note");
    }

    let n = bps.len();
    let mut out = Vec::with_capacity(n);
    let mut remaining = actual_shielded_usdc;
    for (i, &b) in bps.iter().enumerate() {
        if i + 1 == n {
            out.push(remaining);
        } else {
            let g = (actual_shielded_usdc * (b as u128)) / 10_000u128;
            let clamped = g.min(remaining);
            remaining -= clamped;
            out.push(clamped);
        }
    }
    Ok(out)
}

/// Neat v2.5.0 Quantized Whole-Dollar Unshield Denominations (6-decimal USDC).
/// Eliminates micro-USDC exact conservation & blind subset-sum linkage by flooring gross unshields
/// to clean integer-dollar steps and keeping the `< total_step` sub-step residual privately inside
/// Output `[0]` (user's own self-custodial Railgun `0zk` change UTXO).
pub const QUANTIZE_BAND_MID_USDC: u128 = 500_000_000; // $500
pub const QUANTIZE_BAND_HIGH_USDC: u128 = 2_500_000_000; // $2,500
pub const QUANTIZE_TOTAL_STEP_LOW_USDC: u128 = 2_000_000; // $2 total step for < $500
pub const QUANTIZE_LEG_STEP_LOW_USDC: u128 = 1_000_000; // $1 per-leg step for < $500
pub const QUANTIZE_TOTAL_STEP_MID_USDC: u128 = 5_000_000; // $5 total step for $500..<$2,500
pub const QUANTIZE_LEG_STEP_MID_USDC: u128 = 1_000_000; // $1 per-leg step for $500..<$2,500
pub const QUANTIZE_TOTAL_STEP_HIGH_USDC: u128 = 25_000_000; // $25 total step for >= $2,500
pub const QUANTIZE_LEG_STEP_HIGH_USDC: u128 = 5_000_000; // $5 per-leg step for >= $2,500

/// Canonical `(total_step_usdc, leg_step_usdc)` quantization schedule for an actual shielded note.
/// Mirrors `getQuantizeStepsUsdc()` in `apps/web/src/v2/config.ts` bit-for-bit.
pub fn quantize_steps_usdc(actual_shielded_usdc: u128) -> (u128, u128) {
    if actual_shielded_usdc >= QUANTIZE_BAND_HIGH_USDC {
        (QUANTIZE_TOTAL_STEP_HIGH_USDC, QUANTIZE_LEG_STEP_HIGH_USDC)
    } else if actual_shielded_usdc >= QUANTIZE_BAND_MID_USDC {
        (QUANTIZE_TOTAL_STEP_MID_USDC, QUANTIZE_LEG_STEP_MID_USDC)
    } else {
        (QUANTIZE_TOTAL_STEP_LOW_USDC, QUANTIZE_LEG_STEP_LOW_USDC)
    }
}

/// Floor `actual_shielded_usdc` to the canonical integer-dollar total gross unshield step,
/// returning `(quantized_total_gross, private_change_usdc)` where:
/// - `quantized_total_gross + private_change_usdc == actual_shielded_usdc`
/// - `private_change_usdc < total_step`
/// - Every note in `[m * total_step, (m + 1) * total_step)` maps to identical `m * total_step`.
pub fn quantize_total_gross_usdc(actual_shielded_usdc: u128) -> (u128, u128) {
    let (total_step, _) = quantize_steps_usdc(actual_shielded_usdc);
    let quantized_total = (actual_shielded_usdc / total_step) * total_step;
    let private_change = actual_shielded_usdc - quantized_total;
    (quantized_total, private_change)
}

/// Partition `actual_shielded_usdc` into quantized whole-dollar gross unshield legs summing to
/// `quantized_total_gross = (actual_shielded_usdc / total_step) * total_step`, where every leg
/// is an exact positive multiple of `leg_step`, and the sub-step remainder `private_change < total_step`
/// remains privately inside Output `[0]` (user's own Railgun `0zk` change note) on the final leg.
///
/// Falls back cleanly to `allocate_proportional_gross_by_bps` only if `quantized_total < leg_step * n`.
pub fn allocate_quantized_gross_by_bps(
    actual_shielded_usdc: u128,
    bps: &[u16],
    min_leg_gross_usdc: u128,
) -> Result<(Vec<u128>, u128), &'static str> {
    if bps.is_empty() || bps.len() > crate::crypto::MAX_SPLIT_LEGS {
        return Err("invalid_bps_leg_count");
    }
    let bps_sum: u32 = bps.iter().map(|&b| b as u32).sum();
    if bps_sum != 10_000 {
        return Err("bps_sum_not_10000");
    }
    if actual_shielded_usdc == 0 {
        return Err("zero_shielded_note");
    }

    let (total_step, leg_step) = quantize_steps_usdc(actual_shielded_usdc);
    let quantized_total = (actual_shielded_usdc / total_step) * total_step;
    let n = bps.len();
    let n_u128 = n as u128;
    let total_units = quantized_total / leg_step;

    if quantized_total == 0 || total_units < n_u128 {
        let fallback = allocate_proportional_gross_by_bps(actual_shielded_usdc, bps)?;
        return Ok((fallback, 0));
    }

    let min_units_desired = min_leg_gross_usdc.div_ceil(leg_step).max(1);
    let min_units = if min_units_desired.saturating_mul(n_u128) <= total_units {
        min_units_desired
    } else {
        1u128
    };
    let distributable_units = total_units - min_units * n_u128;
    let mut rem_extra = distributable_units;
    let mut out = Vec::with_capacity(n);

    for (i, &b) in bps.iter().enumerate() {
        let units = if i + 1 == n {
            min_units + rem_extra
        } else {
            let extra = ((distributable_units * (b as u128)) / 10_000u128).min(rem_extra);
            rem_extra -= extra;
            min_units + extra
        };
        out.push(units * leg_step);
    }

    let private_change = actual_shielded_usdc - quantized_total;
    Ok((out, private_change))
}

/// Standardized per-tier pre-shield buffer (`1.25%` = `125 bps`) over tranche + Railgun fees + fixed keeper tip,
/// rounded up to clean `$0.25` increments so every concurrent user in a tier lands inside the same tight
/// post-shield anonymity band instead of leaking arbitrary Leg 1 SOL inputs.
pub const STANDARDIZED_PRE_SHIELD_BUFFER_BPS: u128 = 125;
pub const STANDARDIZED_ARB_KEEPER_TIP_USDC: u128 = 100_000; // $0.10
pub const STANDARDIZED_ETH_KEEPER_TIP_USDC: u128 = 1_500_000; // $1.50
pub const STANDARDIZED_TRANCHE_TIERS_USD: [u64; 15] = [
    25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
    1_000_000,
];

/// Canonical per-tier Leg 1 pre-shield & post-shield anonymity band specification (6-decimal USDC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StandardizedTierSizing {
    pub tranche_usd: u64,
    pub tranche_usdc: u128,
    pub keeper_tip_usdc: u128,
    pub standardized_leg1_target_usdc: u128,
    pub expected_post_shield_usdc: u128,
    pub gross_unshield_usdc: u128,
    pub band_min_post_shield_usdc: u128,
    pub band_max_post_shield_usdc: u128,
}

/// Compute the canonical standardized Leg 1 arrival target and tight post-shield anonymity band
/// for any positive rounded tier (`$25..$1M+`) on Arbitrum (`42161`) or Ethereum (`1`).
/// Mirrors `getStandardizedTierSizing()` in `apps/web/src/v2/config.ts` bit-for-bit.
pub fn compute_standardized_tier_sizing(
    tranche_usd: u64,
    chain_id: u64,
) -> Option<StandardizedTierSizing> {
    if tranche_usd < 25 {
        return None;
    }
    let tranche_usdc = (tranche_usd as u128) * 1_000_000u128;
    let keeper_tip_usdc = if chain_id == neat_coprover::config::CHAIN_ID_ETHEREUM {
        STANDARDIZED_ETH_KEEPER_TIP_USDC
    } else {
        STANDARDIZED_ARB_KEEPER_TIP_USDC
    };
    let gross_unshield_usdc = (tranche_usdc * 10_000u128).div_ceil(9_975u128);
    let min_pre_shield = (gross_unshield_usdc * 10_000u128).div_ceil(9_975u128);
    let buffer = (tranche_usdc * STANDARDIZED_PRE_SHIELD_BUFFER_BPS) / 10_000u128;
    let raw_target = min_pre_shield + keeper_tip_usdc + buffer;
    // Round cleanly UP to nearest $0.25 (250,000 micro-USDC) so every user in the tier shares one canonical target
    let quantum = 250_000u128;
    let standardized_leg1_target_usdc = raw_target.div_ceil(quantum) * quantum;

    let effective_tip = keeper_tip_usdc.min(standardized_leg1_target_usdc / 20);
    let pre_shield = standardized_leg1_target_usdc - effective_tip;
    let shield_fee = (pre_shield * 25u128) / 10_000u128;
    let expected_post_shield_usdc = pre_shield - shield_fee;

    // Tight ±0.75% anonymity band around expected_post_shield_usdc (lower bound clamped >= gross_unshield_usdc)
    let half_band = (expected_post_shield_usdc * 75u128) / 10_000u128;
    let band_min_post_shield_usdc = expected_post_shield_usdc
        .saturating_sub(half_band)
        .max(gross_unshield_usdc);
    let band_max_post_shield_usdc = expected_post_shield_usdc + half_band;

    Some(StandardizedTierSizing {
        tranche_usd,
        tranche_usdc,
        keeper_tip_usdc,
        standardized_leg1_target_usdc,
        expected_post_shield_usdc,
        gross_unshield_usdc,
        band_min_post_shield_usdc,
        band_max_post_shield_usdc,
    })
}

/// Enclave-enforced policy parameters.
#[derive(Debug, Clone, Copy)]
pub struct EnclavePolicy {
    pub max_tranche_usdc: u128,
    pub min_dwell_secs: u64,
    pub allow_short_dwell_for_test: bool,
}

impl Default for EnclavePolicy {
    fn default() -> Self {
        Self {
            max_tranche_usdc: MAX_BETA_TRANCHE_USDC,
            min_dwell_secs: MIN_DWELL_SECS,
            allow_short_dwell_for_test: false,
        }
    }
}

/// Strictly validate a decrypted `RoflJobPayload` against all Neat v2 Constitution enclave bounds.
/// Returns a bounded, zero-PII error code on rejection.
pub fn validate_enclave_job_policy(
    job: &RoflJobPayload,
    policy: EnclavePolicy,
) -> Result<SupportedChain, &'static str> {
    parse_bytes32(&job.job_id).map_err(|_| "invalid_job_id")?;
    let chain = SupportedChain::from_chain_id(job.chain_id).ok_or("unsupported_chain_id")?;

    // Native USDC only
    let token_addr = parse_evm_address(&job.token).map_err(|_| "invalid_token_address")?;
    if token_addr != chain.native_usdc_bytes() {
        return Err("non_native_usdc_rejected");
    }

    // Beta tranche cap + v2.4.0 any-amount sensible chain floor (when split_seed_hex is enabled)
    if job.tranche_usdc == 0 {
        return Err("zero_tranche_rejected");
    }
    if job.tranche_usdc > policy.max_tranche_usdc {
        return Err("tranche_exceeds_beta_cap");
    }
    if let Some(ref seed_hex) = job.split_seed_hex {
        let seed = parse_bytes32(seed_hex).map_err(|_| "invalid_split_seed")?;
        if seed == [0u8; 32] {
            return Err("invalid_split_seed");
        }
        if job.track_b_exit.is_none() {
            return Err("split_legs_require_track_b_exit");
        }
    }

    // Minimum 1-hour PPOI dwell enforced relative to created_at_unix
    let min_dwell = if policy.allow_short_dwell_for_test {
        0
    } else {
        policy.min_dwell_secs
    };
    if job.target_dwell_unix < job.created_at_unix.saturating_add(min_dwell) {
        return Err("dwell_below_minimum_3600s");
    }

    // Mode B stealth jitter bounds (120..=900s)
    if !(MIN_EXIT_JITTER_SECS..=MAX_EXIT_JITTER_SECS).contains(&job.exit_jitter_secs) {
        return Err("exit_jitter_out_of_bounds");
    }

    // Strict entry/origin vs exit EOA separation
    let exit_eoa = parse_evm_address(&job.exit_eoa).map_err(|_| "invalid_exit_eoa")?;
    let origin_addr =
        parse_evm_address(&job.unshield_to_origin_addr).map_err(|_| "invalid_origin_addr")?;
    if exit_eoa == [0u8; 20] || origin_addr == [0u8; 20] {
        return Err("zero_address_rejected");
    }
    if exit_eoa == origin_addr {
        return Err("exit_eoa_equals_origin_rejected");
    }

    // Zero Mayan referrer invariant
    let ref_addr =
        parse_evm_address(&job.exit_params.mayan_referrer).map_err(|_| "invalid_mayan_referrer")?;
    let zero_ref = parse_evm_address(NEAT_V2_MAYAN_REFERRER_HEX).expect("const zero addr");
    if ref_addr != zero_ref {
        return Err("nonzero_mayan_referrer_rejected");
    }

    // Verify EIP-3009 auth binds exit_eoa, exit_router, and exact tranche_usdc
    let auth_from = parse_evm_address(&job.eip3009_auth.from).map_err(|_| "invalid_auth_from")?;
    let auth_to = parse_evm_address(&job.eip3009_auth.to).map_err(|_| "invalid_auth_to")?;
    let router = parse_evm_address(&job.exit_params.exit_router_contract)
        .map_err(|_| "invalid_exit_router")?;
    if auth_from != exit_eoa || auth_to != router || job.eip3009_auth.value != job.tranche_usdc {
        return Err("eip3009_binding_mismatch");
    }
    parse_bytes32(&job.eip3009_auth.nonce).map_err(|_| "invalid_auth_nonce")?;
    parse_bytes32(&job.eip3009_auth.r).map_err(|_| "invalid_auth_r")?;
    parse_bytes32(&job.eip3009_auth.s).map_err(|_| "invalid_auth_s")?;

    // Validate multi-wallet split legs (if present): enforce Lean 4 Theorems 14, 15, 17 & 18 (up to 100 wallets)
    if job.split_legs_b64.is_some() || job.compact_legs_b64.is_some() {
        let legs = job.resolve_exit_legs()?;
        if legs.is_empty() || legs.len() > crate::crypto::MAX_SPLIT_LEGS {
            return Err("too_many_split_legs");
        }
        let mut total_tranche: u128 = 0;
        let mut seen_eoas = std::collections::HashSet::with_capacity(legs.len());
        let mut seen_nonces = std::collections::HashSet::with_capacity(legs.len());
        let mut seen_salts = std::collections::HashSet::with_capacity(legs.len());
        let mut prev_not_before = job.created_at_unix.saturating_add(min_dwell);
        let recovery_eoa = job
            .track_b_exit
            .as_ref()
            .and_then(|tb| parse_evm_address(&tb.exit_recovery_eoa).ok())
            .ok_or("split_legs_require_track_b_exit")?;

        for leg in &legs {
            if leg.tranche_usdc == 0 {
                return Err("zero_tranche_rejected");
            }
            total_tranche = total_tranche
                .checked_add(leg.tranche_usdc)
                .ok_or("split_tranche_overflow")?;
            if total_tranche > policy.max_tranche_usdc {
                return Err("tranche_exceeds_beta_cap");
            }
            if leg.not_before < prev_not_before {
                return Err("split_schedule_not_monotone_or_below_dwell");
            }
            prev_not_before = leg.not_before;
            if !(MIN_EXIT_JITTER_SECS..=MAX_EXIT_JITTER_SECS).contains(&leg.exit_jitter_secs) {
                return Err("exit_jitter_out_of_bounds");
            }
            if leg.exit_eoa == [0u8; 20]
                || leg.exit_eoa == origin_addr
                || leg.exit_eoa == recovery_eoa
            {
                return Err("exit_eoa_equals_origin_rejected");
            }
            if !seen_eoas.insert(leg.exit_eoa) {
                return Err("duplicate_split_exit_eoa");
            }
            if !seen_nonces.insert(leg.auth_nonce) || !seen_salts.insert(leg.intent_salt) {
                return Err("duplicate_split_nonce_or_salt");
            }
            if leg.dest_solana_wallet == [0u8; 32] {
                return Err("zero_dest_solana_wallet");
            }
            if leg.random_change_dec == "0" || leg.random_change_dec.is_empty() {
                return Err("invalid_random_change");
            }
        }
    }

    if let Some(sf) = &job.shield_forwarder {
        validate_shield_forwarder_policy(job, sf, None, None)?;
    }

    Ok(chain)
}

/// Parse & validate `ShieldForwarderJob` bounds (plus optional on-chain `predictAddress` or
/// local EIP-1014 CREATE2 verification against `init_code_hash`).
pub fn validate_shield_forwarder_policy(
    job: &RoflJobPayload,
    sf: &ShieldForwarderJob,
    rpc_url_opt: Option<&str>,
    local_init_code_hash: Option<[u8; 32]>,
) -> Result<([u8; 20], [u8; 20], ShieldParamsAbi), &'static str> {
    let factory = parse_evm_address(&sf.factory_addr).map_err(|_| "invalid_shield_factory")?;
    let predicted =
        parse_evm_address(&sf.predicted_forwarder).map_err(|_| "invalid_predicted_forwarder")?;
    let recovery = parse_evm_address(&sf.recovery_addr).map_err(|_| "invalid_shield_recovery")?;
    let origin =
        parse_evm_address(&job.unshield_to_origin_addr).map_err(|_| "invalid_origin_addr")?;
    let npk = parse_bytes32(&sf.npk).map_err(|_| "invalid_shield_npk")?;
    let shield_key = parse_bytes32(&sf.shield_key).map_err(|_| "invalid_shield_key")?;
    let bundle = [
        parse_bytes32(&sf.encrypted_bundle[0]).map_err(|_| "invalid_shield_bundle_0")?,
        parse_bytes32(&sf.encrypted_bundle[1]).map_err(|_| "invalid_shield_bundle_1")?,
        parse_bytes32(&sf.encrypted_bundle[2]).map_err(|_| "invalid_shield_bundle_2")?,
    ];

    if factory == [0u8; 20] || predicted == [0u8; 20] || npk == [0u8; 32] {
        return Err("zero_shield_forwarder_field");
    }
    if recovery != origin {
        return Err("shield_recovery_mismatch_origin");
    }
    if sf.refund_after < job.created_at_unix.saturating_add(MIN_SHIELD_REFUND_DELAY_SECS) {
        return Err("shield_refund_after_below_24h");
    }
    if sf.max_keeper_tip_usdc > MAX_SHIELD_KEEPER_TIP_USDC {
        return Err("shield_keeper_tip_exceeds_5_usdc");
    }

    let abi_params = ShieldParamsAbi {
        npk,
        encrypted_bundle: bundle,
        shield_key,
        recovery_addr: recovery,
        refund_after: sf.refund_after,
        max_keeper_tip_usdc: sf.max_keeper_tip_usdc,
    };

    if let Some(init_hash) = local_init_code_hash {
        let expected = predict_shield_forwarder_address(factory, init_hash, &abi_params);
        if expected != predicted {
            return Err("predicted_forwarder_create2_mismatch");
        }
    }
    if let Some(rpc) = rpc_url_opt {
        let onchain = query_predict_forwarder_address(rpc, &sf.factory_addr, &abi_params)
            .map_err(|_| "predict_address_rpc_failed")?;
        if onchain != predicted {
            return Err("predicted_forwarder_onchain_mismatch");
        }
    }

    Ok((factory, predicted, abi_params))
}

/// Validate Track B `NeatExitRouter.ExitParams` bounds inside the enclave before constructing calldata.
pub fn validate_track_b_exit_params(
    p: &crate::router::TrackBExitParams,
    router_addr: [u8; 20],
    origin_addr: [u8; 20],
    usdc_amount: u128,
) -> Result<(), &'static str> {
    if p.dest_solana_wallet == [0u8; 32] {
        return Err("zero_dest_solana_wallet");
    }
    if p.exit_recovery_eoa == [0u8; 20]
        || p.exit_recovery_eoa == router_addr
        || p.exit_recovery_eoa == origin_addr
    {
        return Err("invalid_exit_recovery_eoa");
    }
    if p.max_slippage_bps > crate::router::MAX_ALLOWED_SLIPPAGE_BPS {
        return Err("slippage_exceeds_1000_bps");
    }
    if !(crate::router::MIN_AUCTION_DURATION_SECS..=crate::router::MAX_AUCTION_DURATION_SECS)
        .contains(&p.auction_duration)
    {
        return Err("auction_duration_out_of_bounds");
    }
    if usdc_amount == 0 || usdc_amount <= p.max_keeper_tip_usdc {
        return Err("insufficient_usdc_after_tip");
    }
    Ok(())
}
