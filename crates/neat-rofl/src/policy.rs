//! Hard enclave policy validator enforced inside TDX RAM before any signing or proving.

use crate::crypto::RoflJobPayload;
use neat_coprover::config::{
    parse_bytes32, parse_evm_address, SupportedChain, MAX_EXIT_JITTER_SECS, MIN_DWELL_SECS,
    MIN_EXIT_JITTER_SECS, NEAT_V2_MAYAN_REFERRER_HEX,
};

/// Default beta tranche ceiling (`$5,000.00` in 6-decimal USDC micro-units).
pub const MAX_BETA_TRANCHE_USDC: u128 = 5_000_000_000;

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

    // Beta tranche cap
    if job.tranche_usdc == 0 {
        return Err("zero_tranche_rejected");
    }
    if job.tranche_usdc > policy.max_tranche_usdc {
        return Err("tranche_exceeds_beta_cap");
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

    Ok(chain)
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
