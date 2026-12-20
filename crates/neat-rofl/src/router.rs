//! Bit-for-bit Track B `NeatExitRouter.sol` v2 EIP-712 & ABI encoding module.
//!
//! Verified against `contracts/evm/test/vectors/exit_intent_v2.json` generated directly by
//! Foundry compiling `contracts/evm/src/NeatExitRouter.sol`.

use neat_coprover::merkle::{keccak256, push_address, push_u256_u128, push_u256_u64};
use neat_coprover::mpc::ExitMode;

/// Hard slippage cap matching `NeatExitRouter.MAX_ALLOWED_SLIPPAGE_BPS` (`10.00%`).
pub const MAX_ALLOWED_SLIPPAGE_BPS: u16 = 1_000;
/// Minimum Mayan SWIFT auction duration matching `NeatExitRouter.MIN_AUCTION_DURATION`.
pub const MIN_AUCTION_DURATION_SECS: u64 = 60;
/// Maximum Mayan SWIFT auction duration matching `NeatExitRouter.MAX_AUCTION_DURATION`.
pub const MAX_AUCTION_DURATION_SECS: u64 = 3_600;

/// Exact Rust mirror of Solidity `NeatExitRouter.ExitParams`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackBExitParams {
    pub dest_solana_wallet: [u8; 32],
    pub exit_recovery_eoa: [u8; 20],
    pub max_slippage_bps: u16,
    pub not_before: u64,
    pub auction_duration: u64,
    pub max_keeper_tip_usdc: u128,
    pub gas_drop_sol: u64,
    pub salt: [u8; 32],
}

/// Exact Rust mirror of Solidity `NeatExitRouter.EIP3009Auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackBEip3009Auth {
    pub valid_after: u64,
    pub valid_before: u64,
    pub nonce: [u8; 32],
    pub v: u8,
    pub r: [u8; 32],
    pub s: [u8; 32],
}

/// Compute `NeatExitRouter.DOMAIN_SEPARATOR()` for `(chain_id, verifying_contract)`.
pub fn compute_domain_separator(chain_id: u64, verifying_contract: [u8; 20]) -> [u8; 32] {
    let domain_typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(b"NeatExitRouter");
    let version_hash = keccak256(b"2");

    let mut buf = Vec::with_capacity(5 * 32);
    buf.extend_from_slice(&domain_typehash);
    buf.extend_from_slice(&name_hash);
    buf.extend_from_slice(&version_hash);
    push_u256_u64(&mut buf, chain_id);
    push_address(&mut buf, &verifying_contract);
    keccak256(&buf)
}

/// ABI-encode `ExitParams` as 8 static 32-byte words (exact match to `abi.encode(p)`).
pub fn abi_encode_exit_params(p: &TrackBExitParams) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * 32);
    out.extend_from_slice(&p.dest_solana_wallet);
    push_address(&mut out, &p.exit_recovery_eoa);
    push_u256_u64(&mut out, p.max_slippage_bps as u64);
    push_u256_u64(&mut out, p.not_before);
    push_u256_u64(&mut out, p.auction_duration);
    push_u256_u128(&mut out, p.max_keeper_tip_usdc);
    push_u256_u64(&mut out, p.gas_drop_sol);
    out.extend_from_slice(&p.salt);
    out
}

/// Compute `NeatExitRouter.hashExitParams(p)` = `keccak256(abi.encode(p))`.
pub fn hash_exit_params(p: &TrackBExitParams) -> [u8; 32] {
    keccak256(&abi_encode_exit_params(p))
}

/// Compute `NeatExitRouter.hashExitIntent(exitEOA, usdcAmount, exitParamsHash)`.
pub fn hash_exit_intent(
    chain_id: u64,
    verifying_contract: [u8; 20],
    exit_eoa: [u8; 20],
    usdc_amount: u128,
    exit_params_hash: [u8; 32],
) -> [u8; 32] {
    let typehash =
        keccak256(b"ExitIntent(address exitEOA,uint256 usdcAmount,bytes32 exitParamsHash)");
    let mut struct_buf = Vec::with_capacity(4 * 32);
    struct_buf.extend_from_slice(&typehash);
    push_address(&mut struct_buf, &exit_eoa);
    push_u256_u128(&mut struct_buf, usdc_amount);
    struct_buf.extend_from_slice(&exit_params_hash);
    let struct_hash = keccak256(&struct_buf);

    let domain_sep = compute_domain_separator(chain_id, verifying_contract);
    let mut digest_buf = Vec::with_capacity(2 + 32 + 32);
    digest_buf.extend_from_slice(&[0x19, 0x01]);
    digest_buf.extend_from_slice(&domain_sep);
    digest_buf.extend_from_slice(&struct_hash);
    keccak256(&digest_buf)
}

/// Encode exact calldata for `NeatExitRouter.executeWithAuth(address,uint256,ExitParams,EIP3009Auth,bytes)`.
///
/// **HARD COMPLIANCE GUARD:** Strictly returns `Err` if `exit_mode != ExitMode::CleanModeB`.
pub fn encode_execute_with_auth_calldata(
    exit_mode: ExitMode,
    exit_eoa: [u8; 20],
    usdc_amount: u128,
    p: &TrackBExitParams,
    auth: &TrackBEip3009Auth,
    intent_sig: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if exit_mode != ExitMode::CleanModeB {
        return Err("router_forbidden_on_flagged_abort");
    }
    if intent_sig.len() != 65 {
        return Err("invalid_intent_sig_length");
    }

    let fn_sig = "executeWithAuth(address,uint256,(bytes32,address,uint16,uint64,uint64,uint256,uint64,bytes32),(uint256,uint256,bytes32,uint8,bytes32,bytes32),bytes)";
    let selector = &keccak256(fn_sig.as_bytes())[..4];

    // Static head = 2 (exitEOA, usdcAmount) + 8 (ExitParams) + 6 (EIP3009Auth) + 1 (offset to bytes) = 17 words = 544 bytes (0x220)
    let head_bytes = 17 * 32u64;
    let sig_padded = intent_sig.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + head_bytes as usize + 32 + sig_padded);

    out.extend_from_slice(selector);
    push_address(&mut out, &exit_eoa);
    push_u256_u128(&mut out, usdc_amount);

    // ExitParams (8 static words)
    out.extend_from_slice(&abi_encode_exit_params(p));

    // EIP3009Auth (6 static words)
    push_u256_u64(&mut out, auth.valid_after);
    push_u256_u64(&mut out, auth.valid_before);
    out.extend_from_slice(&auth.nonce);
    push_u256_u64(&mut out, auth.v as u64);
    out.extend_from_slice(&auth.r);
    out.extend_from_slice(&auth.s);

    // Dynamic bytes offset + length + padded bytes
    push_u256_u64(&mut out, head_bytes);
    push_u256_u64(&mut out, intent_sig.len() as u64);
    out.extend_from_slice(intent_sig);
    out.resize(4 + head_bytes as usize + 32 + sig_padded, 0u8);

    Ok(out)
}
