//! Bit-for-bit Track B `NeatExitRouter.sol` v2 EIP-712 & ABI encoding module.
//!
//! Verified against `contracts/evm/test/vectors/exit_intent_v2.json` generated directly by
//! Foundry compiling `contracts/evm/src/NeatExitRouter.sol`.

use neat_coprover::merkle::{eth_call_raw, keccak256, push_address, push_u256_u128, push_u256_u64};
use neat_coprover::mpc::ExitMode;

/// Verified live Arbitrum One `NeatExitRouter` (routed via `MayanForwarder2` `0x337685...`, Sourcify exact_match).
pub const ARBITRUM_NEAT_EXIT_ROUTER_HEX: &str = "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4";
/// Verified live Arbitrum One `ShieldForwarderFactory` (CREATE2 Native USDC, Sourcify exact_match).
pub const ARBITRUM_SHIELD_FORWARDER_FACTORY_HEX: &str =
    "0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF";
/// Verified live Arbitrum One `ShieldForwarderFactory.FORWARDER_INIT_CODE_HASH()`.
pub const ARBITRUM_FORWARDER_INIT_CODE_HASH_HEX: &str =
    "0xb4ef3687274eac120ae8c3f722e91c235d3ec291500f84cff8b1b316ab6a48aa";
/// Verified live Ethereum Mainnet `NeatExitRouter` (routed via `MayanForwarder2`, Sourcify exact_match).
pub const ETHEREUM_NEAT_EXIT_ROUTER_HEX: &str = "0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e";
/// Verified live Ethereum Mainnet `ShieldForwarderFactory` (CREATE2 Native USDC, Sourcify exact_match).
pub const ETHEREUM_SHIELD_FORWARDER_FACTORY_HEX: &str =
    "0x9a233b1b15f0457D05838d232aD84208874175B1";
/// Verified live Ethereum Mainnet `ShieldForwarderFactory.FORWARDER_INIT_CODE_HASH()`.
pub const ETHEREUM_FORWARDER_INIT_CODE_HASH_HEX: &str =
    "0xd615f561e946d2f00d4310682341ec6edcaf27ff196cb89e7451924ffd6b366f";
/// Verified live `MayanForwarder2` on BOTH Arbitrum One and Ethereum Mainnet.
pub const MAYAN_FORWARDER_HEX: &str = "0x337685fdaB40D39bd02028545a4FfA7D287cC3E2";
/// Verified live `MayanSwift V2` on BOTH Arbitrum One and Ethereum Mainnet.
pub const MAYAN_SWIFT_V2_HEX: &str = "0x40fFE85A28DC9993541449464d7529a922142960";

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

/// Build & sign gasless `NeatExitRouter.executeWithAuth(...)` calldata strictly for returning
/// compliance-aborted USDC from `origin_recovery_eoa` straight back to the sender's actual
/// on-chain Solana origin wallet via MayanSwift V2.
///
/// **HARD COMPLIANCE INVARIANT (Lean Theorem 22):**
/// - Strictly requires `origin_sol_dest != [0u8; 32]`.
/// - Strictly rejects if `origin_sol_dest` matches ANY destination `Wallet B` in `forbidden_wallet_b_set`
///   (flagged funds can NEVER be routed to any destination recipient!).
/// - Strictly enforces `origin_recovery_eoa == expected_origin_eoa` and `!= normal_exit_eoa`.
#[allow(clippy::too_many_arguments)]
pub fn build_compliance_refund_to_origin_solana_calldata(
    chain_id: u64,
    usdc_address: [u8; 20],
    router_address: [u8; 20],
    job_id: &[u8; 32],
    origin_recovery_sk: &k256::ecdsa::SigningKey,
    expected_origin_eoa: [u8; 20],
    normal_exit_eoa: [u8; 20],
    origin_usdc_amount: u128,
    max_keeper_tip_usdc: u128,
    origin_sol_dest: [u8; 32],
    forbidden_wallet_b_set: &[[u8; 32]],
    now_unix: u64,
) -> Result<Vec<u8>, &'static str> {
    if origin_sol_dest == [0u8; 32] {
        return Err("refund_zero_solana_origin");
    }
    if forbidden_wallet_b_set.contains(&origin_sol_dest) {
        return Err("refund_dest_collides_wallet_b");
    }
    let derived_origin = evm_address_from_signing_key(origin_recovery_sk);
    if derived_origin != expected_origin_eoa {
        return Err("origin_recovery_key_mismatch");
    }
    if derived_origin == normal_exit_eoa {
        return Err("origin_eoa_equals_exit_eoa");
    }
    // Cap keeper tip safely at <= 5% of amount so NeatExitRouter never reverts
    let safe_tip = max_keeper_tip_usdc.min(origin_usdc_amount / 20);
    if origin_usdc_amount <= safe_tip {
        return Err("refund_amount_below_minimum");
    }

    let mut auth_nonce_pre = Vec::with_capacity(64);
    auth_nonce_pre.extend_from_slice(b"neat-v2-compliance-refund-auth:");
    auth_nonce_pre.extend_from_slice(job_id);
    let auth_nonce = keccak256(&auth_nonce_pre);

    let mut salt_pre = Vec::with_capacity(64);
    salt_pre.extend_from_slice(b"neat-v2-compliance-refund-salt:");
    salt_pre.extend_from_slice(job_id);
    let intent_salt = keccak256(&salt_pre);

    let valid_before = now_unix.saturating_add(86_400);
    let auth_digest = hash_usdc_transfer_with_authorization(
        chain_id,
        usdc_address,
        derived_origin,
        router_address,
        origin_usdc_amount,
        0,
        valid_before,
        auth_nonce,
    );
    let auth_sig = sign_eip712_digest_k256(origin_recovery_sk, auth_digest)?;

    let exit_params = TrackBExitParams {
        dest_solana_wallet: origin_sol_dest,
        exit_recovery_eoa: derived_origin,
        max_slippage_bps: 500, // 5% slippage allowance to absorb 24h SOL/USD volatility on refund
        not_before: 0,         // immediate transparent return back to origin Solana wallet
        auction_duration: 300,
        max_keeper_tip_usdc: safe_tip,
        gas_drop_sol: 0,
        salt: intent_salt,
    };
    let exit_params_hash = hash_exit_params(&exit_params);
    let intent_digest = hash_exit_intent(
        chain_id,
        router_address,
        derived_origin,
        origin_usdc_amount,
        exit_params_hash,
    );
    let intent_sig = sign_eip712_digest_k256(origin_recovery_sk, intent_digest)?;

    let auth = TrackBEip3009Auth {
        valid_after: 0,
        valid_before,
        nonce: auth_nonce,
        v: auth_sig.v,
        r: auth_sig.r,
        s: auth_sig.s,
    };

    // Reuse exact ABI encoder for `NeatExitRouter.executeWithAuth` after passing all origin-refund guards
    encode_execute_with_auth_calldata(
        ExitMode::CleanModeB,
        derived_origin,
        origin_usdc_amount,
        &exit_params,
        &auth,
        &intent_sig.sig65,
    )
}

/// Exact Rust mirror of `ShieldForwarderFactory.ShieldParams`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldParamsAbi {
    pub npk: [u8; 32],
    pub encrypted_bundle: [[u8; 32]; 3],
    pub shield_key: [u8; 32],
    pub recovery_addr: [u8; 20],
    pub refund_after: u64,
    pub max_keeper_tip_usdc: u128,
}

/// ABI-encode `ShieldParams` as 8 static 32-byte words (exact match to Solidity `abi.encode(p)`).
pub fn abi_encode_shield_params(p: &ShieldParamsAbi) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * 32);
    out.extend_from_slice(&p.npk);
    for word in &p.encrypted_bundle {
        out.extend_from_slice(word);
    }
    out.extend_from_slice(&p.shield_key);
    push_address(&mut out, &p.recovery_addr);
    push_u256_u64(&mut out, p.refund_after);
    push_u256_u128(&mut out, p.max_keeper_tip_usdc);
    out
}

/// Canonical CREATE2 salt matching `ShieldForwarderFactory.computeSalt(p)`.
pub fn compute_shield_salt(p: &ShieldParamsAbi) -> [u8; 32] {
    keccak256(&abi_encode_shield_params(p))
}

/// Exact local EIP-1014 CREATE2 address prediction matching `ShieldForwarderFactory.predictAddress(p)`.
pub fn predict_shield_forwarder_address(
    factory: [u8; 20],
    init_code_hash: [u8; 32],
    p: &ShieldParamsAbi,
) -> [u8; 20] {
    let salt = compute_shield_salt(p);
    let mut buf = Vec::with_capacity(1 + 20 + 32 + 32);
    buf.push(0xff);
    buf.extend_from_slice(&factory);
    buf.extend_from_slice(&salt);
    buf.extend_from_slice(&init_code_hash);
    let h = keccak256(&buf);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&h[12..32]);
    addr
}

/// Encode `ShieldForwarderFactory.predictAddress(ShieldParams)`.
pub fn encode_predict_address_calldata(p: &ShieldParamsAbi) -> Vec<u8> {
    let sel = &keccak256(b"predictAddress((bytes32,bytes32[3],bytes32,address,uint64,uint256))")[..4];
    let body = abi_encode_shield_params(p);
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(sel);
    out.extend_from_slice(&body);
    out
}

/// Encode `ShieldForwarderFactory.deployAndShield(ShieldParams, address keeperRecipient)`.
pub fn encode_deploy_and_shield_calldata(
    p: &ShieldParamsAbi,
    keeper_recipient: [u8; 20],
) -> Vec<u8> {
    let sel =
        &keccak256(b"deployAndShield((bytes32,bytes32[3],bytes32,address,uint64,uint256),address)")
            [..4];
    let body = abi_encode_shield_params(p);
    let mut out = Vec::with_capacity(4 + body.len() + 32);
    out.extend_from_slice(sel);
    out.extend_from_slice(&body);
    push_address(&mut out, &keeper_recipient);
    out
}

/// Encode `ShieldForwarderFactory.emergencyRefund(ShieldParams)`.
pub fn encode_emergency_refund_calldata(p: &ShieldParamsAbi) -> Vec<u8> {
    let sel =
        &keccak256(b"emergencyRefund((bytes32,bytes32[3],bytes32,address,uint64,uint256))")[..4];
    let body = abi_encode_shield_params(p);
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(sel);
    out.extend_from_slice(&body);
    out
}

/// Encode `IERC20.balanceOf(address)`.
pub fn encode_erc20_balance_of_calldata(account: [u8; 20]) -> Vec<u8> {
    let sel = &keccak256(b"balanceOf(address)")[..4];
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(sel);
    push_address(&mut out, &account);
    out
}

/// Query live `IERC20.balanceOf(account)` via `eth_call`.
pub fn query_erc20_balance(
    rpc_url: &str,
    token_hex: &str,
    account: [u8; 20],
) -> Result<u128, String> {
    let cd = encode_erc20_balance_of_calldata(account);
    let res_hex = eth_call_raw(rpc_url, token_hex, &format!("0x{}", hex::encode(&cd)))?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|_| "erc20_balance_hex_invalid".to_string())?;
    if raw.len() < 32 {
        return Err("erc20_balance_short".to_string());
    }
    let mut lo = [0u8; 16];
    lo.copy_from_slice(&raw[16..32]);
    Ok(u128::from_be_bytes(lo))
}

/// Query live `ShieldForwarderFactory.predictAddress(p)` via `eth_call`.
pub fn query_predict_forwarder_address(
    rpc_url: &str,
    factory_hex: &str,
    p: &ShieldParamsAbi,
) -> Result<[u8; 20], String> {
    let cd = encode_predict_address_calldata(p);
    let res_hex = eth_call_raw(rpc_url, factory_hex, &format!("0x{}", hex::encode(&cd)))?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|_| "predict_addr_hex_invalid".to_string())?;
    if raw.len() < 32 {
        return Err("predict_addr_short".to_string());
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&raw[12..32]);
    Ok(addr)
}

/// Compute Native USDC EIP-712 `DOMAIN_SEPARATOR()` (`name = "USD Coin"`, `version = "2"`).
pub fn compute_usdc_domain_separator(chain_id: u64, usdc_address: [u8; 20]) -> [u8; 32] {
    let domain_typehash = keccak256(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let name_hash = keccak256(b"USD Coin");
    let version_hash = keccak256(b"2");
    let mut buf = Vec::with_capacity(5 * 32);
    buf.extend_from_slice(&domain_typehash);
    buf.extend_from_slice(&name_hash);
    buf.extend_from_slice(&version_hash);
    push_u256_u64(&mut buf, chain_id);
    push_address(&mut buf, &usdc_address);
    keccak256(&buf)
}

/// Compute Native USDC EIP-3009 `TransferWithAuthorization` EIP-712 signing digest.
#[allow(clippy::too_many_arguments)]
pub fn hash_usdc_transfer_with_authorization(
    chain_id: u64,
    usdc_address: [u8; 20],
    from: [u8; 20],
    to: [u8; 20],
    value: u128,
    valid_after: u64,
    valid_before: u64,
    nonce: [u8; 32],
) -> [u8; 32] {
    let typehash = keccak256(
        b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
    );
    let mut struct_buf = Vec::with_capacity(7 * 32);
    struct_buf.extend_from_slice(&typehash);
    push_address(&mut struct_buf, &from);
    push_address(&mut struct_buf, &to);
    push_u256_u128(&mut struct_buf, value);
    push_u256_u64(&mut struct_buf, valid_after);
    push_u256_u64(&mut struct_buf, valid_before);
    struct_buf.extend_from_slice(&nonce);
    let struct_hash = keccak256(&struct_buf);

    let domain_sep = compute_usdc_domain_separator(chain_id, usdc_address);
    let mut digest_buf = Vec::with_capacity(2 + 32 + 32);
    digest_buf.extend_from_slice(&[0x19, 0x01]);
    digest_buf.extend_from_slice(&domain_sep);
    digest_buf.extend_from_slice(&struct_hash);
    keccak256(&digest_buf)
}

/// Derive 20-byte EVM address from a `k256::ecdsa::SigningKey`.
pub fn evm_address_from_signing_key(sk: &k256::ecdsa::SigningKey) -> [u8; 20] {
    let uncompressed = sk.verifying_key().to_encoded_point(false);
    let hash = keccak256(&uncompressed.as_bytes()[1..65]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    addr
}

/// Secp256k1 recoverable EIP-712 signature components `(r, s, v_27_or_28, sig65)`.
pub struct Eip712SigParts {
    pub r: [u8; 32],
    pub s: [u8; 32],
    pub v: u8,
    pub sig65: [u8; 65],
}

/// Sign a 32-byte EIP-712 digest with `k256` returning `(r, s, v_27_or_28, sig65)`.
pub fn sign_eip712_digest_k256(
    sk: &k256::ecdsa::SigningKey,
    digest: [u8; 32],
) -> Result<Eip712SigParts, &'static str> {
    let (sig, recid) = sk
        .sign_prehash_recoverable(&digest)
        .map_err(|_| "eip712_sign_failed")?;
    let rs = sig.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&rs[0..32]);
    s.copy_from_slice(&rs[32..64]);
    let v = 27u8 + recid.to_byte();
    let mut sig65 = [0u8; 65];
    sig65[0..32].copy_from_slice(&r);
    sig65[32..64].copy_from_slice(&s);
    sig65[64] = v;
    Ok(Eip712SigParts { r, s, v, sig65 })
}
