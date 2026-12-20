//! Deterministic Submitter Rotation (`u64::from_le_bytes(job_id[..8]) % 3`),
//! `RailgunSmartWallet.verify(Transaction)` & `transact(Transaction[])` ABI encoding,
//! Mode B `exit_jitter_secs` wait, and Private-RPC `NeatExitRouter.executeWithAuth(...)` builder.

use crate::config::{parse_bytes32, parse_evm_address, SupportedChain, RAILGUN_SMART_WALLET_HEX};
use crate::merkle::{
    eth_call_raw, fr_to_be_bytes, keccak256, push_address, push_u256_u128, push_u256_u64,
    BoundParams,
};
use crate::mpc::{ExitMode, Prepared01x02Task};
use crate::prover::Groth16ProofJson;
use crate::types::{primary_submitter_for_job_id, Eip3009Authorization, ExitParams};
use ark_bn254::Fr as Bn254Fr;
use std::str::FromStr;

/// Select the private RPC endpoint for submitting Mode B transactions:
/// - Arbitrum One (`42161`): Arbitrum Sequencer RPC
/// - Ethereum Mainnet (`1`): Flashbots Protect RPC
pub fn select_private_rpc_url<'a>(
    chain: SupportedChain,
    arbitrum_rpc: &'a str,
    ethereum_private_rpc: &'a str,
) -> &'a str {
    match chain {
        SupportedChain::Arbitrum => arbitrum_rpc,
        SupportedChain::Ethereum => ethereum_private_rpc,
    }
}

/// Check whether `party_id` is the deterministically rotated primary submitter for `job_id_hex`.
pub fn is_primary_submitter(party_id: u8, job_id_hex: &str) -> Result<bool, String> {
    let id = parse_bytes32(job_id_hex)?;
    Ok(primary_submitter_for_job_id(&id) == party_id)
}

/// Encode a `Bn254Fr` decimal string as big-endian 32 bytes.
fn dec_str_to_be32(dec: &str) -> Result<[u8; 32], String> {
    let fe = Bn254Fr::from_str(dec).map_err(|_| format!("invalid BN254 decimal: {dec}"))?;
    Ok(fr_to_be_bytes(fe))
}

/// Encode Railgun's `Transaction` tuple body (`Globals.sol`):
/// `(SnarkProof proof, bytes32 merkleRoot, bytes32[] nullifiers, bytes32[] commitments, BoundParams boundParams, CommitmentPreimage unshieldPreimage)`
pub fn abi_encode_railgun_transaction_body(
    proof: &Groth16ProofJson,
    task: &Prepared01x02Task,
) -> Result<Vec<u8>, String> {
    // Head of Transaction tuple:
    // - SnarkProof (static, 8 words = 256 bytes): a.x, a.y, b.x[0]=pi_b[0][1], b.x[1]=pi_b[0][0], b.y[0]=pi_b[1][1], b.y[1]=pi_b[1][0], c.x, c.y
    // - merkleRoot (bytes32, 1 word)
    // - offset to nullifiers[] (1 word)
    // - offset to commitments[] (1 word)
    // - offset to boundParams (1 word)
    // - unshieldPreimage (static CommitmentPreimage: npk bytes32, tokenType uint8, tokenAddress address, tokenSubID uint256, value uint120 = 5 words)
    // Total head = 8 + 1 + 1 + 1 + 1 + 5 = 17 words = 544 bytes!
    let mut head = Vec::with_capacity(17 * 32);

    // 1. SnarkProof (with EVM G2 [c1, c0] coordinate swap!)
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_a[0])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_a[1])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_b[0][1])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_b[0][0])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_b[1][1])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_b[1][0])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_c[0])?);
    head.extend_from_slice(&dec_str_to_be32(&proof.pi_c[1])?);

    // 2. merkleRoot
    head.extend_from_slice(&fr_to_be_bytes(task.merkle_root));

    // Build dynamic tails
    let mut nullifiers_tail = Vec::with_capacity(64);
    push_u256_u64(&mut nullifiers_tail, 1);
    nullifiers_tail.extend_from_slice(&fr_to_be_bytes(task.nullifier));

    let mut commitments_tail = Vec::with_capacity(96);
    push_u256_u64(&mut commitments_tail, 2);
    commitments_tail.extend_from_slice(&fr_to_be_bytes(task.commitment_out_0));
    commitments_tail.extend_from_slice(&fr_to_be_bytes(task.commitment_out_1));

    let bp_tail = task.bound_params.abi_encode_tuple_body();

    let off_null = 17 * 32u64;
    let off_comm = off_null + nullifiers_tail.len() as u64;
    let off_bp = off_comm + commitments_tail.len() as u64;

    push_u256_u64(&mut head, off_null);
    push_u256_u64(&mut head, off_comm);
    push_u256_u64(&mut head, off_bp);

    // 6. unshieldPreimage (CommitmentPreimage):
    //    npk = bytes32(uint256(uint160(unshield_recipient)))
    //    token = (ERC20=0, token_address, subID=0)
    //    value = gross_unshield_usdc (Railgun deducts 25 bps on-chain, sending net to recipient)
    push_address(&mut head, &task.unshield_recipient);
    push_u256_u64(&mut head, 0); // TokenType.ERC20
    push_address(&mut head, &task.token_address);
    push_u256_u64(&mut head, 0); // tokenSubID = 0
    push_u256_u128(&mut head, task.gross_unshield_usdc);

    let mut out = Vec::with_capacity(
        head.len() + nullifiers_tail.len() + commitments_tail.len() + bp_tail.len(),
    );
    out.extend_from_slice(&head);
    out.extend_from_slice(&nullifiers_tail);
    out.extend_from_slice(&commitments_tail);
    out.extend_from_slice(&bp_tail);
    Ok(out)
}

/// Encode calldata for `RailgunSmartWallet.verify(Transaction)` (returns `bool`).
pub fn encode_verify_transaction_calldata(
    proof: &Groth16ProofJson,
    task: &Prepared01x02Task,
) -> Result<Vec<u8>, String> {
    let sig = "verify((((uint256,uint256),(uint256[2],uint256[2]),(uint256,uint256)),bytes32,bytes32[],bytes32[],(uint16,uint72,uint8,uint64,address,bytes32,(bytes32[4],bytes32,bytes32,bytes,bytes)[]),(bytes32,(uint8,address,uint256),uint120)))";
    let selector = &keccak256(sig.as_bytes())[..4];
    let body = abi_encode_railgun_transaction_body(proof, task)?;
    let mut out = Vec::with_capacity(4 + 32 + body.len());
    out.extend_from_slice(selector);
    push_u256_u64(&mut out, 32); // dynamic struct offset
    out.extend_from_slice(&body);
    Ok(out)
}

/// Encode calldata for vanilla Mode B `RailgunSmartWallet.transact(Transaction[])`.
/// Enforces Mode B invariant: `bound_params.adapt_contract == address(0)`!
pub fn encode_transact_calldata(
    proof: &Groth16ProofJson,
    task: &Prepared01x02Task,
) -> Result<Vec<u8>, String> {
    if task.bound_params.adapt_contract != [0u8; 20] {
        return Err("Mode B invariant violated: adaptContract MUST be address(0)".to_string());
    }
    let sig = "transact((((uint256,uint256),(uint256[2],uint256[2]),(uint256,uint256)),bytes32,bytes32[],bytes32[],(uint16,uint72,uint8,uint64,address,bytes32,(bytes32[4],bytes32,bytes32,bytes,bytes)[]),(bytes32,(uint8,address,uint256),uint120))[])";
    let selector = &keccak256(sig.as_bytes())[..4];
    let body = abi_encode_railgun_transaction_body(proof, task)?;

    let mut out = Vec::with_capacity(4 + 96 + body.len());
    out.extend_from_slice(selector);
    push_u256_u64(&mut out, 32); // offset to Transaction[]
    push_u256_u64(&mut out, 1); // Transaction[].length = 1
    push_u256_u64(&mut out, 32); // offset to Transaction[0] relative to array elements start
    out.extend_from_slice(&body);
    Ok(out)
}

/// Call `RailgunSmartWallet.verify(Transaction)` via `eth_call` on a live or forked RPC.
/// Returns `Ok(true)` iff the on-chain BN254 Groth16 pairing verifier accepts the proof and `BoundParams`.
pub fn call_railgun_verify_on_rpc(
    rpc_url: &str,
    proof: &Groth16ProofJson,
    task: &Prepared01x02Task,
) -> Result<bool, String> {
    let calldata = encode_verify_transaction_calldata(proof, task)?;
    let hex_data = format!("0x{}", hex::encode(&calldata));
    let res_hex = eth_call_raw(rpc_url, RAILGUN_SMART_WALLET_HEX, &hex_data)?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|e| format!("decode verify bool: {e}"))?;
    // RailgunSmartWallet.verify(Transaction) returns a 32-byte ABI bool in word 0
    // (some proxy deployments include trailing scratch/hash word in bytes 32..64).
    if raw.len() < 32 {
        return Err(format!("unexpected verify() return len: {}", raw.len()));
    }
    Ok(raw[0..31].iter().all(|&b| b == 0) && raw[31] == 1)
}

/// Encode calldata for Mode B Phase 3:
/// `NeatExitRouter.executeWithAuth(address from, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s, uint256 keeperTipUsdc, uint256 deadline, bytes exitIntentSig, bytes mayanCalldata)`
///
/// **HARD COMPLIANCE GUARD:** Strictly returns `Err` if `exit_mode != ExitMode::CleanModeB`!
pub fn encode_neat_exit_router_execute_with_auth(
    exit_mode: ExitMode,
    auth: &Eip3009Authorization,
    params: &ExitParams,
    exit_intent_sig_hex: &str,
    mayan_calldata: &[u8],
) -> Result<Vec<u8>, String> {
    if exit_mode != ExitMode::CleanModeB {
        return Err(
            "COMPLIANCE INVARIANT: NeatExitRouter.executeWithAuth is FORBIDDEN for AbortedUnshieldToOrigin"
                .to_string(),
        );
    }
    let ref_addr = parse_evm_address(&params.mayan_referrer)?;
    if ref_addr != [0u8; 20] {
        return Err("Mode B invariant violated: mayan_referrer MUST be 0x0".to_string());
    }

    let from = parse_evm_address(&auth.from)?;
    let nonce = parse_bytes32(&auth.nonce)?;
    let r = parse_bytes32(&auth.r)?;
    let s = parse_bytes32(&auth.s)?;
    let sig_bytes = hex::decode(
        exit_intent_sig_hex
            .strip_prefix("0x")
            .unwrap_or(exit_intent_sig_hex),
    )
    .map_err(|e| format!("invalid exit_intent_sig hex: {e}"))?;

    let fn_sig = "executeWithAuth(address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32,uint256,uint256,bytes,bytes)";
    let selector = &keccak256(fn_sig.as_bytes())[..4];

    let encode_bytes = |b: &[u8]| -> Vec<u8> {
        let padded = b.len().div_ceil(32) * 32;
        let mut v = Vec::with_capacity(32 + padded);
        push_u256_u64(&mut v, b.len() as u64);
        v.extend_from_slice(b);
        v.resize(32 + padded, 0u8);
        v
    };

    let sig_tail = encode_bytes(&sig_bytes);
    let mayan_tail = encode_bytes(mayan_calldata);

    // 12 head words = 384 bytes
    let off_sig = 12 * 32u64;
    let off_mayan = off_sig + sig_tail.len() as u64;

    let mut out = Vec::with_capacity(4 + 384 + sig_tail.len() + mayan_tail.len());
    out.extend_from_slice(selector);
    push_address(&mut out, &from);
    push_u256_u128(&mut out, auth.value);
    push_u256_u64(&mut out, auth.valid_after);
    push_u256_u64(&mut out, auth.valid_before);
    out.extend_from_slice(&nonce);
    push_u256_u64(&mut out, auth.v as u64);
    out.extend_from_slice(&r);
    out.extend_from_slice(&s);
    push_u256_u128(&mut out, params.keeper_tip_usdc);
    push_u256_u64(&mut out, params.deadline_unix);
    push_u256_u64(&mut out, off_sig);
    push_u256_u64(&mut out, off_mayan);
    out.extend_from_slice(&sig_tail);
    out.extend_from_slice(&mayan_tail);
    Ok(out)
}

/// Helper to build a dummy `BoundParams` check in tests.
pub fn assert_mode_b_bound_params(bp: &BoundParams) -> Result<(), String> {
    if bp.adapt_contract != [0u8; 20] {
        return Err("adaptContract must be address(0) in Mode B".to_string());
    }
    if bp.adapt_params != [0u8; 32] {
        return Err("adaptParams must be bytes32(0) in Mode B".to_string());
    }
    Ok(())
}
