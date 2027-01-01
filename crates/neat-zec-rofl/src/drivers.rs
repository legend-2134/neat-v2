//! Live Mainnet Drivers for `neat-zec-rofl`:
//! 1. `LiveSapphireZecDriver`: Deoxys-II encrypted Oasis Sapphire `NeatXmrJobQueue v3.6` driver.
//! 2. `LiveZecExecutionDriver`: Solana RPC + Jupiter v1 + SPL `TransferChecked`/`CloseAccount` +
//!    NEAR Intents 1Click 1:1 Omni Bridge + Per-Job Isolated `zingolib-cli` (NU8 Ironwood + ZIP-320 TEX).

use std::collections::HashMap;
use std::fs;
use std::io::Read as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use bip0039::{Count, English, Mnemonic};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::appd::XmrAppdClient;
use crate::helius_ring::fetch_verified_helius_owner_hash_quorum;
use crate::planner::{
    select_ingress_rail, ZecIngressRail, OMNI_ZEC_SOL_MINT, ONE_CLICK_NATIVE_ZEC_ASSET,
    ONE_CLICK_OMNI_ZEC_SPL_ASSET, ONE_CLICK_SOL_ASSET, WSOL_MINT,
};
use crate::pq_crypto::keccak256;
use crate::sapphire_crypto::SapphireEncryptedCall;
use crate::sapphire_queue::{
    compute_sapphire_xmr_gas_limit, decode_bool_return, decode_bytes32_return, decode_bytes_return,
    decode_get_job_status, decode_get_pending_job_headers, decode_u64_return, encode_batch_finalize,
    encode_claim_lease, encode_current_timestamp, encode_expire_unfunded_job,
    encode_get_job_payload, encode_get_job_status, encode_get_pending_job_headers,
    encode_is_read_auth_initialized, encode_pending_count, encode_pq_pubkey_commitment,
    encode_prune_completed_transcript, encode_renew_lease, encode_set_enclave_config,
    encode_submit_job, encode_verify_read_auth, pad_and_shuffle_batch_finalize,
    PendingSapphireXmrJobHeader, SapphireJobStatusInfo, FIXED_BATCH_FINALIZE_GAS_LIMIT,
};
use crate::sol_splitter::{
    build_signed_helius_sol_deposit_tx_exact, build_signed_sol_clean_payout_tx_flexible,
    compute_quantized_helius_deposit_lamports,
    build_signed_sol_fee_only_tx, build_signed_sol_fee_split_tx,
    build_signed_sol_origin_refund_tx, compute_helius_deposit_total_fee, EnclaveSolIngressSeed,
    JobSolIngressKey, HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS,
    HELIUS_SOL_INTERFACE_ADDR, HELIUS_SPR_PROGRAM_ID, HELIUS_STATE_TREE_ADDR,
    NEAT_FEE_ROUTER_PROGRAM_ID, NEAT_TOTAL_FEE_BPS, PREV_NEAT_FEE_ROUTER_PROGRAM_ID,
    SOLANA_BASE_TX_FEE_LAMPORTS, SOLANA_RENT_EXEMPT_MIN_LAMPORTS,
};
use crate::worker::{
    ExitLegSettleOutcome, SolanaIngressDeposit, ZecExecutionPort, ZecSapphireQueuePort,
    ZEC_MIN_DEPOSIT_LAMPORTS,
};
use crate::zcash_addr::{t1_to_tex1, validate_shielded_ironwood_u1};

const TOKEN_PROGRAM_ID_STR: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM_ID_STR: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
const SYSTEM_PROGRAM_ID: [u8; 32] = [0u8; 32];
const ZINGO_CMD_TIMEOUT_SECS: u64 = 120; // Hard subprocess timeout preventing single-threaded supervisor hang (P1-4)

/// Verified baseline U.S. Treasury OFAC SDN Solana addresses (always enforced fail-closed).
const SEED_OFAC_SOLANA_ADDRESSES: &[&str] = &[
    "42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi",
    "6wjqWWra8ombzaw6VHrG5xpQ972jCYF6bbHiFCbWmr4U",
    "Fc1EwQUZyTEagaDvA1utHXCcZNyG1x2PLt2DfNu1cJdH",
    "FuCC7GoYwt5TsNTjWL23Xx9UKCvC18chjMEFPL3vJDCC",
];

const GOPLUS_BLOCK_FIELDS: &[&str] = &[
    "sanctioned",
    "cybercrime",
    "money_laundering",
    "financial_crime",
    "stealing_attack",
    "phishing_activities",
    "darkweb_transactions",
    "blackmail_activities",
    "blacklist_doubt",
    "mixer",
    "honeypot_related_address",
    "malicious_mining_activities",
];

/// Fail-closed Solana origin screening (OFAC SDN floor + GoPlus Malicious Address Security API).
pub fn screen_solana_origin_clean(addr: &str) -> Result<bool, &'static str> {
    let trimmed = addr.trim();
    if SEED_OFAC_SOLANA_ADDRESSES.iter().any(|&s| s == trimmed) {
        return Ok(false);
    }
    let url = format!("https://api.gopluslabs.io/api/v1/address_security/{trimmed}?chain_id=solana");
    let resp = http_agent(10)
        .get(&url)
        .call()
        .map_err(|_| "goplus_screen_unreachable")?
        .into_json::<Value>()
        .map_err(|_| "goplus_screen_bad_json")?;
    let Some(res) = resp.get("result").and_then(|v| v.as_object()) else {
        return Err("goplus_screen_missing_result");
    };
    for &field in GOPLUS_BLOCK_FIELDS {
        if let Some(val) = res.get(field) {
            if val.as_str() == Some("1") || val.as_bool() == Some(true) || val.as_u64() == Some(1) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// Derives a deterministic 24-word BIP-39 English mnemonic strictly for one isolated ZEC job
/// from `HKDF(zec_master_seed, job_id)` so any ROFL replica recovers the exact same Ironwood wallet.
pub fn derive_deterministic_job_zec_mnemonic(
    zec_master_seed: &[u8; 32],
    job_id: &[u8; 32],
) -> Result<Zeroizing<String>, &'static str> {
    let hk = Hkdf::<Sha256>::new(Some(b"neat-zec-ironwood-job-bip39-v1"), zec_master_seed);
    let mut entropy = Zeroizing::new([0u8; 32]);
    hk.expand(job_id, &mut *entropy).map_err(|_| "zec_mnemonic_hkdf_err")?;
    let m = Mnemonic::<English>::from_entropy(*entropy).map_err(|_| "zec_bip39_err")?;
    let _ = Count::Words24;
    Ok(Zeroizing::new(m.phrase().to_string()))
}

/// Parses `zingolib-cli recovery_info` human-readable block (`seed phrase: ...` and `birthday: ...`).
pub fn parse_zingo_recovery_info(stdout: &str) -> (String, u64) {
    let mut seed = String::new();
    let mut bday = 0u64;
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("seed phrase:") {
            seed = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("birthday:") {
            let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
            if let Ok(v) = digits.parse::<u64>() {
                bday = v;
            }
        }
    }
    (seed, bday)
}

fn http_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent("neat-zec-rofl/4.0")
        .build()
}

fn json_rpc_post(urls: &[String], method: &str, params: Value, timeout_secs: u64) -> Result<Value, &'static str> {
    let agent = http_agent(timeout_secs);
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    for url in urls {
        let Ok(resp) = agent
            .post(url)
            .set("Content-Type", "application/json")
            .send_json(body.clone())
        else {
            continue;
        };
        let Ok(v) = resp.into_json::<Value>() else {
            continue;
        };
        if v.get("error").is_some() {
            continue;
        }
        if let Some(res) = v.get("result") {
            return Ok(res.clone());
        }
    }
    Err("json_rpc_all_endpoints_failed")
}

fn parse_evm_address_20(hex_str: &str) -> Result<[u8; 20], &'static str> {
    let raw = hex::decode(hex_str.trim().trim_start_matches("0x")).map_err(|_| "bad_evm_hex")?;
    if raw.len() != 20 {
        return Err("bad_evm_len");
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn decode_sol_pubkey_32(addr: &str) -> Result<[u8; 32], &'static str> {
    let raw = bs58::decode(addr.trim()).into_vec().map_err(|_| "bad_sol_b58")?;
    if raw.len() != 32 {
        return Err("bad_sol_len");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Deterministic Solana PDA derivation (ed25519 off-curve check via `ed25519_dalek::VerifyingKey`).
pub fn derive_spl_ata(owner: &[u8; 32], mint: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let token_prog = decode_sol_pubkey_32(TOKEN_PROGRAM_ID_STR)?;
    let ata_prog = decode_sol_pubkey_32(ATA_PROGRAM_ID_STR)?;
    for bump in (0u8..=255u8).rev() {
        let mut h = Sha256::new();
        h.update(owner);
        h.update(token_prog);
        h.update(mint);
        h.update([bump]);
        h.update(ata_prog);
        h.update(b"ProgramDerivedAddress");
        let cand: [u8; 32] = h.finalize().into();
        if ed25519_dalek::VerifyingKey::from_bytes(&cand).is_err() {
            return Ok(cand);
        }
    }
    Err("pda_not_found")
}

/// Builds & signs a standard Solana legacy transaction with arbitrary instructions.
fn build_and_sign_sol_legacy_tx(
    payer: &SigningKey,
    recent_blockhash: &[u8; 32],
    keys: Vec<([u8; 32], bool, bool)>, // (pubkey, is_signer, is_writable)
    instructions: Vec<(usize, Vec<usize>, Vec<u8>)>, // (prog_idx, acct_indices, data)
) -> Result<Vec<u8>, &'static str> {
    // Keys must already be ordered: [writable_signers, readonly_signers, writable_nonsigners, readonly_nonsigners]
    let num_req_sigs = keys.iter().filter(|k| k.1).count() as u8;
    let num_ro_signed = keys.iter().filter(|k| k.1 && !k.2).count() as u8;
    let num_ro_unsigned = keys.iter().filter(|k| !k.1 && !k.2).count() as u8;

    let mut msg = Vec::with_capacity(256);
    msg.push(num_req_sigs);
    msg.push(num_ro_signed);
    msg.push(num_ro_unsigned);
    msg.push(keys.len() as u8);
    for (pk, _, _) in &keys {
        msg.extend_from_slice(pk);
    }
    msg.extend_from_slice(recent_blockhash);
    msg.push(instructions.len() as u8);
    for (prog_idx, acct_idxs, data) in instructions {
        msg.push(prog_idx as u8);
        msg.push(acct_idxs.len() as u8);
        for ai in acct_idxs {
            msg.push(ai as u8);
        }
        if data.len() >= 128 {
            return Err("sol_ix_data_too_large");
        }
        msg.push(data.len() as u8);
        msg.extend_from_slice(&data);
    }

    let sig = payer.sign(&msg).to_bytes();
    let mut tx = Vec::with_capacity(1 + 64 + msg.len());
    tx.push(1); // 1 signature
    tx.extend_from_slice(&sig);
    tx.extend_from_slice(&msg);
    Ok(tx)
}

/// Builds & signs an atomic `CreateAssociatedTokenAccountIdempotent + TransferChecked` Solana tx!
pub fn build_spl_create_ata_and_transfer_checked_tx(
    owner: &SigningKey,
    dest_owner: &[u8; 32],
    mint: &[u8; 32],
    amount: u64,
    decimals: u8,
    recent_blockhash: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let owner_pk = owner.verifying_key().to_bytes();
    let src_ata = derive_spl_ata(&owner_pk, mint)?;
    let dst_ata = derive_spl_ata(dest_owner, mint)?;
    let token_prog = decode_sol_pubkey_32(TOKEN_PROGRAM_ID_STR)?;
    let ata_prog = decode_sol_pubkey_32(ATA_PROGRAM_ID_STR)?;

    // Account ordering:
    // 0: owner (signer, writable)
    // 1: src_ata (writable)
    // 2: dst_ata (writable)
    // 3: dest_owner (readonly)
    // 4: mint (readonly)
    // 5: system_program (readonly)
    // 6: token_program (readonly)
    // 7: ata_program (readonly)
    let keys = vec![
        (owner_pk, true, true),
        (src_ata, false, true),
        (dst_ata, false, true),
        (*dest_owner, false, false),
        (*mint, false, false),
        (SYSTEM_PROGRAM_ID, false, false),
        (token_prog, false, false),
        (ata_prog, false, false),
    ];

    let mut xfer_data = Vec::with_capacity(10);
    xfer_data.push(12u8); // SPL Token TransferChecked
    xfer_data.extend_from_slice(&amount.to_le_bytes());
    xfer_data.push(decimals);

    let ixs = vec![
        // CreateIdempotent: [payer(0), ata(2), owner(3), mint(4), sys(5), tok(6)]
        (7, vec![0, 2, 3, 4, 5, 6], vec![1u8]),
        // TransferChecked: [src(1), mint(4), dst(2), owner(0)]
        (6, vec![1, 4, 2, 0], xfer_data),
    ];
    build_and_sign_sol_legacy_tx(owner, recent_blockhash, keys, ixs)
}

/// Builds & signs an SPL `CloseAccount` tx reclaiming ATA rent (~0.002039 SOL) back to `rent_dest`.
pub fn build_spl_close_ata_tx(
    owner: &SigningKey,
    mint: &[u8; 32],
    rent_dest: &[u8; 32],
    recent_blockhash: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let owner_pk = owner.verifying_key().to_bytes();
    let ata = derive_spl_ata(&owner_pk, mint)?;
    let token_prog = decode_sol_pubkey_32(TOKEN_PROGRAM_ID_STR)?;
    let keys = if rent_dest == &owner_pk {
        vec![
            (owner_pk, true, true),
            (ata, false, true),
            (token_prog, false, false),
        ]
    } else {
        vec![
            (owner_pk, true, true),
            (ata, false, true),
            (*rent_dest, false, true),
            (token_prog, false, false),
        ]
    };
    let dest_idx = if rent_dest == &owner_pk { 0 } else { 2 };
    let tok_idx = if rent_dest == &owner_pk { 2 } else { 3 };
    build_and_sign_sol_legacy_tx(owner, recent_blockhash, keys, vec![(tok_idx, vec![1, dest_idx, 0], vec![9u8])])
}

/// Validates that the single-signer Jupiter VersionedTransaction has `signer` as static account
/// key #0 (fee payer) for both legacy and v0 (`0x80`) messages, then writes the Ed25519 signature.
fn sign_single_signer_jupiter_vtx(raw_vtx: &[u8], signer: &SigningKey) -> Result<Vec<u8>, &'static str> {
    if raw_vtx.len() < 65 + 4 + 32 || raw_vtx[0] != 1 {
        return Err("jupiter_vtx_unexpected_sig_count");
    }
    let msg = &raw_vtx[65..];
    // Parse header offset: v0 messages start with 0x80 prefix byte before the 3-byte MessageHeader
    let header_off = if (msg[0] & 0x80) != 0 { 1usize } else { 0usize };
    if msg.len() < header_off + 3 + 1 + 32 {
        return Err("jupiter_vtx_truncated_msg");
    }
    let num_req_sigs = msg[header_off];
    if num_req_sigs != 1 {
        return Err("jupiter_vtx_unexpected_req_sigs");
    }
    // Compact-u16 static account keys length starts at header_off + 3
    let mut off = header_off + 3;
    let mut key_count = 0usize;
    let mut shift = 0u32;
    loop {
        if off >= msg.len() || shift > 14 {
            return Err("jupiter_vtx_bad_compact_u16");
        }
        let b = msg[off];
        off += 1;
        key_count |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            break;
        }
        shift += 7;
    }
    if key_count == 0 || msg.len() < off + 32 {
        return Err("jupiter_vtx_missing_fee_payer");
    }
    if &msg[off..off + 32] != signer.verifying_key().as_bytes() {
        return Err("jupiter_vtx_fee_payer_mismatch");
    }
    let sig = signer.sign(msg).to_bytes();
    let mut out = raw_vtx.to_vec();
    out[1..65].copy_from_slice(&sig);
    Ok(out)
}

/// 1. Deoxys-II Encrypted Oasis Sapphire Queue Driver (exact `NeatXmrJobQueue v3.6` ABI).
#[derive(Clone)]
pub struct LiveSapphireZecDriver {
    appd: XmrAppdClient,
    sapphire_rpc_urls: Vec<String>,
    contract_hex: String,
    read_auth_token: Zeroizing<[u8; 32]>,
    replica_id: [u8; 32],
    calldata_pubkey_cache: Arc<Mutex<Option<([u8; 32], Instant)>>>,
}

impl LiveSapphireZecDriver {
    pub fn new(
        appd: XmrAppdClient,
        sapphire_rpc_urls: Vec<String>,
        contract_hex: &str,
        read_auth_token: [u8; 32],
        replica_id: [u8; 32],
    ) -> Result<Self, &'static str> {
        let addr = parse_evm_address_20(contract_hex)?;
        if replica_id == [0u8; 32] {
            return Err("zero_replica_id");
        }
        Ok(Self {
            appd,
            sapphire_rpc_urls,
            contract_hex: format!("0x{}", hex::encode(addr)),
            read_auth_token: Zeroizing::new(read_auth_token),
            replica_id,
            calldata_pubkey_cache: Arc::new(Mutex::new(None)),
        })
    }

    pub fn contract_hex(&self) -> &str {
        &self.contract_hex
    }

    pub fn read_auth_hash(&self) -> [u8; 32] {
        keccak256(&*self.read_auth_token)
    }

    fn eth_call_public_at(&self, calldata: &[u8], block_tag: &str) -> Result<Vec<u8>, &'static str> {
        let res = json_rpc_post(
            &self.sapphire_rpc_urls,
            "eth_call",
            json!([{ "to": self.contract_hex, "gas": "0x989680", "gasPrice": "0x0", "data": format!("0x{}", hex::encode(calldata)) }, block_tag]),
            20,
        )?;
        let s = res.as_str().ok_or("sapphire_call_not_hex")?;
        hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "sapphire_call_bad_hex")
    }

    fn fetch_calldata_pubkey(&self) -> Result<[u8; 32], &'static str> {
        if let Ok(g) = self.calldata_pubkey_cache.lock() {
            if let Some((pk, ts)) = *g {
                if ts.elapsed().as_secs() < 600 {
                    return Ok(pk);
                }
            }
        }
        // Query all configured Sapphire RPCs and reject key disagreement (mitigates single-RPC MITM).
        let mut observed: Vec<[u8; 32]> = Vec::new();
        for rpc in &self.sapphire_rpc_urls {
            let single = [rpc.clone()];
            if let Ok(res) = json_rpc_post(&single, "oasis_callDataPublicKey", json!([]), 12) {
                if let Some(key_hex) = res.get("key").and_then(|v| v.as_str()) {
                    if let Ok(raw) = hex::decode(key_hex.strip_prefix("0x").unwrap_or(key_hex)) {
                        if raw.len() == 32 && !raw.iter().all(|&b| b == 0) {
                            let mut pk = [0u8; 32];
                            pk.copy_from_slice(&raw);
                            observed.push(pk);
                        }
                    }
                }
            }
        }
        let first = *observed.first().ok_or("sapphire_pk_missing")?;
        if observed.iter().any(|pk| *pk != first) {
            return Err("sapphire_pk_quorum_mismatch");
        }
        if let Ok(mut g) = self.calldata_pubkey_cache.lock() {
            *g = Some((first, Instant::now()));
        }
        Ok(first)
    }

    fn eth_call_confidential_at(&self, calldata: &[u8], block_tag: &str) -> Result<Vec<u8>, &'static str> {
        let runtime_pk = self.fetch_calldata_pubkey()?;
        let sealed = SapphireEncryptedCall::seal(&runtime_pk, calldata)?;
        let raw_resp = self.eth_call_public_at(&sealed.envelope_cbor, block_tag)?;
        sealed.open_response(&raw_resp)
    }

    pub fn pending_count(&self) -> Result<u64, &'static str> {
        let raw = self.eth_call_confidential_at(&encode_pending_count(&self.read_auth_token), "latest")?;
        decode_u64_return(&raw)
    }

    pub fn ensure_enclave_config(&self, pq_commitment: &[u8; 32]) -> Result<(), &'static str> {
        let auth_ok = self
            .eth_call_confidential_at(&encode_verify_read_auth(&self.read_auth_token), "latest")
            .and_then(|r| decode_bool_return(&r))
            .unwrap_or(false);
        let comm_ok = self
            .eth_call_public_at(&encode_pq_pubkey_commitment(), "latest")
            .and_then(|r| decode_bytes32_return(&r))
            .map(|c| &c == pq_commitment)
            .unwrap_or(false);
        if auth_ok && comm_ok {
            return Ok(());
        }
        let cd = encode_set_enclave_config(&self.read_auth_hash(), pq_commitment);
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, 500_000)?;
        Ok(())
    }

    pub fn submit_job(&self, job_id: &[u8; 32], encrypted_payload: &[u8]) -> Result<String, &'static str> {
        let cd = encode_submit_job(job_id, encrypted_payload);
        let gas = compute_sapphire_xmr_gas_limit(encrypted_payload.len());
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, gas)
    }

    pub fn expire_unfunded_job(&self, job_id: &[u8; 32]) -> Result<(), &'static str> {
        self.appd.submit_sapphire_tx(&self.contract_hex, &encode_expire_unfunded_job(job_id), 750_000)?;
        Ok(())
    }

    pub fn prune_completed_transcript(&self, job_id: &[u8; 32], epoch: u64) -> Result<(), &'static str> {
        self.appd.submit_sapphire_tx(&self.contract_hex, &encode_prune_completed_transcript(job_id, epoch), 1_500_000)?;
        Ok(())
    }

    pub fn fetch_all_pending_headers(&self) -> Result<Vec<PendingSapphireXmrJobHeader>, &'static str> {
        let block_tag = json_rpc_post(&self.sapphire_rpc_urls, "eth_blockNumber", json!([]), 10)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .filter(|s| s.starts_with("0x"))
            .unwrap_or_else(|| "latest".to_string());
        let mut all = Vec::new();
        let mut offset = 0u64;
        for _ in 0..16 {
            let cd = encode_get_pending_job_headers(&self.read_auth_token, offset, 64);
            let raw = self.eth_call_confidential_at(&cd, &block_tag)?;
            let batch = decode_get_pending_job_headers(&raw)?;
            let n = batch.len() as u64;
            all.extend(batch);
            if n < 64 {
                break;
            }
            offset += n;
        }
        Ok(all)
    }

    pub fn fetch_job_payload(&self, job_id: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        let raw = self.eth_call_confidential_at(&encode_get_job_payload(&self.read_auth_token, job_id), "latest")?;
        decode_bytes_return(&raw)
    }

    pub fn get_job_status_info(&self, job_id: &[u8; 32]) -> Result<SapphireJobStatusInfo, &'static str> {
        let raw = self.eth_call_confidential_at(&encode_get_job_status(job_id), "latest")?;
        decode_get_job_status(&raw)
    }

    pub fn latest_sapphire_timestamp(&self) -> u64 {
        self.eth_call_public_at(&encode_current_timestamp(), "latest")
            .and_then(|r| decode_u64_return(&r))
            .unwrap_or_else(|_| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            })
    }

    /// Constant-size (`n = 8`), constant-gas (`gl = 1,650,000`, `padGas = 1,400,000`) shuffled
    /// `batchFinalize`. Accepts `0..=8` real items (including `&[]` for pure cover heartbeats)
    /// so Nexus can NEVER distinguish real finalize batch size or idle vs active epochs!
    pub fn batch_finalize(&self, items: &[([u8; 32], u64, u8)]) -> Result<(), &'static str> {
        let padded = pad_and_shuffle_batch_finalize(items);
        let cd = encode_batch_finalize(&padded);
        self.appd
            .submit_sapphire_tx(&self.contract_hex, &cd, FIXED_BATCH_FINALIZE_GAS_LIMIT)?;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn is_read_auth_initialized(&self) -> Result<bool, &'static str> {
        decode_bool_return(&self.eth_call_public_at(&encode_is_read_auth_initialized(), "latest")?)
    }
}

impl ZecSapphireQueuePort for LiveSapphireZecDriver {
    fn claim_lease(&mut self, job_id: &[u8; 32], expected_epoch: u64, duration_secs: u64) -> Result<u64, &'static str> {
        let cd = encode_claim_lease(job_id, expected_epoch, duration_secs, &self.replica_id);
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, 750_000)?;
        Ok(expected_epoch + 1)
    }

    fn renew_lease(&mut self, job_id: &[u8; 32], active_epoch: u64, duration_secs: u64) -> Result<(), &'static str> {
        let cd = encode_renew_lease(job_id, active_epoch, duration_secs, &self.replica_id);
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, 750_000)?;
        Ok(())
    }

    fn checkpoint_transcript(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        state_hash: &[u8; 32],
        encrypted_transcript: &[u8],
    ) -> Result<(), &'static str> {
        let cd = crate::sapphire_queue::encode_checkpoint_transcript(
            job_id,
            lease_epoch,
            state_hash,
            encrypted_transcript,
            &self.replica_id,
        );
        let gas = compute_sapphire_xmr_gas_limit(encrypted_transcript.len());
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, gas)?;
        Ok(())
    }
}

/// 2. Live Solana + Jupiter + 1Click 1:1 + Per-Job Isolated `zingolib-cli` Ironwood Driver.
#[derive(Clone)]
pub struct LiveZecExecutionDriver {
    pub solana_rpc_urls: Vec<String>,
    pub zingo_cli_bin: PathBuf,
    pub zcash_indexer_urls: Vec<String>,
    pub wallets_root_dir: PathBuf,
    pub ingress_sol_seed: EnclaveSolIngressSeed,
    pub exit_sol_seed: Zeroizing<[u8; 32]>,
    pub exit_gas_sponsor_sk: Zeroizing<[u8; 32]>,
    pub zec_master_seed: Zeroizing<[u8; 32]>,
    pub oneclick_api_base: String,
    pub jupiter_api_base: String,
}

impl LiveZecExecutionDriver {
    pub fn exit_gas_sponsor_address(&self) -> String {
        let sk = SigningKey::from_bytes(&self.exit_gas_sponsor_sk);
        bs58::encode(sk.verifying_key().to_bytes()).into_string()
    }

    pub fn probe_zingo_ready(&self) -> bool {
        self.zingo_cli_bin.exists()
    }

    fn derive_exit_signing_key(&self, job_id: &[u8; 32], leg_index: u8) -> Result<SigningKey, &'static str> {
        let hk = Hkdf::<Sha256>::new(Some(b"neat-zec-exit-eoa-v1"), &*self.exit_sol_seed);
        let mut info = [0u8; 33];
        info[..32].copy_from_slice(job_id);
        info[32] = leg_index;
        let mut sk_bytes = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *sk_bytes).map_err(|_| "exit_hkdf_err")?;
        Ok(SigningKey::from_bytes(&sk_bytes))
    }

    fn derive_job_wallet_dir(&self, job_id: &[u8; 32]) -> PathBuf {
        self.wallets_root_dir.join(hex::encode(job_id))
    }

    fn latest_sol_blockhash(&self) -> Result<[u8; 32], &'static str> {
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "getLatestBlockhash",
            json!([{"commitment": "finalized"}]),
            12,
        )?;
        let bh_str = res.pointer("/value/blockhash").and_then(|v| v.as_str()).ok_or("sol_bh_missing")?;
        decode_sol_pubkey_32(bh_str)
    }

    fn send_and_confirm_sol_tx_classified(
        &self,
        raw_tx: &[u8],
        expected_program_ix_idx: u64,
    ) -> Result<String, &'static str> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw_tx);
        let agent = http_agent(15);
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "sendTransaction",
            "params": [b64, {"encoding": "base64", "skipPreflight": false, "preflightCommitment": "confirmed", "maxRetries": 0}]
        });

        let mut sent_sig: Option<String> = None;
        let mut helius_ix_rejects = 0usize;
        let mut transient_rpc_errs = 0usize;
        for url in &self.solana_rpc_urls {
            let Ok(resp) = agent
                .post(url)
                .set("Content-Type", "application/json")
                .send_json(body.clone())
            else {
                transient_rpc_errs += 1;
                continue;
            };
            let Ok(v) = resp.into_json::<Value>() else {
                transient_rpc_errs += 1;
                continue;
            };
            if let Some(err_obj) = v.get("error") {
                // Classify as deterministic Helius program rejection when simulation specifically
                // returns `InstructionError` on `expected_program_ix_idx` (0 for 1-ix organic, 2 for 3-ix!).
                let is_target_ix = err_obj
                    .pointer("/data/err/InstructionError/0")
                    .and_then(|idx| idx.as_u64())
                    == Some(expected_program_ix_idx);
                if is_target_ix {
                    helius_ix_rejects += 1;
                } else {
                    transient_rpc_errs += 1;
                }
                continue;
            }
            if let Some(sig) = v.get("result").and_then(|s| s.as_str()) {
                sent_sig = Some(sig.to_string());
                break;
            }
        }

        let Some(sig) = sent_sig else {
            return Err(if helius_ix_rejects > 0 && transient_rpc_errs == 0 {
                "sol_tx_helius_ix_rejected"
            } else {
                "sol_tx_transient_retry"
            });
        };

        for _ in 0..25 {
            std::thread::sleep(Duration::from_millis(1200));
            if let Ok(st) = json_rpc_post(
                &self.solana_rpc_urls,
                "getSignatureStatuses",
                json!([[&sig], {"searchTransactionHistory": true}]),
                10,
            ) {
                if let Some(entry) = st.pointer("/value/0") {
                    if !entry.is_null() {
                        if !entry.get("err").is_none_or(Value::is_null) {
                            return Err("sol_tx_failed_onchain");
                        }
                        if matches!(
                            entry.get("confirmationStatus").and_then(|s| s.as_str()),
                            Some("confirmed" | "finalized")
                        ) {
                            return Ok(sig);
                        }
                    }
                }
            }
            let _ = json_rpc_post(
                &self.solana_rpc_urls,
                "sendTransaction",
                json!([&b64, {"encoding": "base64", "skipPreflight": true, "maxRetries": 0}]),
                8,
            );
        }
        Err("sol_tx_confirm_timeout")
    }

    fn fetch_helius_priority_fee_micro_lamports(&self) -> u64 {
        let Ok(res) = json_rpc_post(
            &self.solana_rpc_urls,
            "getRecentPrioritizationFees",
            json!([[HELIUS_STATE_TREE_ADDR, HELIUS_SOL_INTERFACE_ADDR]]),
            8,
        ) else {
            return HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS;
        };
        let mut fees: Vec<u64> = res
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.get("prioritizationFee").and_then(|f| f.as_u64()))
                    .filter(|&f| f > 0)
                    .collect()
            })
            .unwrap_or_default();
        if fees.is_empty() {
            return HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS;
        }
        fees.sort_unstable();
        let p75 = fees[(fees.len() * 3) / 4];
        p75.clamp(10_000, 500_000)
    }

    /// Strictly verifies whether `exit_addr` ALREADY signed a confirmed (`err == null`) transaction
    /// invoking `HELIUS_SPR_PROGRAM_ID` or transferring SOL to `dest_sol_addr` (fixes P0-3!).
    fn find_confirmed_exit_sweep_sig(&self, exit_addr: &str, dest_sol_addr: &str) -> Option<String> {
        let sigs = json_rpc_post(
            &self.solana_rpc_urls,
            "getSignaturesForAddress",
            json!([exit_addr, {"limit": 10, "commitment": "confirmed"}]),
            10,
        )
        .ok()?;
        let arr = sigs.as_array()?;
        for item in arr {
            if !item.get("err").is_none_or(Value::is_null) {
                continue;
            }
            let Some(sig) = item.get("signature").and_then(|s| s.as_str()) else {
                continue;
            };
            let Ok(tx) = json_rpc_post(
                &self.solana_rpc_urls,
                "getTransaction",
                json!([sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "confirmed"}]),
                10,
            ) else {
                continue;
            };
            if tx.is_null() || !tx.pointer("/meta/err").is_none_or(Value::is_null) {
                continue;
            }
            let Some(keys) = tx.pointer("/transaction/message/accountKeys").and_then(|a| a.as_array()) else {
                continue;
            };
            let fee_payer = keys
                .first()
                .and_then(|k| k.get("pubkey").and_then(|s| s.as_str()).or_else(|| k.as_str()))
                .unwrap_or("");
            if fee_payer != exit_addr {
                continue;
            }
            let touches_helius_or_dest = keys.iter().any(|k| {
                let pk = k.get("pubkey").and_then(|s| s.as_str()).or_else(|| k.as_str()).unwrap_or("");
                pk == HELIUS_SPR_PROGRAM_ID || pk == dest_sol_addr
            });
            if touches_helius_or_dest {
                return Some(sig.to_string());
            }
        }
        None
    }

    fn send_and_confirm_sol_tx(&self, raw_tx: &[u8]) -> Result<String, &'static str> {
        self.send_and_confirm_sol_tx_classified(raw_tx, 2)
    }

    /// Resolves sub-minimum (`[0.0009, 0.099999 SOL]`) deposits past 2h unfunded TTL:
    /// - If `bal >= ZEC_MIN_DEPOSIT_LAMPORTS`, returns `Ok(false)` (real deposit — do NOT expire!).
    /// - If `bal < rent_min + base_fee`, returns `Ok(true)` (unspendable dust — expire immediately!).
    /// - Otherwise finds the largest depositor (without `>= 0.10 SOL` filter), refunds `bal - 5000` SOL
    ///   back to them, and returns `Ok(true)` so the queue slot expires cleanly (fixes ZEC-P0-1 DoS!).
    pub fn refund_sub_min_deposit_if_needed(&self, job_id: &[u8; 32]) -> Result<bool, &'static str> {
        let key = self.ingress_sol_seed.derive_job_key(job_id)?;
        let addr = key.address_base58();
        // Query finalized balance to match finalized signature/tx scan (fixes red-team C-1!)
        let bal_val = json_rpc_post(
            &self.solana_rpc_urls,
            "getBalance",
            json!([addr, {"commitment": "finalized"}]),
            12,
        )?;
        let bal = bal_val
            .pointer("/value")
            .and_then(|v| v.as_u64())
            .ok_or("submin_finalized_balance_parse_err")?;
        if bal >= ZEC_MIN_DEPOSIT_LAMPORTS {
            return Ok(false);
        }
        if bal < SOLANA_RENT_EXEMPT_MIN_LAMPORTS.saturating_add(SOLANA_BASE_TX_FEE_LAMPORTS) {
            return Ok(true);
        }
        let mut per_sender: HashMap<String, u64> = HashMap::new();
        let sigs = json_rpc_post(
            &self.solana_rpc_urls,
            "getSignaturesForAddress",
            json!([addr, {"limit": 50, "commitment": "finalized"}]),
            12,
        )?;
        if let Some(arr) = sigs.as_array() {
            let mut record_ix = |ix: &Value| {
                if ix.get("program").and_then(|s| s.as_str()) == Some("system")
                    && ix.pointer("/parsed/type").and_then(|s| s.as_str()) == Some("transfer")
                    && ix.pointer("/parsed/info/destination").and_then(|s| s.as_str()) == Some(addr.as_str())
                {
                    if let (Some(src), Some(amt)) = (
                        ix.pointer("/parsed/info/source").and_then(|s| s.as_str()),
                        ix.pointer("/parsed/info/lamports").and_then(|v| v.as_u64()),
                    ) {
                        if amt > 0 {
                            *per_sender.entry(src.to_string()).or_insert(0) += amt;
                        }
                    }
                }
            };
            for item in arr {
                if !item.get("err").is_none_or(Value::is_null) {
                    continue;
                }
                let Some(sig) = item.get("signature").and_then(|s| s.as_str()) else { continue };
                // Fail closed on RPC error instead of skipping and stranding funds (fixes red-team C-1!)
                let tx = json_rpc_post(
                    &self.solana_rpc_urls,
                    "getTransaction",
                    json!([sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "finalized"}]),
                    12,
                )?;
                if let Some(ixs) = tx.pointer("/transaction/message/instructions").and_then(|v| v.as_array()) {
                    for ix in ixs {
                        record_ix(ix);
                    }
                }
                if let Some(inners) = tx.pointer("/meta/innerInstructions").and_then(|v| v.as_array()) {
                    for grp in inners {
                        if let Some(ixs) = grp.get("instructions").and_then(|v| v.as_array()) {
                            for ix in ixs {
                                record_ix(ix);
                            }
                        }
                    }
                }
            }
        }
        // Fail closed if no depositor origin resolved — NEVER expire with live >= rent+fee balance!
        let (origin_addr, _) = per_sender
            .into_iter()
            .max_by_key(|(_, amt)| *amt)
            .ok_or("submin_origin_not_found")?;
        let bh = self.latest_sol_blockhash()?;
        let (raw, _) = build_signed_sol_origin_refund_tx(&key, &bh, bal, &origin_addr)?;
        let _ = self.send_and_confirm_sol_tx_classified(&raw, 0)?;
        Ok(true)
    }

    fn get_spl_balance_zats(&self, owner: &[u8; 32], mint: &[u8; 32]) -> Result<u64, &'static str> {
        let ata = derive_spl_ata(owner, mint)?;
        let ata_b58 = bs58::encode(ata).into_string();
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "getTokenAccountBalance",
            json!([ata_b58, {"commitment": "confirmed"}]),
            10,
        )?;
        res.pointer("/value/amount")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or("spl_bal_parse_err")
    }

    /// Verifies that the immutable `neat-fee-router` SBF program (`FJnLdB...QewR`) ALREADY collected
    /// the full `0.25%` Treasury + `0.25%` Burn fee for `deposit_lamports` on `ingress_addr`
    /// (closes Claude P0-1 spoof bypass AND Codex RPC-error ambiguity!).
    fn has_confirmed_full_sbf_fee(&self, ingress_addr: &str, deposit_lamports: u64) -> Result<bool, &'static str> {
        // Match `build_signed_sol_fee_split_tx` which passes `deposit_lamports - 5_000` to neat-fee-router (fixes ZEC-P2-3!)
        let fee_base = deposit_lamports.saturating_sub(SOLANA_BASE_TX_FEE_LAMPORTS);
        let min_treasury = ((fee_base as u128 * 25) / 10_000u128) as i64;
        let min_burn = ((fee_base as u128 * 25) / 10_000u128) as i64;
        let mut total_treasury: i64 = 0;
        let mut total_burn: i64 = 0;
        let mut before_sig: Option<String> = None;
        // Paginate up to 5 pages (80 sigs) so 16 dust txs cannot hide SBF fee payment (fixes P0-3!).
        for _page in 0..5 {
            if total_treasury >= min_treasury && total_burn >= min_burn {
                return Ok(true);
            }
            let mut opts = json!({"limit": 16, "commitment": "confirmed"});
            if let Some(ref b) = before_sig {
                opts["before"] = json!(b);
            }
            let sigs = json_rpc_post(
                &self.solana_rpc_urls,
                "getSignaturesForAddress",
                json!([ingress_addr, opts]),
                10,
            )?;
            let arr = sigs.as_array().ok_or("sol_fee_sigs_not_array")?;
            if arr.is_empty() {
                break;
            }
            before_sig = arr.last().and_then(|e| e.get("signature")).and_then(|s| s.as_str()).map(ToString::to_string);
            for item in arr {
                if !item.get("err").is_none_or(Value::is_null) {
                    continue;
                }
                let Some(sig) = item.get("signature").and_then(|s| s.as_str()) else { continue };
                let tx = json_rpc_post(
                    &self.solana_rpc_urls,
                    "getTransaction",
                    json!([sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "confirmed"}]),
                    10,
                )?;
                let Some(keys) = tx.pointer("/transaction/message/accountKeys").and_then(|v| v.as_array()) else {
                    continue;
                };
                let key_strs: Vec<&str> = keys
                    .iter()
                    .filter_map(|k| k.get("pubkey").and_then(|s| s.as_str()))
                    .collect();
                if !key_strs.contains(&NEAT_FEE_ROUTER_PROGRAM_ID)
                    && !key_strs.contains(&PREV_NEAT_FEE_ROUTER_PROGRAM_ID)
                {
                    continue;
                }
                let (Some(pre), Some(post)) = (
                    tx.pointer("/meta/preBalances").and_then(|v| v.as_array()),
                    tx.pointer("/meta/postBalances").and_then(|v| v.as_array()),
                ) else {
                    continue;
                };
                if let Some(ti) = key_strs.iter().position(|&k| k == crate::sol_splitter::NEAT_TREASURY_SOL_ADDR) {
                    if let (Some(a), Some(b)) = (pre.get(ti).and_then(|v| v.as_i64()), post.get(ti).and_then(|v| v.as_i64())) {
                        if b > a {
                            total_treasury = total_treasury.saturating_add(b - a);
                        }
                    }
                }
                if let Some(bi) = key_strs.iter().position(|&k| k == crate::sol_splitter::NEAT_BURN_COLLECTOR_SOL_ADDR) {
                    if let (Some(a), Some(b)) = (pre.get(bi).and_then(|v| v.as_i64()), post.get(bi).and_then(|v| v.as_i64())) {
                        if b > a {
                            total_burn = total_burn.saturating_add(b - a);
                        }
                    }
                }
            }
            if arr.len() < 16 {
                break;
            }
        }
        Ok(total_treasury >= min_treasury && total_burn >= min_burn)
    }

    pub fn get_sol_balance_for_job(&self, job_id: &[u8; 32]) -> Result<u64, &'static str> {
        let key = self.ingress_sol_seed.derive_job_key(job_id)?;
        self.get_sol_balance(&key.address_base58())
    }

    fn get_sol_balance(&self, addr: &str) -> Result<u64, &'static str> {
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "getBalance",
            json!([addr, {"commitment": "confirmed"}]),
            10,
        )?;
        res.get("value").and_then(|v| v.as_u64()).ok_or("sol_bal_err")
    }

    fn jupiter_quote(&self, input_mint: &str, output_mint: &str, amount: u64, slippage_bps: u64) -> Result<Value, &'static str> {
        let url = format!(
            "{}/swap/v1/quote?inputMint={}&outputMint={}&amount={}&slippageBps={}",
            self.jupiter_api_base.trim_end_matches('/'),
            input_mint,
            output_mint,
            amount,
            slippage_bps
        );
        http_agent(15)
            .get(&url)
            .call()
            .map_err(|_| "jup_quote_http_err")?
            .into_json::<Value>()
            .map_err(|_| "jup_quote_json_err")
    }

    fn jupiter_execute_swap(&self, quote: &Value, signer: &SigningKey) -> Result<String, &'static str> {
        let user_pk = bs58::encode(signer.verifying_key().to_bytes()).into_string();
        let resp = http_agent(20)
            .post(&format!("{}/swap/v1/swap", self.jupiter_api_base.trim_end_matches('/')))
            .set("Content-Type", "application/json")
            .send_json(json!({
                "quoteResponse": quote,
                "userPublicKey": user_pk,
                "wrapAndUnwrapSol": true,
                "dynamicComputeUnitLimit": true,
                "prioritizationFeeLamports": {
                    "priorityLevelWithMaxLamports": {
                        "maxLamports": 1_000_000,
                        "priorityLevel": "medium"
                    }
                },
            }))
            .map_err(|_| "jup_swap_http_err")?
            .into_json::<Value>()
            .map_err(|_| "jup_swap_json_err")?;
        let b64 = resp.get("swapTransaction").and_then(|s| s.as_str()).ok_or("jup_swap_tx_missing")?;
        let raw = base64::engine::general_purpose::STANDARD.decode(b64).map_err(|_| "jup_swap_b64_err")?;
        let signed = sign_single_signer_jupiter_vtx(&raw, signer)?;
        // Pre-simulate signed Jupiter vtx before broadcasting (defense-in-depth against malformed/draining blobs)
        let sim_b64 = base64::engine::general_purpose::STANDARD.encode(&signed);
        let sim = json_rpc_post(
            &self.solana_rpc_urls,
            "simulateTransaction",
            json!([sim_b64, {"encoding": "base64", "sigVerify": true, "commitment": "confirmed"}]),
            12,
        )?;
        if sim.pointer("/value/err").is_some_and(|e| !e.is_null()) {
            return Err("jup_swap_simulation_failed");
        }
        self.send_and_confirm_sol_tx(&signed)
    }

    fn run_zingo_cmd_with_env(
        &self,
        wallet_dir: &Path,
        waitsync: bool,
        args: &[&str],
        stdin_data: Option<&str>,
        extra_env: Option<(&str, &str)>,
        single_attempt_no_replay: bool,
    ) -> Result<String, &'static str> {
        fs::create_dir_all(wallet_dir).map_err(|_| "zingo_dir_err")?;
        // Randomize Zcash lightwalletd server order per invocation so we don't always pin index 0!
        let mut servers = self.zcash_indexer_urls.clone();
        for i in (1..servers.len()).rev() {
            let mut r = [0u8; 8];
            OsRng.fill_bytes(&mut r);
            let j = (u64::from_le_bytes(r) as usize) % (i + 1);
            servers.swap(i, j);
        }
        if single_attempt_no_replay && servers.len() > 1 {
            // NEVER replay a spend/quicksend stdin script across fallback servers (closes Claude P0-5 double-send!)
            servers.truncate(1);
        }
        let mut last_err = "zingo_all_indexers_failed";
        for srv in &servers {
            let mut cmd = Command::new(&self.zingo_cli_bin);
            cmd.arg("--data-dir")
                .arg(wallet_dir)
                .arg("--server")
                .arg(srv)
                .arg("--chain")
                .arg("mainnet");
            if let Some((k, v)) = extra_env {
                cmd.env(k, v);
            }
            if waitsync {
                cmd.arg("--waitsync");
            } else {
                cmd.arg("--nosync");
            }
            for a in args {
                cmd.arg(a);
            }
            if stdin_data.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let Ok(mut child) = cmd.spawn() else {
                last_err = "zingo_spawn_err";
                continue;
            };
            if let Some(inp) = stdin_data {
                if let Some(mut st) = child.stdin.take() {
                    let _ = st.write_all(inp.as_bytes());
                }
            }
            // Drain stdout & stderr concurrently on background reader threads BEFORE waiting so
            // >64 KiB `zingolib-cli` output can NEVER kernel-pipe-deadlock (fixes Codex & Claude P2-2!).
            const MAX_PIPE_BYTES: u64 = 4 * 1024 * 1024;
            let stdout_handle = child.stdout.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let _ = pipe.by_ref().take(MAX_PIPE_BYTES).read_to_end(&mut buf);
                    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
                    buf
                })
            });
            let stderr_handle = child.stderr.take().map(|mut pipe| {
                std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let _ = pipe.by_ref().take(MAX_PIPE_BYTES).read_to_end(&mut buf);
                    let _ = std::io::copy(&mut pipe, &mut std::io::sink());
                    buf
                })
            });

            // Enforce hard 120s timeout so a hung gRPC indexer can NEVER freeze the supervisor thread (P1-4!)
            let deadline = Instant::now() + Duration::from_secs(ZINGO_CMD_TIMEOUT_SECS);
            let status = loop {
                match child.try_wait() {
                    Ok(Some(st)) => break Some(st),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            last_err = "zingo_timeout";
                            break None;
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        last_err = "zingo_wait_err";
                        break None;
                    }
                }
            };
            let stdout_buf = stdout_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            let _stderr_buf = stderr_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            let Some(st) = status else { continue };
            if st.success() {
                return Ok(String::from_utf8_lossy(&stdout_buf).to_string());
            }
            last_err = "zingo_nonzero_exit";
        }
        Err(last_err)
    }

    fn run_zingo_cmd(&self, wallet_dir: &Path, waitsync: bool, args: &[&str], stdin_data: Option<&str>) -> Result<String, &'static str> {
        self.run_zingo_cmd_with_env(wallet_dir, waitsync, args, stdin_data, None, false)
    }

    fn run_zingo_broadcast_once(&self, wallet_dir: &Path, stdin_data: &str) -> Result<String, &'static str> {
        self.run_zingo_cmd_with_env(wallet_dir, false, &[], Some(stdin_data), None, true)
    }
}

fn extract_json_block(stdout: &str) -> Option<Value> {
    // Stream-parse JSON objects/arrays from zingolib-cli stdout (survives trailing quit/status JSON; fixes ZEC-P2-2!).
    let mut first_valid: Option<Value> = None;
    for (idx, ch) in stdout.char_indices() {
        if ch == '{' || ch == '[' {
            let slice = &stdout[idx..];
            let mut stream = serde_json::Deserializer::from_str(slice).into_iter::<Value>();
            if let Some(Ok(v)) = stream.next() {
                if v.get("txids").is_some() {
                    return Some(v);
                }
                if first_valid.is_none() {
                    first_valid = Some(v);
                }
            }
        }
    }
    first_valid
}

/// Parses BOTH `zingolib-cli value_transfers` Display text blocks (`{ txid: ... status: ... recipient_address: ... }`)
/// AND JSON arrays, returning the first non-expired 64-hex `txid` sent to `target_addr`.
pub fn find_zingo_outgoing_txid_to_addr(stdout: &str, target_addr: &str) -> Option<String> {
    // 1. Primary path: `zingolib-cli value_transfers` Display format (`ValueTransfer::fmt`)
    for block in stdout.split('{').skip(1) {
        let body = block.split('}').next().unwrap_or(block);
        let mut txid: Option<String> = None;
        let mut status: Option<String> = None;
        let mut kind: Option<String> = None;
        let mut recipient: Option<String> = None;
        for raw_line in body.lines() {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("txid:") {
                let candidate = rest.trim().trim_matches('"').trim_end_matches(',');
                if candidate.len() == 64 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                    txid = Some(candidate.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("status:") {
                status = Some(rest.trim().trim_matches('"').trim_end_matches(',').to_ascii_lowercase());
            } else if let Some(rest) = line.strip_prefix("kind:") {
                kind = Some(rest.trim().trim_matches('"').trim_end_matches(',').to_ascii_lowercase());
            } else if let Some(rest) = line.strip_prefix("recipient_address:") {
                recipient = Some(rest.trim().trim_matches('"').trim_end_matches(',').to_string());
            }
        }
        if let Some(ref k) = kind {
            if !k.contains("sent") {
                continue;
            }
        }
        if let Some(ref st) = status {
            if st.contains("expired")
                || st.contains("failed")
                || st.contains("rejected")
                || st.contains("calculated")
            {
                continue;
            }
        }
        if recipient.as_deref() == Some(target_addr) {
            if let Some(id) = txid {
                return Some(id);
            }
        }
    }

    // 2. Fallback path: JSON output (if future zingolib emits JSON)
    let v = extract_json_block(stdout)?;
    let arr = v
        .get("value_transfers")
        .and_then(|x| x.as_array())
        .or_else(|| v.as_array())?;
    for item in arr {
        if let Some(st) = item.get("status").and_then(|s| s.as_str()) {
            let st_low = st.to_ascii_lowercase();
            if st_low.contains("expired") || st_low.contains("failed") || st_low.contains("rejected") {
                continue;
            }
        }
        let addr_match = item
            .get("recipient_address")
            .and_then(|s| s.as_str())
            .is_some_and(|a| a == target_addr);
        if addr_match {
            if let Some(txid) = item.get("txid").and_then(|s| s.as_str()) {
                if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(txid.to_string());
                }
            }
        }
    }
    None
}

fn parse_zingo_balance_line(stdout: &str, key: &str) -> u64 {
    for line in stdout.lines() {
        if let Some(rest) = line.trim().strip_prefix(key) {
            let cleaned: String = rest
                .trim_start_matches(':')
                .trim()
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect();
            if let Ok(v) = cleaned.parse::<u64>() {
                return v;
            }
        }
    }
    0
}

fn iso8601_utc_plus_secs(offset_secs: u64) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_798_600_000)
        + offset_secs;
    // Civil date conversion (Howard Hinnant algorithm)
    let days = (ts / 86_400) as i64;
    let rem = ts % 86_400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.000Z")
}

impl ZecExecutionPort for LiveZecExecutionDriver {
    fn inspect_solana_deposit(&mut self, job_id: &[u8; 32]) -> Result<Option<SolanaIngressDeposit>, &'static str> {
        let key = self.ingress_sol_seed.derive_job_key(job_id)?;
        let addr = key.address_base58();
        let bal = self.get_sol_balance(&addr)?;
        if bal < ZEC_MIN_DEPOSIT_LAMPORTS {
            return Ok(None);
        }
        // Paginate finalized signatures up to 10 pages (200 sigs) so 20x 1-lamport dust txs can NEVER
        // evict the victim's real deposit (fixes P0-3!).
        let mut per_sender: HashMap<String, u64> = HashMap::new();
        let mut before_sig: Option<String> = None;
        for _page in 0..10 {
            if per_sender.values().any(|&amt| amt >= bal / 2 && amt >= ZEC_MIN_DEPOSIT_LAMPORTS) {
                break;
            }
            let mut opts = json!({"limit": 20, "commitment": "finalized"});
            if let Some(ref b) = before_sig {
                opts["before"] = json!(b);
            }
            let sigs = json_rpc_post(
                &self.solana_rpc_urls,
                "getSignaturesForAddress",
                json!([addr, opts]),
                12,
            )?;
            let Some(arr) = sigs.as_array() else {
                break;
            };
            if arr.is_empty() {
                break;
            }
            before_sig = arr.last().and_then(|e| e.get("signature")).and_then(|s| s.as_str()).map(ToString::to_string);
            let mut record_ix = |ix: &Value| {
                if ix.get("program").and_then(|s| s.as_str()) == Some("system")
                    && ix.pointer("/parsed/type").and_then(|s| s.as_str()) == Some("transfer")
                    && ix.pointer("/parsed/info/destination").and_then(|s| s.as_str()) == Some(addr.as_str())
                {
                    if let (Some(src), Some(amt)) = (
                        ix.pointer("/parsed/info/source").and_then(|s| s.as_str()),
                        ix.pointer("/parsed/info/lamports").and_then(|v| v.as_u64()),
                    ) {
                        if amt > 0 {
                            *per_sender.entry(src.to_string()).or_insert(0) += amt;
                        }
                    }
                }
            };
            for item in arr {
                if !item.get("err").is_none_or(Value::is_null) {
                    continue;
                }
                let Some(sig) = item.get("signature").and_then(|s| s.as_str()) else {
                    continue;
                };
                if let Ok(tx) = json_rpc_post(
                    &self.solana_rpc_urls,
                    "getTransaction",
                    json!([sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "finalized"}]),
                    12,
                ) {
                    if let Some(ixs) = tx.pointer("/transaction/message/instructions").and_then(|v| v.as_array()) {
                        for ix in ixs {
                            record_ix(ix);
                        }
                    }
                    if let Some(inners) = tx.pointer("/meta/innerInstructions").and_then(|v| v.as_array()) {
                        for grp in inners {
                            if let Some(ixs) = grp.get("instructions").and_then(|v| v.as_array()) {
                                for ix in ixs {
                                    record_ix(ix);
                                }
                            }
                        }
                    }
                }
            }
            if arr.len() < 20 {
                break;
            }
        }
        // Strictly ignore sub-threshold dust senders (< ZEC_MIN_DEPOSIT_LAMPORTS) so a 1-lamport
        // OFAC/GoPlus dust attack can NEVER hijack a victim's deposit refund!
        let Some((origin_addr, sender_lamports)) = per_sender
            .into_iter()
            .filter(|(_, amt)| *amt >= ZEC_MIN_DEPOSIT_LAMPORTS)
            .max_by_key(|(_, amt)| *amt)
        else {
            return Ok(None);
        };
        // Fail-closed Solana OFAC SDN + GoPlus compliance screening strictly on the real depositor!
        let compliance_passed = screen_solana_origin_clean(&origin_addr)?;
        // Never attribute/refund more lamports than this depositor actually sent!
        let attributed_lamports = sender_lamports.min(bal);
        Ok(Some(SolanaIngressDeposit {
            lamports: attributed_lamports,
            origin_solana_addr: origin_addr,
            compliance_passed,
        }))
    }

    fn refund_solana_to_origin(&mut self, job_id: &[u8; 32], origin: &str, _lamports: u64) -> Result<String, &'static str> {
        let key: JobSolIngressKey = self.ingress_sol_seed.derive_job_key(job_id)?;
        let ingress_addr = key.address_base58();
        let ingress_sk = key.signing_key();
        let ingress_pk = key.pubkey_bytes;

        // 1. Recover any 1Click-refunded Omni-ZEC SPL sitting in ingress ATA (fixes ZEC-P0-2!).
        //    Try Jupiter `Omni-ZEC SPL -> SOL` first; fall back to direct SPL transfer to `origin`,
        //    then close the empty ATA to reclaim rent back to `ingress_addr`.
        if let Ok(mint_pk) = decode_sol_pubkey_32(OMNI_ZEC_SOL_MINT) {
            let spl_zats = self.get_spl_balance_zats(&ingress_pk, &mint_pk).unwrap_or(0);
            if spl_zats > 0 {
                let swapped = self
                    .jupiter_quote(OMNI_ZEC_SOL_MINT, WSOL_MINT, spl_zats, 250)
                    .and_then(|q| self.jupiter_execute_swap(&q, &ingress_sk))
                    .is_ok();
                if !swapped {
                    if let Ok(origin_pk) = decode_sol_pubkey_32(origin) {
                        if let Ok(bh_spl) = self.latest_sol_blockhash() {
                            if let Ok(xfer_tx) = build_spl_create_ata_and_transfer_checked_tx(
                                &ingress_sk,
                                &origin_pk,
                                &mint_pk,
                                spl_zats,
                                8,
                                &bh_spl,
                            ) {
                                let _ = self.send_and_confirm_sol_tx(&xfer_tx);
                            }
                        }
                    }
                }
                if self.get_spl_balance_zats(&ingress_pk, &mint_pk).unwrap_or(1) == 0 {
                    if let Ok(bh_cl) = self.latest_sol_blockhash() {
                        if let Ok(close_tx) = build_spl_close_ata_tx(&ingress_sk, &mint_pk, &ingress_pk, &bh_cl) {
                            let _ = self.send_and_confirm_sol_tx(&close_tx);
                        }
                    }
                }
            }
        }

        // 2. Fail-closed on live SOL balance and drain EXACT `live_bal` (NEVER `.max(deposit_lamports)`,
        //    which caused 100% InsufficientFunds stranding on every 1Click refund — fixes ZEC-P0-2!).
        let live_bal = self.get_sol_balance(&ingress_addr)?;
        if live_bal <= SOLANA_BASE_TX_FEE_LAMPORTS {
            return Err("refund_balance_below_tx_fee");
        }
        let bh = self.latest_sol_blockhash()?;
        let (raw, _) = build_signed_sol_origin_refund_tx(&key, &bh, live_bal, origin)?;
        self.send_and_confirm_sol_tx(&raw)
    }

    fn ensure_per_job_ironwood_wallet(
        &mut self,
        job_id: &[u8; 32],
        job_created_at: u64,
    ) -> Result<(String, u64, String), &'static str> {
        let wdir = self.derive_job_wallet_dir(job_id);
        let det_mnemonic = derive_deterministic_job_zec_mnemonic(&self.zec_master_seed, job_id)?;
        let wallet_dat = wdir.join("zingo-wallet.dat");
        // If wallet does not exist yet, initialize deterministically via ZINGO_SEED env var (never argv!).
        // Compute birthday from `job_created_at` (NU7 25s blocks + 120-block safety margin) so replica
        // failover after 30+ min NEVER sets birthday after the ingress ZEC tx (fixes P0-5!).
        let addr_out = if !wallet_dat.exists() {
            let now_s = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(job_created_at);
            let age_secs = now_s.saturating_sub(job_created_at);
            let lookback_blocks = (age_secs / 25).saturating_add(120).min(10_000);
            let tip_bday = self
                .run_zingo_cmd(&wdir, false, &["info"], None)
                .ok()
                .and_then(|s| extract_json_block(&s))
                .and_then(|v| v.get("latest_block_height").and_then(|n| n.as_u64()))
                .map(|h| h.saturating_sub(lookback_blocks))
                .unwrap_or(3_731_400);
            let bday_s = tip_bday.to_string();
            let _ = fs::remove_dir_all(&wdir);
            self.run_zingo_cmd_with_env(
                &wdir,
                true,
                &["--birthday", &bday_s, "addresses"],
                None,
                Some(("ZINGO_SEED", det_mnemonic.as_str())),
                false,
            )?
        } else {
            self.run_zingo_cmd(&wdir, false, &["addresses"], None)?
        };
        let addrs_v = extract_json_block(&addr_out).ok_or("zingo_addresses_parse_err")?;
        let u1 = addrs_v
            .as_array()
            .and_then(|a| a.first())
            .and_then(|e| e.get("encoded_address"))
            .and_then(|s| s.as_str())
            .ok_or("zingo_u1_missing")?
            .to_string();
        validate_shielded_ironwood_u1(&u1)?;

        let rec_out = self.run_zingo_cmd(&wdir, false, &["recovery_info"], None)?;
        let (parsed_seed, bday) = parse_zingo_recovery_info(&rec_out);
        let final_seed = if !parsed_seed.is_empty() {
            parsed_seed
        } else {
            det_mnemonic.to_string()
        };
        Ok((final_seed, bday, u1))
    }

    fn derive_diversified_refund_u1(
        &mut self,
        job_id: &[u8; 32],
        _leg_index: u8,
        ingress_u1_addr: &str,
    ) -> Result<String, &'static str> {
        // Generate a fresh, cryptographically unlinkable diversified Ironwood-only `u1` address
        // inside the same per-job wallet (`new_address o`), closing P0-1 1Click `recipient == refundTo`!
        let wdir = self.derive_job_wallet_dir(job_id);
        let out = self.run_zingo_cmd(&wdir, false, &["new_address", "o"], None)?;
        let v = extract_json_block(&out).ok_or("zingo_new_addr_parse_err")?;
        let u1 = v
            .get("encoded_address")
            .and_then(|s| s.as_str())
            .ok_or("zingo_new_addr_missing")?
            .to_string();
        validate_shielded_ironwood_u1(&u1)?;
        if u1 == ingress_u1_addr {
            return Err("zingo_diversified_addr_collision");
        }
        Ok(u1)
    }

    fn execute_sol_ingress_to_ironwood(
        &mut self,
        job_id: &[u8; 32],
        deposit_lamports: u64,
        target_u1_addr: &str,
        min_zec_out_zats: u64,
    ) -> Result<(String, ZecIngressRail, String), &'static str> {
        validate_shielded_ironwood_u1(target_u1_addr)?;
        let ingress_key = self.ingress_sol_seed.derive_job_key(job_id)?;
        let ingress_sk = ingress_key.signing_key();
        let ingress_pk = ingress_sk.verifying_key().to_bytes();
        let ingress_addr = ingress_key.address_base58();

        // Full reserve: 0.008 SOL covers BOTH ATAs (2x 2.04M) + rent floor (0.89M) + capped Jupiter
        // priority fee (<=1M) + SPL transfer so post-Jupiter ATA creation NEVER fails (fixes P0-2!).
        let fee_split_reserve = 8_000_000u64;
        if deposit_lamports <= fee_split_reserve + 50_000_000 {
            return Err("sol_deposit_below_bridge_floor");
        }
        // CSPRNG 5..18s per-worker jitter (preserves solo-user WAL->Solana jitter while Phase B runs
        // 8-way parallel shuffled bursts in ~45-90s — closes Claude P2-5!).
        let mut jr = [0u8; 4];
        OsRng.fill_bytes(&mut jr);
        let jitter_secs = 5 + (u32::from_le_bytes(jr) as u64 % 14);
        std::thread::sleep(Duration::from_secs(jitter_secs));

        let fee_already_paid = self.has_confirmed_full_sbf_fee(&ingress_addr, deposit_lamports)?;
        let cur_sol_bal = self.get_sol_balance(&ingress_addr)?;
        let mint_pk_pre = decode_sol_pubkey_32(OMNI_ZEC_SOL_MINT)?;
        let existing_zats_pre = self.get_spl_balance_zats(&ingress_pk, &mint_pk_pre).unwrap_or(0);
        // Crash/timeout recovery (fixes ZEC-P1-5!): if SBF fee was paid AND ingress SOL + Omni-ZEC were
        // already sent to 1Click before `WalletCheckpointed -> IngressDispatched` persisted, check if
        // ZEC already landed inside this job's Ironwood wallet and advance cleanly instead of wedging!
        if fee_already_paid && cur_sol_bal < ZEC_MIN_DEPOSIT_LAMPORTS && existing_zats_pre < 100_000 {
            if let Ok((confirmed_zats, _, _)) = self.sync_per_job_ironwood_balance(job_id) {
                if confirmed_zats > 0 {
                    return Ok((
                        "recovered_in_ironwood".to_string(),
                        ZecIngressRail::HybridJupiterOmni,
                        "recovered_in_ironwood".to_string(),
                    ));
                }
            }
        }
        // Check post-Jupiter Omni-ZEC balance BEFORE computing swap_budget so crash-recovery ALWAYS
        // enters HybridJupiterOmni instead of falling through to DirectOneClickRfq (fixes P0-2!).
        let force_hybrid_recovery =
            fee_already_paid && existing_zats_pre >= 100_000 && cur_sol_bal < deposit_lamports / 2;
        let effective_gross = cur_sol_bal.max(deposit_lamports);
        let fee_50bps = (effective_gross * NEAT_TOTAL_FEE_BPS) / 10_000;
        let swap_budget = if fee_already_paid {
            cur_sol_bal.saturating_sub(fee_split_reserve)
        } else {
            effective_gross
                .saturating_sub(fee_50bps)
                .saturating_sub(SOLANA_BASE_TX_FEE_LAMPORTS)
                .saturating_sub(fee_split_reserve)
        };
        let rail = if force_hybrid_recovery {
            ZecIngressRail::HybridJupiterOmni
        } else {
            let quote_res = self.jupiter_quote(WSOL_MINT, OMNI_ZEC_SOL_MINT, swap_budget, 100);
            let jup_impact_bps = quote_res.as_ref().ok().and_then(|q| {
                q.get("priceImpactPct")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<f64>().ok())
                    .map(|pct| (pct.abs() * 10_000.0).round() as u64)
            });
            select_ingress_rail(jup_impact_bps)
        };

        let deadline = iso8601_utc_plus_secs(7200);
        match rail {
            ZecIngressRail::DirectOneClickRfq => {
                // Drain exact live `cur_sol_bal` so 1-lamport dust can NEVER cause InsufficientFundsForRent (fixes P0-3!).
                let drain_sol = cur_sol_bal;
                let drain_fee_50bps = (drain_sol * NEAT_TOTAL_FEE_BPS) / 10_000;
                let net_sol = if fee_already_paid {
                    drain_sol.saturating_sub(SOLANA_BASE_TX_FEE_LAMPORTS)
                } else {
                    drain_sol
                        .saturating_sub(drain_fee_50bps)
                        .saturating_sub(SOLANA_BASE_TX_FEE_LAMPORTS)
                };
                let q_resp = http_agent(20)
                    .post(&format!("{}/v0/quote", self.oneclick_api_base.trim_end_matches('/')))
                    .set("Content-Type", "application/json")
                    .send_json(json!({
                        "dry": false,
                        "swapType": "FLEX_INPUT",
                        "slippageTolerance": 100,
                        "originAsset": ONE_CLICK_SOL_ASSET,
                        "depositType": "ORIGIN_CHAIN",
                        "destinationAsset": ONE_CLICK_NATIVE_ZEC_ASSET,
                        "amount": net_sol.to_string(),
                        "refundTo": ingress_addr,
                        "refundType": "ORIGIN_CHAIN",
                        "recipient": target_u1_addr,
                        "recipientType": "DESTINATION_CHAIN",
                        "deadline": deadline,
                    }))
                    .map_err(|_| "oneclick_direct_in_err")?
                    .into_json::<Value>()
                    .map_err(|_| "oneclick_direct_in_json")?;
                let dep_addr = q_resp.pointer("/quote/depositAddress").and_then(|s| s.as_str()).ok_or("oneclick_dep_missing")?.to_string();
                let est_out = q_resp.pointer("/quote/amountOut").and_then(|s| s.as_str()).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                if min_zec_out_zats > 0 && est_out < min_zec_out_zats {
                    return Err("slippage_floor_exceeded");
                }
                let bh = self.latest_sol_blockhash()?;
                let raw_tx = if fee_already_paid {
                    crate::sol_splitter::build_signed_sol_clean_payout_tx(&ingress_key, &bh, drain_sol, &dep_addr)?.0
                } else {
                    build_signed_sol_fee_split_tx(&ingress_key, &bh, drain_sol, &dep_addr)?.0
                };
                let sig = self.send_and_confirm_sol_tx(&raw_tx)?;
                let _ = http_agent(10)
                    .post(&format!("{}/v0/deposit/submit", self.oneclick_api_base.trim_end_matches('/')))
                    .set("Content-Type", "application/json")
                    .send_json(json!({ "txHash": sig, "depositAddress": dep_addr }));
                Ok((sig, rail, dep_addr))
            }
            ZecIngressRail::HybridJupiterOmni => {
                let mint_pk = decode_sol_pubkey_32(OMNI_ZEC_SOL_MINT)?;
                // Crash-recovery idempotency (hardened against Claude P0-2 Omni-ZEC fee-bypass & $1 griefing!):
                // ONLY skip fee-split + Jupiter if the FULL 0.50% SBF fee was already paid on-chain AND
                // ingress SOL was already spent by our prior Jupiter swap (`cur_sol_bal < deposit_lamports / 2`)!
                let existing_zats = self.get_spl_balance_zats(&ingress_pk, &mint_pk).unwrap_or(0);
                let (fee_sig, exact_zats) = if fee_already_paid && existing_zats >= 100_000 && cur_sol_bal < deposit_lamports / 2 {
                    ("resumed_post_jupiter".to_string(), existing_zats)
                } else {
                    // Enforce user's `min_zec_out_zats` slippage floor BEFORE executing fee-split or Jupiter swap (fixes P0-6!)
                    let quote = self.jupiter_quote(WSOL_MINT, OMNI_ZEC_SOL_MINT, swap_budget, 100)?;
                    let est_zats = quote
                        .get("outAmount")
                        .and_then(|s| s.as_str())
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    if min_zec_out_zats > 0 && est_zats < min_zec_out_zats {
                        return Err("slippage_floor_exceeded");
                    }
                    // Step 1: Invoke immutable on-chain SBF `neat-fee-router` (0.25% Treasury + 0.25% Burn)
                    //         strictly once (idempotent on retry & when user already deposited via SBF!).
                    let fsig = if fee_already_paid {
                        "sbf_fee_already_paid".to_string()
                    } else {
                        let bh0 = self.latest_sol_blockhash()?;
                        let (fee_tx, _) = build_signed_sol_fee_only_tx(&ingress_key, &bh0, deposit_lamports)?;
                        self.send_and_confirm_sol_tx(&fee_tx)?
                    };
                    let _jup_sig = self.jupiter_execute_swap(&quote, &ingress_sk)?;
                    let z = self.get_spl_balance_zats(&ingress_pk, &mint_pk)?;
                    (fsig, z)
                };
                if exact_zats < 100_000 {
                    return Err("omni_zec_balance_too_low");
                }

                // Step 2: 1Click 1:1 Omni Bridge (Omni-ZEC SPL -> Native ZEC(u1 Ironwood), 0.0 bps spread!)
                let q_resp = http_agent(20)
                    .post(&format!("{}/v0/quote", self.oneclick_api_base.trim_end_matches('/')))
                    .set("Content-Type", "application/json")
                    .send_json(json!({
                        "dry": false,
                        "swapType": "FLEX_INPUT",
                        "slippageTolerance": 50,
                        "originAsset": ONE_CLICK_OMNI_ZEC_SPL_ASSET,
                        "depositType": "ORIGIN_CHAIN",
                        "destinationAsset": ONE_CLICK_NATIVE_ZEC_ASSET,
                        "amount": exact_zats.to_string(),
                        "refundTo": ingress_addr,
                        "refundType": "ORIGIN_CHAIN",
                        "recipient": target_u1_addr,
                        "recipientType": "DESTINATION_CHAIN",
                        "deadline": deadline,
                    }))
                    .map_err(|_| "oneclick_omni_in_err")?
                    .into_json::<Value>()
                    .map_err(|_| "oneclick_omni_in_json")?;
                let dep_addr = q_resp.pointer("/quote/depositAddress").and_then(|s| s.as_str()).ok_or("oneclick_dep_missing")?.to_string();
                let dep_pk = decode_sol_pubkey_32(&dep_addr)?;
                let bh1 = self.latest_sol_blockhash()?;
                let xfer_tx = build_spl_create_ata_and_transfer_checked_tx(&ingress_sk, &dep_pk, &mint_pk, exact_zats, 8, &bh1)?;
                let xfer_sig = self.send_and_confirm_sol_tx(&xfer_tx)?;
                let _ = http_agent(10)
                    .post(&format!("{}/v0/deposit/submit", self.oneclick_api_base.trim_end_matches('/')))
                    .set("Content-Type", "application/json")
                    .send_json(json!({ "txHash": xfer_sig, "depositAddress": dep_addr }));
                // Keep ingress Omni-ZEC ATA open until 1Click confirms SUCCESS so a 1Click refund
                // can never bounce to a closed ATA (fixes P0-4!).
                Ok((fee_sig, rail, dep_addr))
            }
        }
    }

    fn check_oneclick_ingress_complete(&mut self, deposit_addr: &str) -> Result<bool, &'static str> {
        if deposit_addr == "recovered_in_ironwood" {
            return Ok(true);
        }
        let url = format!(
            "{}/v0/status?depositAddress={}",
            self.oneclick_api_base.trim_end_matches('/'),
            deposit_addr
        );
        let resp = http_agent(15)
            .get(&url)
            .call()
            .map_err(|_| "oneclick_status_http_err")?
            .into_json::<Value>()
            .map_err(|_| "oneclick_status_json_err")?;
        match resp.get("status").and_then(|s| s.as_str()) {
            Some("SUCCESS") => Ok(true),
            Some("REFUNDED") | Some("FAILED") => Err("oneclick_ingress_failed_or_refunded"),
            _ => Ok(false),
        }
    }

    fn sync_per_job_ironwood_balance(&mut self, job_id: &[u8; 32]) -> Result<(u64, u64, f64), &'static str> {
        let wdir = self.derive_job_wallet_dir(job_id);
        let bal_out = self.run_zingo_cmd(&wdir, true, &["balance"], None)?;
        let confirmed = parse_zingo_balance_line(&bal_out, "confirmed_ironwood_balance");
        let spend_out = self.run_zingo_cmd(&wdir, false, &["spendable_balance"], None)?;
        let spendable = extract_json_block(&spend_out)
            .and_then(|v| v.get("spendable_balance").and_then(|n| n.as_u64()))
            .unwrap_or(0);
        // Live ZEC USD spot via 1Click tokens catalog (fallback 950.0)
        let spot_zec = http_agent(8)
            .get(&format!("{}/v0/tokens", self.oneclick_api_base.trim_end_matches('/')))
            .call()
            .ok()
            .and_then(|r| r.into_json::<Value>().ok())
            .and_then(|v| {
                v.as_array().and_then(|arr| {
                    arr.iter().find_map(|t| {
                        if t.get("assetId").and_then(|s| s.as_str()) == Some(ONE_CLICK_NATIVE_ZEC_ASSET) {
                            t.get("price").and_then(|p| p.as_f64()).filter(|&p| p > 10.0)
                        } else {
                            None
                        }
                    })
                })
            })
            .unwrap_or(950.0f64);
        Ok((confirmed, spendable, spot_zec))
    }

    fn derive_exit_eoa_address(&self, job_id: &[u8; 32], leg_index: u8) -> Result<String, &'static str> {
        let sk = self.derive_exit_signing_key(job_id, leg_index)?;
        Ok(bs58::encode(sk.verifying_key().to_bytes()).into_string())
    }

    fn request_oneclick_egress_leg(
        &mut self,
        amount_zats: u64,
        dest_sol_addr: &str,
        refund_u1_addr: &str,
    ) -> Result<(String, String), &'static str> {
        // Direct 1Click `Native ZEC -> Native SOL` egress straight to `dest_sol_addr`:
        // - ZERO `exit_gas_sponsor_sol` cluster tag & ZERO intermediate EOA fund-stranding surface!
        // - Direct `Orchard -> t1` unshield (NO 2-hop ZIP-320 TEX `fee=2000 / 207 B` Hop-2 fingerprint!).
        // - `refundTo` is a fresh per-leg diversified Ironwood `u1` (`refund_u1_addr != per_job_u1_addr`).
        let deadline = iso8601_utc_plus_secs(7200);
        let q_resp = http_agent(20)
            .post(&format!("{}/v0/quote", self.oneclick_api_base.trim_end_matches('/')))
            .set("Content-Type", "application/json")
            .send_json(json!({
                "dry": false,
                "swapType": "FLEX_INPUT",
                "slippageTolerance": 100,
                "originAsset": ONE_CLICK_NATIVE_ZEC_ASSET,
                "depositType": "ORIGIN_CHAIN",
                "destinationAsset": ONE_CLICK_SOL_ASSET,
                "amount": amount_zats.to_string(),
                "refundTo": refund_u1_addr,
                "refundType": "ORIGIN_CHAIN",
                "recipient": dest_sol_addr,
                "recipientType": "DESTINATION_CHAIN",
                "deadline": deadline,
            }))
            .map_err(|_| "oneclick_out_http_err")?
            .into_json::<Value>()
            .map_err(|_| "oneclick_out_json_err")?;
        let t1 = q_resp
            .pointer("/quote/depositAddress")
            .and_then(|s| s.as_str())
            .ok_or("oneclick_out_t1_missing")?
            .to_string();
        // Validate `t1` syntax via `t1_to_tex1`, then return `t1` directly so `zingolib-cli` sends a
        // single Orchard -> transparent `t1` unshield (eliminating the 207 B / fee=2000 Hop-2 fingerprint!).
        let _ = t1_to_tex1(&t1)?;
        Ok((t1.clone(), t1))
    }

    fn check_oneclick_egress_already_deposited(&mut self, oneclick_out_t1: &str) -> Result<Option<String>, &'static str> {
        let st_url = format!(
            "{}/v0/status?depositAddress={}",
            self.oneclick_api_base.trim_end_matches('/'),
            oneclick_out_t1
        );
        let st_resp = http_agent(15)
            .get(&st_url)
            .call()
            .map_err(|_| "oneclick_pre_broadcast_status_http_err")?
            .into_json::<Value>()
            .map_err(|_| "oneclick_pre_broadcast_status_json_err")?;
        match st_resp.get("status").and_then(|s| s.as_str()) {
            Some("PENDING_DEPOSIT") => Ok(None),
            Some("FAILED") | Some("EXPIRED") => Err("oneclick_egress_quote_expired"),
            Some("KNOWN_DEPOSIT_TX") | Some("PROCESSING") | Some("SUCCESS") | Some("REFUNDED") | Some("INCOMPLETE_DEPOSIT") => {
                let txid = st_resp
                    .pointer("/swapDetails/originChainTxHashes/0/hash")
                    .and_then(|s| s.as_str())
                    .unwrap_or("oneclick_deposit_already_seen")
                    .to_string();
                Ok(Some(txid))
            }
            _ => Err("oneclick_pre_broadcast_unexpected_status"),
        }
    }

    fn broadcast_ironwood_tex_exit(
        &mut self,
        job_id: &[u8; 32],
        tex1_addr: &str,
        amount_zats: u64,
        is_final_drain: bool,
    ) -> Result<(String, String), &'static str> {
        let wdir = self.derive_job_wallet_dir(job_id);
        let safe_tag: String = tex1_addr
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(40)
            .collect();
        let marker_path = wdir.join(format!("broadcast_attempted_{safe_tag}.marker"));
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        // Crash- & timeout-safe double-send guard (closes Claude P1-4 mempool window!):
        // Strictly distinguish `NotFound` from I/O errors when reading the marker. If a marker exists,
        // `value_transfers` MUST succeed (fail-closed!), scan real Display/JSON output for any
        // non-expired outgoing tx to `tex1_addr`, and enforce a 3600s cooldown (exceeding Zcash's
        // 40-block default tx expiry window) before ever allowing a re-broadcast!
        match fs::read_to_string(&marker_path) {
            Ok(raw_ts) => {
                let vt_out = self.run_zingo_cmd(&wdir, true, &["value_transfers"], None)?;
                if let Some(found) = find_zingo_outgoing_txid_to_addr(&vt_out, tex1_addr) {
                    return Ok((found.clone(), found));
                }
                let prev_ts = raw_ts.trim().parse::<u64>().unwrap_or_else(|_| {
                    fs::metadata(&marker_path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(now_unix)
                });
                if now_unix < prev_ts.saturating_add(3_600) {
                    return Err("zingo_broadcast_cooldown_active");
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("zingo_marker_read_err"),
        }

        // Sync BEFORE creating the 60m cooldown marker so a transient lightwalletd sync error
        // NEVER locks the leg for 60 minutes without ever spawning `quicksend` (fixes ZEC-P2-2!).
        let _ = self.run_zingo_cmd(&wdir, true, &["balance"], None)?;

        // Persist fsynced marker AND fsync parent dir fail-closed BEFORE spawning `zingolib-cli quicksend`!
        fs::create_dir_all(&wdir).map_err(|_| "zingo_marker_dir_err")?;
        let mut mf = fs::File::create(&marker_path).map_err(|_| "zingo_marker_create_err")?;
        mf.write_all(now_unix.to_string().as_bytes())
            .map_err(|_| "zingo_marker_write_err")?;
        mf.sync_all().map_err(|_| "zingo_marker_fsync_err")?;
        drop(mf);
        let df = fs::File::open(&wdir).map_err(|_| "zingo_marker_dir_open_err")?;
        df.sync_all().map_err(|_| "zingo_marker_dir_fsync_err")?;

        let script = if is_final_drain {
            format!("send_all_shielded_funds {tex1_addr}\nconfirm\nquit\n")
        } else {
            format!("quicksend {tex1_addr} {amount_zats}\nquit\n")
        };
        let out = self.run_zingo_broadcast_once(&wdir, &script)?;
        // Strictly parse JSON `{"txids": [...]}` rather than scraping arbitrary 64-hex lines (fixes P1-4!)
        let mut txids: Vec<String> = Vec::new();
        if let Some(v) = extract_json_block(&out) {
            if let Some(arr) = v.get("txids").and_then(|t| t.as_array()) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                            txids.push(s.to_string());
                        }
                    }
                }
            }
        }
        if txids.is_empty() {
            return Err("zingo_tex_txids_missing");
        }
        let h1 = txids[0].clone();
        let h2 = txids.last().cloned().unwrap_or_else(|| h1.clone());
        Ok((h1, h2))
    }

    fn settle_solana_exit_leg_if_arrived(
        &mut self,
        job_id: &[u8; 32],
        leg_index: u8,
        oneclick_out_t1: &str,
        dest_sol_addr: &str,
        exit_to_helius_ring: bool,
        now_unix: u64,
        helius_shield_not_before_unix: u64,
        helius_pending_sig: &str,
        helius_pending_since_unix: u64,
        helius_attempt_count: u8,
    ) -> Result<ExitLegSettleOutcome, &'static str> {
        // 0. If a previous Helius deposit tx timed out confirming, poll IT first instead of minting a
        //    competing 2nd tx while its blockhash is still live (fixes P1-1 congestion race!).
        if exit_to_helius_ring && !helius_pending_sig.is_empty() {
            if let Ok(st) = json_rpc_post(
                &self.solana_rpc_urls,
                "getSignatureStatuses",
                json!([[helius_pending_sig], {"searchTransactionHistory": true}]),
                10,
            ) {
                if let Some(entry) = st.pointer("/value/0") {
                    if !entry.is_null() {
                        if !entry.get("err").is_none_or(Value::is_null) {
                            return Ok(ExitLegSettleOutcome::ClearPendingSig);
                        }
                        if matches!(
                            entry.get("confirmationStatus").and_then(|s| s.as_str()),
                            Some("confirmed" | "finalized")
                        ) {
                            return Ok(ExitLegSettleOutcome::Settled {
                                lamports: 0,
                                sig: helius_pending_sig.to_string(),
                            });
                        }
                    }
                }
            }
            if now_unix < helius_pending_since_unix.saturating_add(95) {
                return Ok(ExitLegSettleOutcome::Pending);
            }
            return Ok(ExitLegSettleOutcome::ClearPendingSig);
        }

        let st_url = format!(
            "{}/v0/status?depositAddress={}",
            self.oneclick_api_base.trim_end_matches('/'),
            oneclick_out_t1
        );
        let st_resp = http_agent(15)
            .get(&st_url)
            .call()
            .map_err(|_| "oneclick_egress_status_http_err")?
            .into_json::<Value>()
            .map_err(|_| "oneclick_egress_status_json_err")?;
        match st_resp.get("status").and_then(|s| s.as_str()) {
            Some("SUCCESS") => {
                let lamports_out = st_resp
                    .pointer("/swapDetails/amountOut")
                    .and_then(|s| s.as_str())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let sol_sig = st_resp
                    .pointer("/swapDetails/destinationChainTxHashes/0/hash")
                    .and_then(|s| s.as_str())
                    .unwrap_or("oneclick_direct_sol_settled")
                    .to_string();

                if !exit_to_helius_ring {
                    return Ok(ExitLegSettleOutcome::Settled {
                        lamports: lamports_out,
                        sig: sol_sig,
                    });
                }

                // 1. CSPRNG 300..=2700s (5–45m) dwell jitter between 1Click arrival & Helius deposit (v4.6.0!).
                if helius_shield_not_before_unix == 0 {
                    let jitter_secs = 300u64 + (OsRng.next_u64() % 2_401u64);
                    return Ok(ExitLegSettleOutcome::ScheduleHeliusJitter(
                        now_unix.saturating_add(jitter_secs),
                    ));
                }
                if now_unix < helius_shield_not_before_unix {
                    return Ok(ExitLegSettleOutcome::Pending);
                }

                // 2. Unlink + Shield: derive per-leg ephemeral TDX exit EOA and check prior settlement FIRST
                //    (mandatory because v4.6.0 leaves a realistic rent-exempt non-zero post-balance on exit_addr!).
                let sk = self.derive_exit_signing_key(job_id, leg_index)?;
                let exit_key = JobSolIngressKey::from_secret_bytes(sk.to_bytes());
                let exit_addr = exit_key.address_base58();
                if let Some(confirmed_sig) = self.find_confirmed_exit_sweep_sig(&exit_addr, dest_sol_addr) {
                    return Ok(ExitLegSettleOutcome::Settled {
                        lamports: lamports_out,
                        sig: confirmed_sig,
                    });
                }
                let bal = self.get_sol_balance(&exit_addr)?;

                if bal < SOLANA_BASE_TX_FEE_LAMPORTS.saturating_add(100_000) {
                    if bal > SOLANA_BASE_TX_FEE_LAMPORTS {
                        let dest_bal = self.get_sol_balance(dest_sol_addr).unwrap_or(0);
                        if dest_bal >= SOLANA_RENT_EXEMPT_MIN_LAMPORTS {
                            let bh_d = self.latest_sol_blockhash()?;
                            let (fb_tx, fb_net) = build_signed_sol_clean_payout_tx_flexible(
                                &exit_key,
                                &bh_d,
                                bal,
                                dest_sol_addr,
                                true,
                            )?;
                            let fb_sig = self.send_and_confirm_sol_tx_classified(&fb_tx, 0)?;
                            return Ok(ExitLegSettleOutcome::Settled {
                                lamports: fb_net,
                                sig: fb_sig,
                            });
                        }
                    }
                    return Ok(ExitLegSettleOutcome::Pending);
                }

                // 3. Re-derive canonical BN254 `owner_hash` strictly INSIDE TDX via 2-RPC Solana quorum.
                //    Attempt 0 uses an EXACT 1-instruction organic Helius Deposit tx (`Ix 0 = ring1GaL`,
                //    `fee = 5,000` lamports); Attempt >= 1 (after congestion timeout `ClearPendingSig`)
                //    escalates straight to 3-ix randomized ComputeBudget + live p75 priority fee (`Ix 2`)!
                let verified_reg = fetch_verified_helius_owner_hash_quorum(&self.solana_rpc_urls, dest_sol_addr)?;
                let use_prio_first = helius_attempt_count >= 1;
                let primary_res = if !use_prio_first {
                    let quantized_amt = compute_quantized_helius_deposit_lamports(bal, SOLANA_BASE_TX_FEE_LAMPORTS)?;
                    let bh = self.latest_sol_blockhash()?;
                    let (raw_tx, net_shielded, expected_sig) = build_signed_helius_sol_deposit_tx_exact(
                        &exit_key,
                        &bh,
                        bal,
                        quantized_amt,
                        dest_sol_addr,
                        &verified_reg.owner_hash,
                        false, // 1-instruction organic Helius SDK shape (Ix 0 = ring1GaL)!
                        0,
                        0,
                    )?;
                    self.send_and_confirm_sol_tx_classified(&raw_tx, 0)
                        .map(|sig| (net_shielded, sig))
                        .map_err(|e| (e, expected_sig, net_shielded))
                } else {
                    Err(("sol_tx_escalate_priority", String::new(), 0))
                };

                match primary_res {
                    Ok((net_shielded, sig)) => Ok(ExitLegSettleOutcome::Settled {
                        lamports: net_shielded,
                        sig,
                    }),
                    Err(("sol_tx_confirm_timeout", expected_sig, _)) => {
                        let sent_now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(now_unix);
                        Ok(ExitLegSettleOutcome::PendingWithSig {
                            sig: expected_sig,
                            since_unix: sent_now,
                        })
                    }
                    Err(("sol_tx_transient_retry", _, _)) => Ok(ExitLegSettleOutcome::Pending),
                    Err(("sol_tx_escalate_priority" | "sol_tx_helius_ix_rejected" | "sol_tx_failed_onchain", _, net_shielded)) => {
                        if let Some(confirmed_sig) = self.find_confirmed_exit_sweep_sig(&exit_addr, dest_sol_addr) {
                            return Ok(ExitLegSettleOutcome::Settled {
                                lamports: net_shielded.max(lamports_out),
                                sig: confirmed_sig,
                            });
                        }
                        let fresh_bal = self.get_sol_balance(&exit_addr)?;
                        if fresh_bal <= SOLANA_BASE_TX_FEE_LAMPORTS {
                            return Err("helius_exit_balance_depleted");
                        }
                        // Escalate with randomized ComputeBudget (115k..=165k CU) + live p75 priority fee (Ix 2 = ring1GaL!)
                        let cu_price = self.fetch_helius_priority_fee_micro_lamports();
                        let retry_cu: u32 = 115_000 + ((OsRng.next_u32() % 51) * 1_000);
                        let retry_fee = compute_helius_deposit_total_fee(retry_cu, cu_price)?;
                        if fresh_bal >= retry_fee.saturating_add(100_000) {
                            let retry_amt = compute_quantized_helius_deposit_lamports(fresh_bal, retry_fee)?;
                            let bh_retry = self.latest_sol_blockhash()?;
                            let (retry_tx, retry_net, retry_sig) = build_signed_helius_sol_deposit_tx_exact(
                                &exit_key,
                                &bh_retry,
                                fresh_bal,
                                retry_amt,
                                dest_sol_addr,
                                &verified_reg.owner_hash,
                                true,
                                retry_cu,
                                cu_price,
                            )?;
                            match self.send_and_confirm_sol_tx_classified(&retry_tx, 2) {
                                Ok(sig) => {
                                    return Ok(ExitLegSettleOutcome::Settled {
                                        lamports: retry_net,
                                        sig,
                                    });
                                }
                                Err("sol_tx_confirm_timeout") => {
                                    let sent_now = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .map(|d| d.as_secs())
                                        .unwrap_or(now_unix);
                                    return Ok(ExitLegSettleOutcome::PendingWithSig {
                                        sig: retry_sig,
                                        since_unix: sent_now,
                                    });
                                }
                                Err("sol_tx_transient_retry") => {
                                    return Ok(ExitLegSettleOutcome::Pending);
                                }
                                _ => {}
                            }
                        }
                        let fb_bal = self.get_sol_balance(&exit_addr)?;
                        if fb_bal <= SOLANA_BASE_TX_FEE_LAMPORTS {
                            return Err("helius_exit_balance_depleted");
                        }
                        let dest_bal = self.get_sol_balance(dest_sol_addr).unwrap_or(0);
                        let bh2 = self.latest_sol_blockhash()?;
                        let (fb_tx, fb_net) = build_signed_sol_clean_payout_tx_flexible(
                            &exit_key,
                            &bh2,
                            fb_bal,
                            dest_sol_addr,
                            dest_bal >= SOLANA_RENT_EXEMPT_MIN_LAMPORTS,
                        )?;
                        let fb_sig = self.send_and_confirm_sol_tx_classified(&fb_tx, 0)?;
                        Ok(ExitLegSettleOutcome::Settled {
                            lamports: fb_net,
                            sig: fb_sig,
                        })
                    }
                    Err((e, _, _)) => Err(e),
                }
            }
            Some("REFUNDED") | Some("FAILED") => Err("oneclick_egress_refunded"),
            _ => Ok(ExitLegSettleOutcome::Pending),
        }
    }

    fn wipe_per_job_ironwood_wallet(&mut self, job_id: &[u8; 32]) {
        let wdir = self.derive_job_wallet_dir(job_id);
        let _ = fs::remove_dir_all(&wdir);
    }
}
