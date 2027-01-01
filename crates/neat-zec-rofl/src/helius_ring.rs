//! In-TDX Helius Solana Privacy Rings (Zolana SPP) User Registry verification & BN254 Poseidon
//! `owner_hash` derivation — zero client trust, 2-RPC Solana quorum, zero browser IP→dest leak.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use light_poseidon::{Poseidon, PoseidonBytesHasher};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::pq_crypto::BN254_SCALAR_ORDER_BE;
use crate::sol_splitter::decode_solana_pubkey;

/// Oblivious in-TDX snapshot of all registered Helius Privacy Ring owner pubkeys (`~13k * 32B = ~420 KB`).
/// Checked strictly in RAM on `POST /v1/zec/jobs` — ZERO per-destination outbound RPC at submit time,
/// completely killing submit-time RPC timing correlation (`P1-5`) and PoW replay RPC amplification (`P1-4`)!
pub type HeliusRegistrySnapshot = Arc<RwLock<Option<HashSet<[u8; 32]>>>>;

pub fn new_helius_registry_snapshot() -> HeliusRegistrySnapshot {
    Arc::new(RwLock::new(None))
}

/// Fetches all registered `UserRecord` owner pubkeys in ONE bulk `getProgramAccounts` call
/// (`dataSize: 100`, `dataSlice: { offset: 1, length: 32 }`) across configured Solana RPCs.
pub fn fetch_bulk_helius_registered_owners(rpc_urls: &[String]) -> Result<HashSet<[u8; 32]>, &'static str> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(25))
        .user_agent("neat-zec-rofl/4.4")
        .build();
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getProgramAccounts",
        "params": [
            HELIUS_USER_REGISTRY_PROGRAM_ID,
            {
                "encoding": "base64",
                "commitment": "finalized",
                "filters": [{"dataSize": HELIUS_USER_RECORD_SIZE}],
                "dataSlice": {"offset": 0, "length": 33}
            }
        ]
    });
    #[derive(serde::Deserialize)]
    struct GpaResp {
        result: Option<Vec<GpaItem>>,
        error: Option<serde_json::Value>,
    }
    #[derive(serde::Deserialize)]
    struct GpaItem {
        account: GpaAccount,
    }
    #[derive(serde::Deserialize)]
    struct GpaAccount {
        data: (String, String),
    }

    const MAX_GPA_BODY_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB cap (supports ~220k+ registered users safely; fixes ZEC-P2-1!)

    // Prefer endpoints that allow getProgramAccounts (e.g. api.mainnet-beta.solana.com) by trying all URLs
    for url in rpc_urls.iter().rev() {
        let Ok(resp) = agent
            .post(url)
            .set("Content-Type", "application/json")
            .send_json(body.clone())
        else {
            continue;
        };
        let mut limited = Vec::new();
        if std::io::Read::read_to_end(
            &mut std::io::Read::take(resp.into_reader(), MAX_GPA_BODY_BYTES + 1),
            &mut limited,
        )
        .is_err()
            || (limited.len() as u64) > MAX_GPA_BODY_BYTES
        {
            continue;
        }
        let Ok(parsed) = serde_json::from_slice::<GpaResp>(&limited) else {
            continue;
        };
        if parsed.error.is_some() {
            continue;
        }
        let Some(arr) = parsed.result else {
            continue;
        };
        let mut owners = HashSet::with_capacity(arr.len());
        for item in arr {
            let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&item.account.data.0) else {
                continue;
            };
            if raw.len() == 33 && raw[0] == 1 {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(&raw[1..33]);
                owners.insert(pk);
            }
        }
        if !owners.is_empty() {
            return Ok(owners);
        }
    }
    Err("helius_bulk_snapshot_unavailable")
}

/// Helius User Registry Program on Solana Mainnet.
pub const HELIUS_USER_REGISTRY_PROGRAM_ID: &str = "regy3WAeRXMYuMYxr5iK3Bf9Arr3PcxGxyzAddbiqDQ";
/// Canonical PDA seed (`b"zolana/registry/v0"`).
pub const HELIUS_USER_RECORD_SEED: &[u8] = b"zolana/registry/v0";
/// Exact on-chain `UserRecord` byte size (`1 + 32 + 1 + 32 + 33 + 1`).
pub const HELIUS_USER_RECORD_SIZE: usize = 100;
/// Algorithm tag `'S'` for Ed25519/PDA Solana owner identity.
pub const SOLANA_OWNER_TAG: u8 = 0x53;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeliusUserRecord {
    pub owner_pk: [u8; 32],
    pub pda: [u8; 32],
    pub bump: u8,
    pub nullifier_pubkey: [u8; 32],
    pub viewing_pubkey: [u8; 33],
    pub merge_encryption: u8,
    pub owner_hash: [u8; 32],
}

/// Derives the canonical Helius User Registry PDA `findProgramAddress(["zolana/registry/v0", owner], regy3WAe...)`.
pub fn derive_helius_user_record_pda(owner_pk: &[u8; 32]) -> Result<([u8; 32], u8), &'static str> {
    let reg_prog = decode_solana_pubkey(HELIUS_USER_REGISTRY_PROGRAM_ID)?;
    for bump in (0u8..=255u8).rev() {
        let mut h = Sha256::new();
        h.update(HELIUS_USER_RECORD_SEED);
        h.update(owner_pk);
        h.update([bump]);
        h.update(reg_prog);
        h.update(b"ProgramDerivedAddress");
        let cand: [u8; 32] = h.finalize().into();
        if ed25519_dalek::VerifyingKey::from_bytes(&cand).is_err() {
            return Ok((cand, bump));
        }
    }
    Err("helius_pda_not_found")
}

fn poseidon_hash_2_be(a: &[u8; 32], b: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let mut hasher = Poseidon::<ark_bn254::Fr>::new_circom(2).map_err(|_| "poseidon_init_err")?;
    hasher
        .hash_bytes_be(&[a.as_slice(), b.as_slice()])
        .map_err(|_| "poseidon_hash_err")
}

fn packed_31_be(chunk: &[u8]) -> [u8; 32] {
    let mut field = [0u8; 32];
    let len = chunk.len().min(31);
    field[32 - len..].copy_from_slice(&chunk[..len]);
    field
}

/// Mirrors `spr_hasher::primitives::hash_bytes` bit-for-bit:
/// packs bytes into 31-byte right-aligned big-endian BN254 fields and folds via Poseidon(2).
pub fn helius_hash_bytes(bytes: &[u8]) -> Result<[u8; 32], &'static str> {
    if bytes.is_empty() {
        return Ok([0u8; 32]);
    }
    let first_end = bytes.len().min(31);
    let mut acc = packed_31_be(&bytes[..first_end]);
    let mut off = 31;
    while off < bytes.len() {
        let end = (off + 31).min(bytes.len());
        let next = packed_31_be(&bytes[off..end]);
        acc = poseidon_hash_2_be(&acc, &next)?;
        off += 31;
    }
    Ok(acc)
}

/// Mirrors `spr_hasher::primitives::solana_owner_identity`: `hash_bytes([0x53 ('S'), ...pubkey32])`.
pub fn helius_solana_owner_identity(owner_pk: &[u8; 32]) -> Result<[u8; 32], &'static str> {
    let mut tagged = [0u8; 33];
    tagged[0] = SOLANA_OWNER_TAG;
    tagged[1..33].copy_from_slice(owner_pk);
    helius_hash_bytes(&tagged)
}

/// Computes canonical BN254 `owner_hash = Poseidon(solana_owner_identity(owner_pk), nullifier_pk)`.
pub fn compute_helius_owner_hash(
    owner_pk: &[u8; 32],
    nullifier_pk: &[u8; 32],
) -> Result<[u8; 32], &'static str> {
    if *nullifier_pk == [0u8; 32] || *nullifier_pk >= BN254_SCALAR_ORDER_BE {
        return Err("helius_nullifier_non_canonical");
    }
    let owner_id = helius_solana_owner_identity(owner_pk)?;
    let oh = poseidon_hash_2_be(&owner_id, nullifier_pk)?;
    if oh == [0u8; 32] || oh >= BN254_SCALAR_ORDER_BE {
        return Err("helius_owner_hash_non_canonical");
    }
    Ok(oh)
}

/// Strictly validates a 100-byte on-chain Helius `UserRecord` account buffer.
pub fn parse_and_verify_helius_user_record(
    data: &[u8],
    expected_owner: &[u8; 32],
    expected_pda: &[u8; 32],
    expected_bump: u8,
) -> Result<VerifiedHeliusUserRecord, &'static str> {
    if data.len() != HELIUS_USER_RECORD_SIZE {
        return Err("helius_user_record_bad_len");
    }
    if data[0] != 1 {
        return Err("helius_user_record_bad_disc");
    }
    if &data[1..33] != expected_owner {
        return Err("helius_user_record_owner_mismatch");
    }
    let bump = data[33];
    if bump != expected_bump {
        return Err("helius_user_record_bump_mismatch");
    }
    let mut nullifier_pubkey = [0u8; 32];
    nullifier_pubkey.copy_from_slice(&data[34..66]);
    let mut viewing_pubkey = [0u8; 33];
    viewing_pubkey.copy_from_slice(&data[66..99]);
    let merge_encryption = data[99];
    if merge_encryption > 1 {
        return Err("helius_user_record_bad_merge_scheme");
    }
    let owner_hash = compute_helius_owner_hash(expected_owner, &nullifier_pubkey)?;
    Ok(VerifiedHeliusUserRecord {
        owner_pk: *expected_owner,
        pda: *expected_pda,
        bump,
        nullifier_pubkey,
        viewing_pubkey,
        merge_encryption,
        owner_hash,
    })
}

enum SingleRpcRecord {
    Found(Vec<u8>),
    NotRegistered,
}

fn fetch_single_rpc_user_record(url: &str, pda_b58: &str) -> Result<SingleRpcRecord, &'static str> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(10))
        .user_agent("neat-zec-rofl/4.4")
        .build();
    let resp = agent
        .post(url)
        .set("Content-Type", "application/json")
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getAccountInfo",
            "params": [pda_b58, {"encoding": "base64", "commitment": "finalized"}]
        }))
        .map_err(|_| "helius_rpc_http_err")?
        .into_json::<Value>()
        .map_err(|_| "helius_rpc_json_err")?;
    if resp.get("error").is_some() {
        return Err("helius_rpc_error");
    }
    let Some(val) = resp.pointer("/result/value") else {
        return Err("helius_rpc_bad_shape");
    };
    if val.is_null() {
        return Ok(SingleRpcRecord::NotRegistered);
    }
    let owner = val.get("owner").and_then(|s| s.as_str()).unwrap_or("");
    if owner != HELIUS_USER_REGISTRY_PROGRAM_ID {
        return Ok(SingleRpcRecord::NotRegistered);
    }
    let enc = val.pointer("/data/1").and_then(|s| s.as_str()).unwrap_or("");
    if enc != "base64" {
        return Err("helius_rpc_bad_encoding");
    }
    let b64 = val.pointer("/data/0").and_then(|s| s.as_str()).ok_or("helius_rpc_no_data")?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "helius_rpc_b64_err")?;
    Ok(SingleRpcRecord::Found(raw))
}

/// Fetches and verifies a recipient's Helius `UserRecord` PDA across a **2-RPC Solana quorum**
/// (`solana-rpc.publicnode.com` + `api.mainnet-beta.solana.com`), requiring byte-identical
/// responses when >= 2 RPC URLs are configured. Fails closed on disagreement or unregistration.
pub fn fetch_verified_helius_owner_hash_quorum(
    rpc_urls: &[String],
    dest_sol_addr: &str,
) -> Result<VerifiedHeliusUserRecord, &'static str> {
    let owner_pk = decode_solana_pubkey(dest_sol_addr)?;
    let (pda, bump) = derive_helius_user_record_pda(&owner_pk)?;
    let pda_b58 = bs58::encode(pda).into_string();

    let required = if rpc_urls.len() >= 2 { 2usize } else { 1usize };
    let mut found_bytes: Vec<Vec<u8>> = Vec::new();
    let mut not_registered_count = 0usize;

    for url in rpc_urls {
        match fetch_single_rpc_user_record(url, &pda_b58) {
            Ok(SingleRpcRecord::Found(raw)) => found_bytes.push(raw),
            Ok(SingleRpcRecord::NotRegistered) => not_registered_count += 1,
            Err(_) => continue,
        }
    }

    if not_registered_count >= required && found_bytes.is_empty() {
        return Err("helius_recipient_not_registered");
    }
    if found_bytes.len() < required {
        if not_registered_count > 0 && !found_bytes.is_empty() {
            return Err("helius_registry_quorum_mismatch");
        }
        return Err("helius_registry_rpc_quorum_unavailable");
    }
    // Require byte-identical UserRecord across all agreeing RPCs
    let first = &found_bytes[0];
    if !found_bytes.iter().all(|b| b == first) {
        return Err("helius_registry_quorum_mismatch");
    }
    parse_and_verify_helius_user_record(first, &owner_pk, &pda, bump)
}
