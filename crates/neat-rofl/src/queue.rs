//! Oasis Sapphire `NeatJobQueue.sol` ABI bindings, optional HTTPS `POST /v1/jobs` relay,
//! and live `RailgunSmartWallet.nullifiers(treeNumber, nullifier)` multi-replica deduplication check.

use crate::crypto::MAX_SEALED_PAYLOAD_BYTES;
use crate::logging::AuditLogger;
use ark_bn254::Fr as Bn254Fr;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use neat_coprover::config::{parse_bytes32, RAILGUN_SMART_WALLET_HEX};
use neat_coprover::merkle::{eth_call_raw, fr_to_be_bytes, keccak256, push_u256_u64};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

pub const QUEUE_STATUS_COMPLETED: u8 = 2;
pub const QUEUE_STATUS_ABORTED_TO_ORIGIN: u8 = 3;

/// Decoded pending job returned by `NeatJobQueue.getPendingJobs(offset, limit)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingQueueJob {
    pub job_id: [u8; 32],
    pub not_before: u64,
    pub encrypted_payload: Vec<u8>,
}

impl PendingQueueJob {
    pub fn job_id_hex(&self) -> String {
        format!("0x{}", hex::encode(self.job_id))
    }
}

/// Encode `NeatJobQueue.submitJob(bytes32 jobId, uint64 notBefore, bytes encryptedPayload)`.
pub fn encode_submit_job_calldata(
    job_id: &[u8; 32],
    not_before: u64,
    encrypted_payload: &[u8],
) -> Vec<u8> {
    let sel = &keccak256(b"submitJob(bytes32,uint64,bytes)")[..4];
    let padded_len = encrypted_payload.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 96 + 32 + padded_len);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, not_before);
    push_u256_u64(&mut out, 96); // dynamic bytes offset
    push_u256_u64(&mut out, encrypted_payload.len() as u64);
    out.extend_from_slice(encrypted_payload);
    out.resize(4 + 96 + 32 + padded_len, 0u8);
    out
}

/// Encode `NeatJobQueue.claimAndComplete(bytes32 jobId, uint8 finalStatus)`.
pub fn encode_claim_and_complete_calldata(job_id: &[u8; 32], final_status: u8) -> Vec<u8> {
    let sel = &keccak256(b"claimAndComplete(bytes32,uint8)")[..4];
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    push_u256_u64(&mut out, final_status as u64);
    out
}

/// Encode `NeatJobQueue.getPendingJobs(uint256 offset, uint256 limit)`.
pub fn encode_get_pending_jobs_calldata(offset: u64, limit: u64) -> Vec<u8> {
    let sel = &keccak256(b"getPendingJobs(uint256,uint256)")[..4];
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(sel);
    push_u256_u64(&mut out, offset);
    push_u256_u64(&mut out, limit);
    out
}

/// Decode ABI-encoded `PendingJob[]` returned by `NeatJobQueue.getPendingJobs(offset, limit)`.
pub fn decode_pending_jobs_return(raw: &[u8]) -> Result<Vec<PendingQueueJob>, String> {
    if raw.len() < 64 {
        return Err("pending_jobs_abi_short".to_string());
    }
    let read_usize = |off: usize| -> Result<usize, String> {
        if off + 32 > raw.len() {
            return Err("pending_jobs_abi_oob".to_string());
        }
        let mut w = [0u8; 8];
        w.copy_from_slice(&raw[off + 24..off + 32]);
        Ok(u64::from_be_bytes(w) as usize)
    };

    let arr_off = read_usize(0)?;
    let arr_len = read_usize(arr_off)?;
    let elems_base = arr_off + 32;
    let mut out = Vec::with_capacity(arr_len);

    for i in 0..arr_len {
        let rel_off = read_usize(elems_base + i * 32)?;
        let elem_off = elems_base + rel_off;
        if elem_off + 96 > raw.len() {
            return Err("pending_job_elem_oob".to_string());
        }
        let mut job_id = [0u8; 32];
        job_id.copy_from_slice(&raw[elem_off..elem_off + 32]);
        let not_before = read_usize(elem_off + 32)? as u64;
        let bytes_rel = read_usize(elem_off + 64)?;
        let bytes_off = elem_off + bytes_rel;
        let bytes_len = read_usize(bytes_off)?;
        if bytes_off + 32 + bytes_len > raw.len() {
            return Err("pending_job_payload_oob".to_string());
        }
        let encrypted_payload = raw[bytes_off + 32..bytes_off + 32 + bytes_len].to_vec();
        out.push(PendingQueueJob {
            job_id,
            not_before,
            encrypted_payload,
        });
    }
    Ok(out)
}

/// Poll `NeatJobQueue.getPendingJobs(offset, limit)` from an Oasis Sapphire RPC endpoint.
pub fn poll_sapphire_pending_jobs(
    sapphire_rpc_url: &str,
    queue_contract_hex: &str,
    offset: u64,
    limit: u64,
) -> Result<Vec<PendingQueueJob>, String> {
    let cd = encode_get_pending_jobs_calldata(offset, limit);
    let res_hex = eth_call_raw(
        sapphire_rpc_url,
        queue_contract_hex,
        &format!("0x{}", hex::encode(&cd)),
    )?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|_| "sapphire_pending_hex_invalid".to_string())?;
    decode_pending_jobs_return(&raw)
}

/// Multi-replica deduplication check: queries live `RailgunSmartWallet.nullifiers(uint256 treeNumber, bytes32 nullifier)`
/// on Arbitrum/Ethereum and returns `true` if ALREADY SPENT on-chain.
pub fn is_nullifier_spent_on_chain(
    evm_rpc_url: &str,
    tree_number: u16,
    nullifier: Bn254Fr,
) -> Result<bool, String> {
    // Public mapping getter: `nullifiers(uint256,bytes32)` -> returns `bool`
    let sel = &keccak256(b"nullifiers(uint256,bytes32)")[..4];
    let mut cd = Vec::with_capacity(4 + 64);
    cd.extend_from_slice(sel);
    push_u256_u64(&mut cd, tree_number as u64);
    cd.extend_from_slice(&fr_to_be_bytes(nullifier));
    let res_hex = eth_call_raw(
        evm_rpc_url,
        RAILGUN_SMART_WALLET_HEX,
        &format!("0x{}", hex::encode(&cd)),
    )?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|_| "nullifier_check_hex_invalid".to_string())?;
    if raw.len() < 32 {
        return Err("nullifier_check_short_return".to_string());
    }
    Ok(raw[31] == 1)
}

/// Optional HTTPS `POST /v1/jobs` relay request (validates ciphertext and relays into `NeatJobQueue.sol`
/// so browser users never need `ROSE` gas!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaySealedJobRequest {
    pub job_id: String,
    pub not_before: u64,
    pub encrypted_payload_hex: String,
}

#[derive(Clone)]
pub struct RelayApiState {
    pub replica_index: u32,
    pub x25519_pubkey_hex: String,
    pub submitter_addr_hex: String,
    pub logger: AuditLogger,
    /// In-memory relay queue (used in tests/dev; production forwards `encode_submit_job_calldata` to Sapphire).
    pub relayed_jobs: Arc<Mutex<Vec<PendingQueueJob>>>,
}

#[derive(Serialize)]
struct RelayHealthResp {
    status: &'static str,
    replica_index: u32,
    neat_x25519_pubkey: String,
    neat_submitter_addr: String,
}

#[derive(Serialize)]
struct RelayAcceptedResp {
    status: &'static str,
    job_id: String,
}

#[derive(Serialize)]
struct RelayErrResp {
    error: &'static str,
}

pub fn build_relay_router(state: RelayApiState) -> Router {
    Router::new()
        .route("/health", get(relay_health))
        .route("/v1/jobs", post(relay_submit_job))
        .with_state(state)
}

async fn relay_health(State(st): State<RelayApiState>) -> Json<RelayHealthResp> {
    Json(RelayHealthResp {
        status: "ok",
        replica_index: st.replica_index,
        neat_x25519_pubkey: st.x25519_pubkey_hex.clone(),
        neat_submitter_addr: st.submitter_addr_hex.clone(),
    })
}

async fn relay_submit_job(
    State(st): State<RelayApiState>,
    Json(req): Json<RelaySealedJobRequest>,
) -> Response {
    let job_id = match parse_bytes32(&req.job_id) {
        Ok(id) if id != [0u8; 32] => id,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(RelayErrResp {
                    error: "invalid_job_id",
                }),
            )
                .into_response();
        }
    };
    let ct = match hex::decode(
        req.encrypted_payload_hex
            .strip_prefix("0x")
            .unwrap_or(&req.encrypted_payload_hex),
    ) {
        Ok(b) if !b.is_empty() && b.len() <= MAX_SEALED_PAYLOAD_BYTES => b,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(RelayErrResp {
                    error: "invalid_encrypted_payload",
                }),
            )
                .into_response();
        }
    };

    let mut q = st.relayed_jobs.lock().expect("relay queue lock");
    if q.iter().any(|j| j.job_id == job_id) {
        return (
            StatusCode::CONFLICT,
            Json(RelayErrResp {
                error: "duplicate_job_id",
            }),
        )
            .into_response();
    }
    q.push(PendingQueueJob {
        job_id,
        not_before: req.not_before,
        encrypted_payload: ct,
    });
    st.logger.log(&req.job_id, 0, "relay_submit", "queued");
    (
        StatusCode::CREATED,
        Json(RelayAcceptedResp {
            status: "queued",
            job_id: req.job_id,
        }),
    )
        .into_response()
}
