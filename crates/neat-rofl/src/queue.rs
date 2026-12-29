//! Oasis Sapphire `NeatJobQueue.sol` ABI bindings, anti-spam guarded HTTPS `POST /v1/jobs` relay
//! (stateless SHA-256 Hashcash PoW + per-IP token-bucket rate limiter, zero-PII logging),
//! and live `RailgunSmartWallet.nullifiers(treeNumber, nullifier)` multi-replica deduplication check.

use crate::appd::RoflAppdClient;
use crate::crypto::{MAX_SEALED_PAYLOAD_BYTES, SEALED_ENVELOPE_VERSION, SEALED_OVERHEAD_BYTES};
use crate::logging::AuditLogger;
use crate::solana_screen::{AddressScreenVerdict, SolanaScreeningEngine};
use ark_bn254::Fr as Bn254Fr;
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, options, post},
    Json, Router,
};
use neat_coprover::config::{parse_bytes32, RAILGUN_SMART_WALLET_HEX};
use neat_coprover::merkle::{eth_call_raw, fr_to_be_bytes, keccak256, push_u256_u64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const QUEUE_STATUS_PENDING: u8 = 1;
pub const QUEUE_STATUS_COMPLETED: u8 = 2;
pub const QUEUE_STATUS_ABORTED_TO_ORIGIN: u8 = 3;

/// Gas limit for Oasis Sapphire `NeatJobQueue.claimAndComplete` (ample headroom up to full 16 KiB
/// 100-wallet confidential ciphertexts + `pendingIds` swap-and-pop; Sapphire block limit is 15M).
pub const SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT: u64 = 12_000_000;

/// Compute safe dynamic Sapphire `submitJob` gas limit strictly within Sapphire's 15M block gas cap.
pub fn compute_sapphire_submit_gas_limit(payload_len: usize) -> u64 {
    if payload_len <= 3_500 {
        3_000_000
    } else if payload_len <= 9_000 {
        10_000_000
    } else {
        13_500_000
    }
}

/// Default stateless Hashcash PoW difficulty (`20` leading zero bits ≈ 50–150 ms in browser WebCrypto/WASM).
pub const DEFAULT_POW_DIFFICULTY_BITS: u32 = 20;
/// HTTP header carrying the Hashcash PoW nonce (`X-Neat-Pow`).
pub const POW_HEADER_NAME: &str = "x-neat-pow";
/// Domain tag separating `POST /v1/jobs` Hashcash PoW hashes from all other protocol hashes.
pub const POW_DOMAIN_PREFIX: &[u8] = b"neat-rofl-pow-v2:";
/// Maximum accepted length of the `X-Neat-Pow` header value.
pub const MAX_POW_NONCE_LEN: usize = 64;

/// Default per-IP token bucket burst capacity & refill interval (1 job/min, burst 5).
pub const DEFAULT_RATE_LIMIT_BURST: u32 = 5;
pub const DEFAULT_RATE_LIMIT_REFILL_SECS: u64 = 60;
const MAX_TRACKED_IP_BUCKETS: usize = 10_000;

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

/// Count leading zero bits in a 32-byte SHA-256 digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &byte in digest {
        if byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits
}

/// Compute the deterministic Hashcash PoW digest:
/// `SHA256("neat-rofl-pow-v2:" || job_id[32] || not_before_be[8] || SHA256(encrypted_payload)[32] || nonce_bytes)`.
pub fn compute_hashcash_pow_digest(
    job_id: &[u8; 32],
    not_before: u64,
    encrypted_payload: &[u8],
    nonce: &str,
) -> [u8; 32] {
    let payload_hash = Sha256::digest(encrypted_payload);
    let mut h = Sha256::new();
    h.update(POW_DOMAIN_PREFIX);
    h.update(job_id);
    h.update(not_before.to_be_bytes());
    h.update(payload_hash);
    h.update(nonce.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Stateless verification of `X-Neat-Pow` header against `difficulty_bits` leading zero bits.
pub fn verify_hashcash_pow(
    job_id: &[u8; 32],
    not_before: u64,
    encrypted_payload: &[u8],
    nonce: &str,
    difficulty_bits: u32,
) -> bool {
    if nonce.is_empty() || nonce.len() > MAX_POW_NONCE_LEN {
        return false;
    }
    if difficulty_bits == 0 {
        return true;
    }
    let digest = compute_hashcash_pow_digest(job_id, not_before, encrypted_payload, nonce);
    leading_zero_bits(&digest) >= difficulty_bits
}

/// Reference solver for tests and client SDK verification.
pub fn solve_hashcash_pow(
    job_id: &[u8; 32],
    not_before: u64,
    encrypted_payload: &[u8],
    difficulty_bits: u32,
) -> String {
    let payload_hash = Sha256::digest(encrypted_payload);
    let mut base = Sha256::new();
    base.update(POW_DOMAIN_PREFIX);
    base.update(job_id);
    base.update(not_before.to_be_bytes());
    base.update(payload_hash);

    for counter in 0u64.. {
        let nonce = format!("{counter:x}");
        let mut h = base.clone();
        h.update(nonce.as_bytes());
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        if leading_zero_bits(&arr) >= difficulty_bits {
            return nonce;
        }
    }
    unreachable!("u64 counter exhausted")
}

/// Bounded in-memory per-IP token bucket rate limiter (stores ONLY hashed client keys — zero raw IP PII).
#[derive(Debug)]
pub struct IpRateLimiter {
    burst: f64,
    refill_per_sec: f64,
    buckets: HashMap<[u8; 16], (f64, Instant)>,
}

impl IpRateLimiter {
    pub fn new(burst: u32, refill_interval_secs: u64) -> Self {
        let b = burst.max(1) as f64;
        let interval = refill_interval_secs.max(1) as f64;
        Self {
            burst: b,
            refill_per_sec: 1.0 / interval,
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, raw_client_key: &str) -> bool {
        let now = Instant::now();
        // Hash client IP so raw IPs never even sit in heap memory long-term
        let digest = Sha256::digest(raw_client_key.as_bytes());
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);

        if self.buckets.len() >= MAX_TRACKED_IP_BUCKETS && !self.buckets.contains_key(&key) {
            let cutoff = Duration::from_secs(3600);
            self.buckets
                .retain(|_, (_, last)| now.duration_since(*last) < cutoff);
            if self.buckets.len() >= MAX_TRACKED_IP_BUCKETS {
                self.buckets.clear();
            }
        }

        let entry = self.buckets.entry(key).or_insert((self.burst, now));
        let elapsed = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * self.refill_per_sec).min(self.burst);
        entry.1 = now;

        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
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

/// Encode `NeatJobQueue.setReadAuthHash(bytes32 authHash)`.
pub fn encode_set_read_auth_hash_calldata(auth_hash: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"setReadAuthHash(bytes32)")[..4];
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_hash);
    out
}

/// Encode `NeatJobQueue.isReadAuthInitialized()`.
pub fn encode_is_read_auth_initialized_calldata() -> Vec<u8> {
    keccak256(b"isReadAuthInitialized()")[..4].to_vec()
}

/// Encode `NeatJobQueue.batchClaimAndComplete(bytes32[] jobIds, uint8[] finalStatuses)`.
pub fn encode_batch_claim_and_complete_calldata(items: &[([u8; 32], u8)]) -> Vec<u8> {
    let sel = &keccak256(b"batchClaimAndComplete(bytes32[],uint8[])")[..4];
    let n = items.len();
    let head_len = 64usize; // 2 dynamic array offsets
    let ids_section_len = 32 + n * 32;
    let statuses_offset = head_len + ids_section_len;
    let mut out = Vec::with_capacity(4 + head_len + ids_section_len + 32 + n * 32);
    out.extend_from_slice(sel);
    push_u256_u64(&mut out, head_len as u64);
    push_u256_u64(&mut out, statuses_offset as u64);
    push_u256_u64(&mut out, n as u64);
    for (job_id, _) in items {
        out.extend_from_slice(job_id);
    }
    push_u256_u64(&mut out, n as u64);
    for (_, st) in items {
        push_u256_u64(&mut out, *st as u64);
    }
    out
}

/// Encode `NeatJobQueue.getPendingJobs(bytes32 authToken, uint256 offset, uint256 limit)`.
pub fn encode_get_pending_jobs_calldata(auth_token: &[u8; 32], offset: u64, limit: u64) -> Vec<u8> {
    let sel = &keccak256(b"getPendingJobs(bytes32,uint256,uint256)")[..4];
    let mut out = Vec::with_capacity(4 + 96);
    out.extend_from_slice(sel);
    out.extend_from_slice(auth_token);
    push_u256_u64(&mut out, offset);
    push_u256_u64(&mut out, limit);
    out
}

/// Encode `NeatJobQueue.getJobStatus(bytes32 jobId)`.
pub fn encode_get_job_status_calldata(job_id: &[u8; 32]) -> Vec<u8> {
    let sel = &keccak256(b"getJobStatus(bytes32)")[..4];
    let mut out = Vec::with_capacity(4 + 32);
    out.extend_from_slice(sel);
    out.extend_from_slice(job_id);
    out
}

/// Decode ABI-encoded `(uint8 status, uint64 notBefore)` returned by `NeatJobQueue.getJobStatus(jobId)`.
pub fn decode_job_status_return(raw: &[u8]) -> Result<(u8, u64), String> {
    if raw.len() < 64 {
        return Err("job_status_abi_short".to_string());
    }
    let status = raw[31];
    let mut nb = [0u8; 8];
    nb.copy_from_slice(&raw[56..64]);
    Ok((status, u64::from_be_bytes(nb)))
}

/// Query `NeatJobQueue.getJobStatus(jobId)` via a Sapphire JSON-RPC endpoint.
pub fn query_sapphire_job_status_rpc(
    sapphire_rpc_url: &str,
    queue_contract_hex: &str,
    job_id: &[u8; 32],
) -> Result<(u8, u64), String> {
    let cd = encode_get_job_status_calldata(job_id);
    let res_hex = eth_call_raw(
        sapphire_rpc_url,
        queue_contract_hex,
        &format!("0x{}", hex::encode(&cd)),
    )?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|_| "sapphire_status_hex_invalid".to_string())?;
    decode_job_status_return(&raw)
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

/// Poll `NeatJobQueue.getPendingJobs(authToken, offset, limit)` from an Oasis Sapphire RPC endpoint.
pub fn poll_sapphire_pending_jobs(
    sapphire_rpc_url: &str,
    queue_contract_hex: &str,
    auth_token: &[u8; 32],
    offset: u64,
    limit: u64,
) -> Result<Vec<PendingQueueJob>, String> {
    let cd = encode_get_pending_jobs_calldata(auth_token, offset, limit);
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

/// Optional HTTPS `POST /v1/jobs` relay request (validates Hashcash PoW + rate limit + ciphertext,
/// then relays into `NeatJobQueue.sol` so browser users never need `ROSE` gas!).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaySealedJobRequest {
    pub job_id: String,
    pub not_before: u64,
    pub encrypted_payload_hex: String,
}

#[derive(Clone)]
pub struct SapphireRelayForwarder {
    pub appd: RoflAppdClient,
    pub queue_contract_hex: String,
}

#[derive(Clone)]
pub struct RelayApiState {
    pub replica_index: u32,
    pub x25519_pubkey_hex: String,
    pub ingress_submitter_addr_hex: String,
    pub egress_submitter_addr_hex: String,
    pub sapphire_submitter_addr_hex: String,
    pub pow_difficulty_bits: u32,
    pub rate_limiter: Arc<Mutex<IpRateLimiter>>,
    pub logger: AuditLogger,
    /// In-memory relay queue (used for deduplication & tests).
    pub relayed_jobs: Arc<Mutex<Vec<PendingQueueJob>>>,
    /// When configured in production ROFL daemon mode, forwards `NeatJobQueue.submitJob(...)`
    /// to Oasis Sapphire via `rofl-appd` BEFORE returning HTTP 201 Created.
    pub sapphire_relay: Option<SapphireRelayForwarder>,
    /// Enclave-backed Solana origin screening engine (OFAC SDN + GoPlus + optional external KYT)
    /// exposed via `GET /v1/screen?chain=solana&address=...` with strict zero-PII logging.
    pub solana_screen: Option<Arc<SolanaScreeningEngine>>,
}

#[derive(Serialize)]
struct RelayHealthResp {
    status: &'static str,
    replica_index: u32,
    pow_difficulty_bits: u32,
    neat_x25519_pubkey: String,
    neat_ingress_submitter_addr: String,
    neat_egress_submitter_addr: String,
    neat_sapphire_submitter_addr: String,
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

fn with_cors(mut resp: Response) -> Response {
    let h = resp.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type, x-neat-pow"),
    );
    resp
}

async fn relay_preflight() -> Response {
    with_cors(StatusCode::NO_CONTENT.into_response())
}

pub fn build_relay_router(state: RelayApiState) -> Router {
    Router::new()
        .route("/health", get(relay_health).options(relay_preflight))
        .route("/v1/screen", get(relay_screen_solana).options(relay_preflight))
        .route("/v1/jobs", post(relay_submit_job).options(relay_preflight))
        .route("/v1/jobs/", options(relay_preflight))
        .with_state(state)
}

#[derive(Deserialize)]
struct ScreenQuery {
    chain: Option<String>,
    address: Option<String>,
}

async fn relay_screen_solana(
    State(st): State<RelayApiState>,
    headers: HeaderMap,
    Query(q): Query<ScreenQuery>,
) -> Response {
    with_cors(relay_screen_solana_inner(st, headers, q).await)
}

async fn relay_screen_solana_inner(
    st: RelayApiState,
    headers: HeaderMap,
    q: ScreenQuery,
) -> Response {
    let client_key = extract_client_key(&headers);
    let allowed = st
        .rate_limiter
        .lock()
        .expect("rate limiter lock")
        .allow(&client_key);
    if !allowed {
        st.logger.log("0x00000000", 0, "screen_rate_limit", "rejected");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(AddressScreenVerdict::unavailable("rate_limited")),
        )
            .into_response();
    }

    let chain = q.chain.unwrap_or_else(|| "solana".to_string());
    if !chain.eq_ignore_ascii_case("solana") {
        return (
            StatusCode::BAD_REQUEST,
            Json(AddressScreenVerdict::unavailable("unsupported_chain")),
        )
            .into_response();
    }
    let addr = match q.address.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        Some(a) => a,
        None => {
            return (
                StatusCode::BAD_REQUEST,
                Json(AddressScreenVerdict::unavailable("missing_address")),
            )
                .into_response();
        }
    };
    let Some(engine) = st.solana_screen.clone() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(AddressScreenVerdict::unavailable("screening_not_configured")),
        )
            .into_response();
    };
    let verdict = match tokio::task::spawn_blocking(move || engine.screen_address(&addr)).await {
        Ok(v) => v,
        Err(_) => AddressScreenVerdict::unavailable("screen_worker_error"),
    };
    let code = if verdict.allowed {
        "clean"
    } else if verdict.sanctioned {
        "blocked_sanctioned"
    } else if verdict.flagged {
        "blocked_malicious"
    } else {
        "unavailable"
    };
    st.logger.log("0x00000000", 0, "http_screen", code);
    let status = if verdict.risk == "unavailable" {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    (status, Json(verdict)).into_response()
}

async fn relay_health(State(st): State<RelayApiState>) -> Response {
    with_cors(
        Json(RelayHealthResp {
            status: "ok",
            replica_index: st.replica_index,
            pow_difficulty_bits: st.pow_difficulty_bits,
            neat_x25519_pubkey: st.x25519_pubkey_hex.clone(),
            neat_ingress_submitter_addr: st.ingress_submitter_addr_hex.clone(),
            neat_egress_submitter_addr: st.egress_submitter_addr_hex.clone(),
            neat_sapphire_submitter_addr: st.sapphire_submitter_addr_hex.clone(),
        })
        .into_response(),
    )
}

fn extract_client_key(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
            return first.to_string();
        }
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return real_ip.to_string();
    }
    "direct".to_string()
}

async fn relay_submit_job(
    State(st): State<RelayApiState>,
    headers: HeaderMap,
    Json(req): Json<RelaySealedJobRequest>,
) -> Response {
    with_cors(relay_submit_job_inner(st, headers, req).await)
}

async fn relay_submit_job_inner(
    st: RelayApiState,
    headers: HeaderMap,
    req: RelaySealedJobRequest,
) -> Response {
    // 1. Per-IP token-bucket rate limit (runs before Sapphire ROSE spend; never logs raw IP!)
    let client_key = extract_client_key(&headers);
    let allowed = st
        .rate_limiter
        .lock()
        .expect("rate limiter lock")
        .allow(&client_key);
    if !allowed {
        st.logger.log(&req.job_id, 0, "relay_rate_limit", "rejected");
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(RelayErrResp {
                error: "rate_limited",
            }),
        )
            .into_response();
    }

    // 2. Validate structural job_id and ciphertext bounds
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
        Ok(b)
            if b.len() >= SEALED_OVERHEAD_BYTES
                && b.len() <= MAX_SEALED_PAYLOAD_BYTES
                && b[0] == SEALED_ENVELOPE_VERSION =>
        {
            b
        }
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

    // 3. Stateless SHA-256 Hashcash PoW verification (`X-Neat-Pow` header)
    let pow_nonce = match headers.get(POW_HEADER_NAME).and_then(|v| v.to_str().ok()) {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            st.logger.log(&req.job_id, 0, "relay_pow", "missing");
            return (
                StatusCode::FORBIDDEN,
                Json(RelayErrResp {
                    error: "missing_pow",
                }),
            )
                .into_response();
        }
    };
    if !verify_hashcash_pow(&job_id, req.not_before, &ct, pow_nonce, st.pow_difficulty_bits) {
        st.logger.log(&req.job_id, 0, "relay_pow", "invalid");
        return (
            StatusCode::FORBIDDEN,
            Json(RelayErrResp {
                error: "invalid_pow",
            }),
        )
            .into_response();
    }

    // 4. Deduplicate and forward to Oasis Sapphire `NeatJobQueue.submitJob` when configured
    {
        let q = st.relayed_jobs.lock().expect("relay queue lock");
        if q.iter().any(|j| j.job_id == job_id) {
            return (
                StatusCode::CONFLICT,
                Json(RelayErrResp {
                    error: "duplicate_job_id",
                }),
            )
                .into_response();
        }
    }

    if let Some(ref fwd) = st.sapphire_relay {
        // v2.5.1 zero-leak: ALWAYS pass `notBefore = 0` on Sapphire (real schedule stays inside X25519 ciphertext)
        let cd = encode_submit_job_calldata(&job_id, 0, &ct);
        let cd_hex = format!("0x{}", hex::encode(&cd));
        let is_resync = headers
            .get("x-neat-resync")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim() == "1")
            .unwrap_or(false);
        let submit_gas_limit = compute_sapphire_submit_gas_limit(ct.len());
        if let Err(code) = fwd
            .appd
            .submit_authenticated_sapphire_tx(&fwd.queue_contract_hex, &cd_hex, submit_gas_limit)
            .await
        {
            if is_resync {
                // Idempotent resync for a job already persisted on Sapphire NeatJobQueue
                st.logger.log(&req.job_id, 0, "relay_sapphire_resync", &code);
            } else {
                st.logger.log(&req.job_id, 0, "relay_sapphire_submit", &code);
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(RelayErrResp {
                        error: "sapphire_submit_failed",
                    }),
                )
                    .into_response();
            }
        }
    }

    {
        let mut q = st.relayed_jobs.lock().expect("relay queue lock");
        if !q.iter().any(|j| j.job_id == job_id) {
            q.push(PendingQueueJob {
                job_id,
                not_before: req.not_before,
                encrypted_payload: ct,
            });
        }
    }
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
