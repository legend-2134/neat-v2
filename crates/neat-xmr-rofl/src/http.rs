//! Zero-PII HTTPS relay for Neat v3.3 Native Monero (XMR) TDX Enclave:
//! - `GET /v1/xmr/health`: publishes enclave Hybrid PQ (`X25519` + `ML-KEM-768`) public keys,
//!   their on-chain Sapphire commitment `pq_pubkey_commitment`, queue contract, and supported modes.
//! - `POST /v1/xmr/jobs`: verifies stateless SHA-256 Hashcash PoW, bounded hashed per-IP rate
//!   limit, Hybrid PQ Envelope `v2` decryption + `validate_xmr_job_payload` + live Sapphire
//!   `NeatXmrJobQueue.submitJob` persistence BEFORE returning the deterministic `job_sol_ingress_addr`.
//! - `GET /v1/xmr/jobs/:job_id`: returns strictly opaque `{ status, stage, wal_epoch }` (zero PII).

use crate::drivers::LiveSapphireQueueDriver;
use crate::pq_crypto::{
    open_hybrid_pq_bytes, HybridPqKeypair, PqEnvelopeContext, MAX_SEALED_PAYLOAD_BYTES,
    PQ_HYBRID_ENVELOPE_VERSION, PQ_HYBRID_OVERHEAD_BYTES,
};
use crate::sapphire_queue::{
    XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED, XMR_STATUS_NONE, XMR_STATUS_PENDING,
};
use crate::sol_splitter::{
    JobSolIngressKey, NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TREASURY_SOL_ADDR,
};
use crate::wal::{validate_xmr_job_payload, XmrJobPayload, XmrRouteMode};
use crate::worker::JobStepCursor;
use axum::{
    extract::{DefaultBodyLimit, Path as AxumPath, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const XMR_POW_HEADER_NAME: &str = "x-neat-pow";
pub const XMR_POW_DOMAIN_PREFIX: &[u8] = b"neat-xmr-rofl-pow-v3:";
pub const DEFAULT_XMR_POW_BITS: u32 = 20;
pub const MAX_PENDING_IN_MEM_JOBS: usize = 500;

/// ZeroizeOnDrop wrapper for the enclave's Solana ingress KMS seed (never `Clone` raw seed bytes).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EnclaveSolSeed([u8; 32]);

impl EnclaveSolSeed {
    pub fn new(seed: [u8; 32]) -> Self {
        Self(seed)
    }

    pub fn derive_job_key(&self, job_id: &[u8; 32]) -> Result<JobSolIngressKey, &'static str> {
        JobSolIngressKey::derive(&self.0, job_id)
    }

    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Debug)]
pub struct HashedIpRateLimiter {
    burst: f64,
    refill_per_sec: f64,
    buckets: HashMap<[u8; 16], (f64, Instant)>,
}

impl HashedIpRateLimiter {
    pub fn new(burst: u32, refill_interval_secs: u64) -> Self {
        Self {
            burst: burst.max(1) as f64,
            refill_per_sec: 1.0 / refill_interval_secs.max(1) as f64,
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, raw_key: &str) -> bool {
        let now = Instant::now();
        let digest = Sha256::digest(raw_key.as_bytes());
        let mut key = [0u8; 16];
        key.copy_from_slice(&digest[..16]);
        if self.buckets.len() >= 10_000 && !self.buckets.contains_key(&key) {
            let cutoff = Duration::from_secs(600);
            self.buckets
                .retain(|_, (_, last)| now.duration_since(*last) < cutoff);
            if self.buckets.len() >= 10_000 {
                let mut entries: Vec<([u8; 16], Instant)> =
                    self.buckets.iter().map(|(&k, &(_, t))| (k, t)).collect();
                entries.sort_by_key(|&(_, t)| t);
                for (k, _) in entries.into_iter().take(5_000) {
                    self.buckets.remove(&k);
                }
            }
        }
        let e = self.buckets.entry(key).or_insert((self.burst, now));
        e.0 = (e.0 + now.duration_since(e.1).as_secs_f64() * self.refill_per_sec).min(self.burst);
        e.1 = now;
        if e.0 >= 1.0 {
            e.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

pub fn verify_xmr_pow(
    job_id: &[u8; 32],
    sealed_payload: &[u8],
    nonce: &str,
    difficulty_bits: u32,
) -> bool {
    if nonce.is_empty() || nonce.len() > 64 {
        return false;
    }
    if difficulty_bits == 0 {
        return true;
    }
    let payload_hash = Sha256::digest(sealed_payload);
    let mut h = Sha256::new();
    h.update(XMR_POW_DOMAIN_PREFIX);
    h.update(job_id);
    h.update(payload_hash);
    h.update(nonce.as_bytes());
    let d = h.finalize();
    let mut bits = 0u32;
    for &b in d.as_slice() {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits >= difficulty_bits
}

#[derive(Clone)]
pub struct XmrRelayState {
    pub pq_keypair: Arc<HybridPqKeypair>,
    pub enclave_sol_seed: Arc<EnclaveSolSeed>,
    pub pow_difficulty_bits: u32,
    pub rate_limiter: Arc<Mutex<HashedIpRateLimiter>>,
    pub pending_jobs: Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>>,
    pub job_cursors: Arc<Mutex<HashMap<[u8; 32], JobStepCursor>>>,
    pub sapphire: Option<Arc<LiveSapphireQueueDriver>>,
    pub basicswap_ready: Arc<AtomicBool>,
    pub mode_b_enabled: bool,
    pub quantum_shield_enabled: bool,
}

#[derive(Serialize)]
struct XmrHealthResp {
    status: &'static str,
    version: &'static str,
    envelope_version: u8,
    pq_kem: &'static str,
    pow_difficulty_bits: u32,
    neat_x25519_pubkey: String,
    neat_mlkem768_pubkey: String,
    pq_pubkey_commitment: String,
    sapphire_job_queue: Option<String>,
    basicswap_ready: bool,
    supported_modes: Vec<&'static str>,
    quantum_shield_enabled: bool,
    neat_treasury_sol: &'static str,
    neat_burn_collector_sol: &'static str,
    fee_bps_total: u64,
}

#[derive(Deserialize)]
pub struct SubmitXmrJobReq {
    pub job_id: String,
    pub encrypted_payload_hex: String,
}

#[derive(Serialize)]
struct SubmitXmrJobResp {
    status: &'static str,
    job_id: String,
    job_sol_ingress_addr: String,
    sapphire_persisted: bool,
}

#[derive(Serialize)]
struct XmrJobStatusResp {
    job_id: String,
    status: &'static str,
    stage: &'static str,
    wal_epoch: u64,
}

#[derive(Serialize)]
struct ErrResp {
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

async fn preflight() -> Response {
    with_cors(StatusCode::NO_CONTENT.into_response())
}

fn cursor_stage_label(cur: &JobStepCursor) -> &'static str {
    match cur {
        JobStepCursor::AwaitingDeposit => "awaiting_deposit",
        JobStepCursor::SplitBroadcast { .. } => "leg1_bridging",
        JobStepCursor::WalCheckpointed { .. } => "wal_checkpointed",
        JobStepCursor::LockABroadcast { .. } => "atomic_swap_locked",
        JobStepCursor::ModeBChurning { .. } => "monero_churning",
        JobStepCursor::ModeBExitWalCheckpointed { .. } => "mode_b_exit_wal",
        JobStepCursor::ModeBExitSwapped { .. } => "mode_b_exit_swapping",
        JobStepCursor::ModeBResidualHandled { .. } => "egress_settling",
        JobStepCursor::PendingFinalize { .. } => "finalizing",
    }
}

async fn health(State(st): State<XmrRelayState>) -> Response {
    let mut modes = vec!["sol_to_xmr"];
    if st.mode_b_enabled {
        modes.push("sol_xmr_sol");
    }
    with_cors(
        Json(XmrHealthResp {
            status: "ok",
            version: "v3.3",
            envelope_version: PQ_HYBRID_ENVELOPE_VERSION,
            pq_kem: "ML-KEM-768+X25519+AES-256-GCM",
            pow_difficulty_bits: st.pow_difficulty_bits,
            neat_x25519_pubkey: format!("0x{}", hex::encode(st.pq_keypair.public_key.x25519_public_key)),
            neat_mlkem768_pubkey: format!(
                "0x{}",
                hex::encode(&st.pq_keypair.public_key.ml_kem768_public_key)
            ),
            pq_pubkey_commitment: format!("0x{}", hex::encode(st.pq_keypair.pq_pubkey_commitment())),
            sapphire_job_queue: st.sapphire.as_ref().map(|s| s.contract_hex().to_string()),
            basicswap_ready: st.basicswap_ready.load(Ordering::Relaxed),
            supported_modes: modes,
            quantum_shield_enabled: st.quantum_shield_enabled,
            neat_treasury_sol: NEAT_TREASURY_SOL_ADDR,
            neat_burn_collector_sol: NEAT_BURN_COLLECTOR_SOL_ADDR,
            fee_bps_total: 30,
        })
        .into_response(),
    )
}

async fn get_job_status(
    State(st): State<XmrRelayState>,
    AxumPath(job_id_str): AxumPath<String>,
) -> Response {
    with_cors(get_job_status_inner(st, job_id_str).await)
}

async fn get_job_status_inner(st: XmrRelayState, job_id_str: String) -> Response {
    let id_raw = match hex::decode(job_id_str.strip_prefix("0x").unwrap_or(&job_id_str)) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrResp {
                    error: "invalid_job_id",
                }),
            )
                .into_response();
        }
    };

    let local_stage = st
        .job_cursors
        .lock()
        .ok()
        .and_then(|m| m.get(&id_raw).map(cursor_stage_label));

    if let Some(sapphire) = st.sapphire.clone() {
        let res = tokio::task::spawn_blocking(move || sapphire.get_job_status_info(&id_raw)).await;
        if let Ok(Ok(info)) = res {
            let status_str = match info.status {
                XMR_STATUS_NONE => "not_found",
                XMR_STATUS_PENDING => "pending",
                XMR_STATUS_COMPLETED => "completed",
                XMR_STATUS_ABORTED_TO_ORIGIN => "aborted_to_origin",
                _ => "unknown",
            };
            let stage = match info.status {
                XMR_STATUS_COMPLETED => "completed",
                XMR_STATUS_ABORTED_TO_ORIGIN => "aborted_to_origin",
                XMR_STATUS_PENDING => local_stage.unwrap_or("awaiting_deposit"),
                _ => "not_found",
            };
            return Json(XmrJobStatusResp {
                job_id: format!("0x{}", hex::encode(id_raw)),
                status: status_str,
                stage,
                wal_epoch: info.latest_transcript_epoch,
            })
            .into_response();
        }
    }

    let in_mem = st
        .pending_jobs
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&id_raw));
    Json(XmrJobStatusResp {
        job_id: format!("0x{}", hex::encode(id_raw)),
        status: if in_mem { "pending" } else { "not_found" },
        stage: local_stage.unwrap_or(if in_mem { "awaiting_deposit" } else { "not_found" }),
        wal_epoch: 0,
    })
    .into_response()
}

async fn submit_job(
    State(st): State<XmrRelayState>,
    headers: HeaderMap,
    Json(req): Json<SubmitXmrJobReq>,
) -> Response {
    with_cors(submit_job_inner(st, headers, req).await)
}

async fn submit_job_inner(
    st: XmrRelayState,
    headers: HeaderMap,
    req: SubmitXmrJobReq,
) -> Response {
    let client_ip = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.rsplit(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("direct");
    let allowed = match st.rate_limiter.lock() {
        Ok(mut rl) => rl.allow(client_ip),
        Err(poisoned) => poisoned.into_inner().allow(client_ip),
    };
    if !allowed {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrResp {
                error: "rate_limited",
            }),
        )
            .into_response();
    }

    let id_raw = match hex::decode(req.job_id.strip_prefix("0x").unwrap_or(&req.job_id)) {
        Ok(b) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&b);
            if arr == [0u8; 32] {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrResp {
                        error: "zero_job_id",
                    }),
                )
                    .into_response();
            }
            arr
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrResp {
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
            if b.len() >= PQ_HYBRID_OVERHEAD_BYTES + 4
                && b.len() <= MAX_SEALED_PAYLOAD_BYTES
                && b[0] == PQ_HYBRID_ENVELOPE_VERSION =>
        {
            b
        }
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrResp {
                    error: "invalid_pq_envelope",
                }),
            )
                .into_response();
        }
    };

    let pow_nonce = headers
        .get(XMR_POW_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if !verify_xmr_pow(&id_raw, &ct, pow_nonce, st.pow_difficulty_bits) {
        return (
            StatusCode::FORBIDDEN,
            Json(ErrResp {
                error: "invalid_pow",
            }),
        )
            .into_response();
    }

    let mut plaintext =
        match open_hybrid_pq_bytes(&st.pq_keypair, &id_raw, &ct, PqEnvelopeContext::Job) {
            Ok(p) => p,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(ErrResp {
                        error: "pq_decrypt_failed",
                    }),
                )
                    .into_response();
            }
        };
    let parsed: Result<XmrJobPayload, _> = serde_json::from_slice(&plaintext);
    plaintext.zeroize();
    let job = match parsed {
        Ok(j) => j,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ErrResp {
                    error: "invalid_job_json",
                }),
            )
                .into_response();
        }
    };
    if validate_xmr_job_payload(&id_raw, &job).is_err() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrResp {
                error: "invalid_job_policy",
            }),
        )
            .into_response();
    }
    if job.mode == XmrRouteMode::SolXmrSol && !st.mode_b_enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrResp {
                error: "mode_b_not_yet_enabled",
            }),
        )
            .into_response();
    }
    if job.quantum_shielded_railgun && !st.quantum_shield_enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrResp {
                error: "quantum_shield_not_yet_enabled",
            }),
        )
            .into_response();
    }

    let Ok(sol_key) = st.enclave_sol_seed.derive_job_key(&id_raw) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrResp {
                error: "ingress_key_derive_failed",
            }),
        )
            .into_response();
    };
    let sol_addr = sol_key.address_base58();

    {
        let mut q = match st.pending_jobs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if q.contains_key(&id_raw) {
            return (
                StatusCode::CONFLICT,
                Json(ErrResp {
                    error: "duplicate_job_id",
                }),
            )
                .into_response();
        }
        if q.len() >= MAX_PENDING_IN_MEM_JOBS {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrResp {
                    error: "queue_capacity_reached",
                }),
            )
                .into_response();
        }
        q.insert(id_raw, ct.clone());
    }

    let mut sapphire_persisted = false;
    if let Some(sapphire) = st.sapphire.clone() {
        let ct_for_chain = ct.clone();
        let chain_res =
            tokio::task::spawn_blocking(move || sapphire.submit_job(&id_raw, &ct_for_chain)).await;
        match chain_res {
            Ok(Ok(_)) => {
                sapphire_persisted = true;
            }
            _ => {
                if let Ok(mut q) = st.pending_jobs.lock() {
                    q.remove(&id_raw);
                }
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrResp {
                        error: "sapphire_submit_failed",
                    }),
                )
                    .into_response();
            }
        }
    }

    if let Ok(mut cursors) = st.job_cursors.lock() {
        cursors
            .entry(id_raw)
            .or_insert(JobStepCursor::AwaitingDeposit);
    }

    (
        StatusCode::CREATED,
        Json(SubmitXmrJobResp {
            status: "queued",
            job_id: format!("0x{}", hex::encode(id_raw)),
            job_sol_ingress_addr: sol_addr,
            sapphire_persisted,
        }),
    )
        .into_response()
}

pub fn build_xmr_relay_router(state: XmrRelayState) -> Router {
    Router::new()
        .route("/v1/xmr/health", get(health).options(preflight))
        .route("/v1/xmr/jobs", post(submit_job).options(preflight))
        .route("/v1/xmr/jobs/:job_id", get(get_job_status).options(preflight))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}
