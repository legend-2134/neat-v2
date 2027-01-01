//! Zero-PII HTTPS relay for Neat v3.4 Native Monero (XMR) TDX Enclave:
//! - `GET /v1/xmr/health`: publishes enclave Hybrid PQ (`X25519` + `ML-KEM-768`) public keys,
//!   their on-chain Sapphire commitment `pq_pubkey_commitment`, queue contract, and real synced
//!   `basicswap_ready` status.
//! - `POST /v1/xmr/jobs`: fail-closed on `basicswap_ready == true`, verifies stateless SHA-256
//!   Hashcash PoW, socket-IP rate limit (no spoofable raw `X-Forwarded-For` bypass — fixes H-2),
//!   Hybrid PQ Envelope `v2` decryption + `validate_xmr_job_payload` + live Sapphire `submitJob`
//!   persistence BEFORE returning `job_sol_ingress_addr`, and removes persisted jobs from the
//!   in-memory deduplication map so `pending_jobs` NEVER locks out after 500 jobs (fixes C-7/C8).
//! - `GET /v1/xmr/jobs/:job_id`: returns strictly coarse opaque `{ status, stage, wal_epoch }`
//!   (`awaiting_deposit` / `processing` / `completed` / `aborted`) to prevent fine-grained timing
//!   correlation (fixes H-7).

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
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const XMR_POW_HEADER_NAME: &str = "x-neat-pow";
pub const XMR_POW_DOMAIN_PREFIX: &[u8] = b"neat-xmr-rofl-pow-v3:";
pub const DEFAULT_XMR_POW_BITS: u32 = 22;
pub const MIN_PROD_XMR_POW_BITS: u32 = 16;
pub const MAX_PENDING_QUEUE_CAPACITY: u64 = 500;
/// Tight envelope size cap for 4096B fixed-pad job payloads (closes 16 KiB spam bloat — P0-9).
pub const MAX_JOB_ENVELOPE_BYTES: usize = 5_350;
/// Maximum allowed supervisor heartbeat staleness before failing readiness (closes P1-11).
pub const WORKER_HEARTBEAT_STALE_SECS: u64 = 120;
const SEEN_JOB_ID_TTL_SECS: u64 = 3_600;
const SEEN_JOB_ID_MAX_ENTRIES: usize = 8_192;
const STATUS_CACHE_TTL_SECS: u64 = 10;
const STATUS_CACHE_MAX_ENTRIES: usize = 4_096;

static CACHED_PENDING_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn update_cached_pending_count(count: u64) {
    CACHED_PENDING_COUNT.store(count, Ordering::Relaxed);
}

/// Adaptive Hashcash PoW difficulty scaling up as pending queue fills (mirrors m374 — fixes XMR-P1-1!).
pub fn effective_pow_difficulty_bits(base_bits: u32) -> u32 {
    let pending = CACHED_PENDING_COUNT.load(Ordering::Relaxed);
    let bump = (pending / 100).min(6) as u32;
    base_bits.saturating_add(bump).min(28)
}

#[derive(Clone, Copy)]
struct CachedStatusEntry {
    status: &'static str,
    stage: &'static str,
    wal_epoch: u64,
    fetched_at: Instant,
}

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

    pub fn derive_leg1_refund_key(
        &self,
        job_id: &[u8; 32],
    ) -> Result<JobSolIngressKey, &'static str> {
        JobSolIngressKey::derive_leg1_refund(&self.0, job_id)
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
    /// In-flight submission dedup guard (released via RAII drop guard on return/cancel/panic).
    pub inflight_submits: Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>>,
    /// Recently accepted `job_id`s (15-min TTL) blocking zero-cost stateless PoW replay (fixes P0-9!).
    pub seen_job_ids: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    pub job_cursors: Arc<Mutex<HashMap<[u8; 32], JobStepCursor>>>,
    pub sapphire: Option<Arc<LiveSapphireQueueDriver>>,
    pub status_semaphore: Arc<Semaphore>,
    pub basicswap_ready: Arc<AtomicBool>,
    pub worker_last_heartbeat_unix: Arc<AtomicU64>,
    pub basicswap_diag: Arc<Mutex<String>>,
    pub last_worker_code: Arc<Mutex<String>>,
    pub require_basicswap_ready: bool,
    pub mode_b_enabled: bool,
    pub quantum_shield_enabled: bool,
}

struct InflightGuard {
    map: Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>>,
    job_id: [u8; 32],
    armed: bool,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if self.armed {
            if let Ok(mut q) = self.map.lock() {
                q.remove(&self.job_id);
            }
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_worker_healthy(st: &XmrRelayState) -> bool {
    if !st.require_basicswap_ready {
        return true;
    }
    let hb = st.worker_last_heartbeat_unix.load(Ordering::Relaxed);
    if hb == 0 {
        return false;
    }
    current_unix_secs().saturating_sub(hb) <= WORKER_HEARTBEAT_STALE_SECS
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
    neat_attest_ed25519_pubkey: String,
    pq_pubkey_commitment: String,
    sapphire_job_queue: Option<String>,
    basicswap_ready: bool,
    worker_healthy: bool,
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
    ingress_attestation_sig_hex: String,
    sapphire_persisted: bool,
}

#[derive(Serialize)]
struct XmrJobStatusResp {
    job_id: String,
    status: &'static str,
    stage: &'static str,
    wal_epoch: u64,
}

static JOB_LAST_DIAG: std::sync::OnceLock<Mutex<HashMap<[u8; 32], String>>> =
    std::sync::OnceLock::new();

/// Records a coarse non-PII worker diagnostic code keyed strictly by secret 256-bit `job_id`
/// (exposed ONLY on `GET /v1/xmr/jobs/:job_id`, NEVER on public `/v1/xmr/health`).
pub fn record_job_diag(job_id: [u8; 32], code: String) {
    let map = JOB_LAST_DIAG.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut g) = map.lock() {
        if g.len() >= 1024 && !g.contains_key(&job_id) {
            g.clear();
        }
        g.insert(job_id, code);
    }
}

#[allow(dead_code)]
fn lookup_job_diag(job_id: &[u8; 32]) -> Option<String> {
    JOB_LAST_DIAG
        .get()
        .and_then(|m| m.lock().ok())
        .and_then(|g| g.get(job_id).cloned())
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

/// Strictly coarse stage labels prevent sub-minute internal timing correlation (fixes H-7).
fn coarse_stage_label(cur: &JobStepCursor) -> &'static str {
    match cur {
        JobStepCursor::AwaitingDeposit => "awaiting_deposit",
        JobStepCursor::PendingFinalize { .. } => "processing",
        _ => "processing",
    }
}

async fn health(State(st): State<XmrRelayState>) -> Response {
    let mut modes = vec!["sol_to_xmr"];
    if st.mode_b_enabled {
        modes.push("sol_xmr_sol");
    }
    let worker_ok = is_worker_healthy(&st);
    let bs_ready = st.basicswap_ready.load(Ordering::Relaxed) && worker_ok;
    // Zero per-job FSM telemetry (`last_worker_code` / `basicswap_diag` stripped — fixes P0-8!)
    with_cors(
        Json(XmrHealthResp {
            status: if worker_ok { "ok" } else { "degraded" },
            version: "v3.10.0",
            envelope_version: PQ_HYBRID_ENVELOPE_VERSION,
            pq_kem: "ML-KEM-768+X25519+AES-256-GCM",
            pow_difficulty_bits: effective_pow_difficulty_bits(st.pow_difficulty_bits),
            neat_x25519_pubkey: format!(
                "0x{}",
                hex::encode(st.pq_keypair.public_key.x25519_public_key)
            ),
            neat_mlkem768_pubkey: format!(
                "0x{}",
                hex::encode(&st.pq_keypair.public_key.ml_kem768_public_key)
            ),
            neat_attest_ed25519_pubkey: format!(
                "0x{}",
                hex::encode(st.pq_keypair.attest_ed25519_pubkey)
            ),
            pq_pubkey_commitment: format!(
                "0x{}",
                hex::encode(st.pq_keypair.pq_pubkey_commitment())
            ),
            sapphire_job_queue: st.sapphire.as_ref().map(|s| s.contract_hex().to_string()),
            basicswap_ready: bs_ready,
            worker_healthy: worker_ok,
            supported_modes: modes,
            quantum_shield_enabled: st.quantum_shield_enabled,
            neat_treasury_sol: NEAT_TREASURY_SOL_ADDR,
            neat_burn_collector_sol: NEAT_BURN_COLLECTOR_SOL_ADDR,
            fee_bps_total: 50,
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

    static STATUS_CACHE: std::sync::OnceLock<Mutex<HashMap<[u8; 32], CachedStatusEntry>>> =
        std::sync::OnceLock::new();
    let cache_lock = STATUS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache_lock.lock() {
        if let Some(hit) = g.get(&id_raw) {
            if hit.fetched_at.elapsed().as_secs() < STATUS_CACHE_TTL_SECS {
                return Json(XmrJobStatusResp {
                    job_id: format!("0x{}", hex::encode(id_raw)),
                    status: hit.status,
                    stage: hit.stage,
                    wal_epoch: hit.wal_epoch,
                })
                .into_response();
            }
        }
    }

    let local_stage = st
        .job_cursors
        .lock()
        .ok()
        .and_then(|m| m.get(&id_raw).map(coarse_stage_label));

    if let Some(sapphire) = st.sapphire.clone() {
        let Ok(_permit) = st.status_semaphore.try_acquire() else {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrResp {
                    error: "status_busy",
                }),
            )
                .into_response();
        };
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
            // Strictly zero unauthenticated `diag`/`bs=` internals exposed (fixes XMR-P1-1!)
            if !matches!(status_str, "not_found" | "unknown") {
                if let Ok(mut g) = cache_lock.lock() {
                    if g.len() >= STATUS_CACHE_MAX_ENTRIES {
                        g.retain(|_, v| v.fetched_at.elapsed().as_secs() < STATUS_CACHE_TTL_SECS);
                        if g.len() >= STATUS_CACHE_MAX_ENTRIES {
                            g.clear();
                        }
                    }
                    g.insert(
                        id_raw,
                        CachedStatusEntry {
                            status: status_str,
                            stage,
                            wal_epoch: info.latest_transcript_epoch,
                            fetched_at: Instant::now(),
                        },
                    );
                }
            }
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
        .inflight_submits
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&id_raw));
    Json(XmrJobStatusResp {
        job_id: format!("0x{}", hex::encode(id_raw)),
        status: if in_mem { "pending" } else { "not_found" },
        stage: local_stage.unwrap_or(if in_mem {
            "awaiting_deposit"
        } else {
            "not_found"
        }),
        wal_epoch: 0,
    })
    .into_response()
}

async fn submit_job(
    State(st): State<XmrRelayState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(req): Json<SubmitXmrJobReq>,
) -> Response {
    let client_key = peer
        .map(|ConnectInfo(addr)| addr.ip().to_string())
        .unwrap_or_else(|| "direct".to_string());
    with_cors(submit_job_inner(st, &client_key, headers, req).await)
}

async fn submit_job_inner(
    st: XmrRelayState,
    client_key: &str,
    headers: HeaderMap,
    req: SubmitXmrJobReq,
) -> Response {
    // Fail closed if supervisor worker thread stalled OR BasicSwap is not synced & ready (P1-11)
    if st.require_basicswap_ready && !is_worker_healthy(&st) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrResp {
                error: "worker_stalled",
            }),
        )
            .into_response();
    }
    if st.require_basicswap_ready && !st.basicswap_ready.load(Ordering::Relaxed) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrResp {
                error: "basicswap_not_ready",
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
                && b.len() <= MAX_JOB_ENVELOPE_BYTES.min(MAX_SEALED_PAYLOAD_BYTES)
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

    // Verify adaptive Hashcash PoW BEFORE decrypt/rate-limiting (mirrors m374 — fixes XMR-P1-1!)
    let req_pow_bits = effective_pow_difficulty_bits(st.pow_difficulty_bits);
    let pow_nonce = headers
        .get(XMR_POW_HEADER_NAME)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if !verify_xmr_pow(&id_raw, &ct, pow_nonce, req_pow_bits) {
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
    let allowed = match st.rate_limiter.lock() {
        Ok(mut rl) => rl.allow(client_key),
        Err(poisoned) => poisoned.into_inner().allow(client_key),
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
    // Mode A currently supports LTC/BTC (`xmr_swap_1` direct destination_address redeem)
    if !matches!(job.preferred_bridge_coin.as_str(), "LTC" | "BTC") {
        return (
            StatusCode::BAD_REQUEST,
            Json(ErrResp {
                error: "unsupported_bridge_coin_use_ltc_or_btc",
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

    // Block zero-cost stateless PoW replay BEFORE touching Sapphire gas (fixes P0-9!)
    {
        let mut seen = match st.seen_job_ids.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        if let Some(&ts) = seen.get(&id_raw) {
            if now.duration_since(ts).as_secs() < SEEN_JOB_ID_TTL_SECS {
                return (
                    StatusCode::CONFLICT,
                    Json(ErrResp {
                        error: "duplicate_job_id",
                    }),
                )
                    .into_response();
            }
        }
        if seen.len() >= SEEN_JOB_ID_MAX_ENTRIES {
            let ttl = Duration::from_secs(SEEN_JOB_ID_TTL_SECS);
            seen.retain(|_, ts| now.duration_since(*ts) < ttl);
            if seen.len() >= SEEN_JOB_ID_MAX_ENTRIES {
                seen.clear();
            }
        }
    }

    // Bound concurrent POST /v1/xmr/jobs blocking tasks so floods cannot starve Tokio pool (fixes B-7!)
    static SUBMIT_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let _submit_permit = match SUBMIT_SEM
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(8)))
        .clone()
        .try_acquire_owned()
    {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ErrResp {
                    error: "submit_busy",
                }),
            )
                .into_response();
        }
    };

    // Fail-closed Sapphire live queue capacity check (fixes P0-9 / Codex DoS finding!)
    if let Some(sapphire_cap) = st.sapphire.clone() {
        let cap_check = tokio::task::spawn_blocking(move || sapphire_cap.pending_count()).await;
        match cap_check {
            Ok(Ok(cnt)) if cnt >= MAX_PENDING_QUEUE_CAPACITY => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrResp {
                        error: "queue_capacity_reached",
                    }),
                )
                    .into_response();
            }
            Ok(Ok(_)) => {}
            _ => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(ErrResp {
                        error: "queue_capacity_unknown",
                    }),
                )
                    .into_response();
            }
        }
    }

    let mut inflight_guard = {
        let mut q = match st.inflight_submits.lock() {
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
        if q.len() >= MAX_PENDING_QUEUE_CAPACITY as usize {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(ErrResp {
                    error: "queue_capacity_reached",
                }),
            )
                .into_response();
        }
        q.insert(id_raw, ct.clone());
        InflightGuard {
            map: Arc::clone(&st.inflight_submits),
            job_id: id_raw,
            armed: true,
        }
    };

    let mut sapphire_persisted = false;
    if let Some(sapphire) = st.sapphire.clone() {
        // Pre-check on-chain status so replayed old jobIds don't burn ROSE on DuplicateJob reverts!
        let sapphire_chk = Arc::clone(&sapphire);
        let status_chk =
            tokio::task::spawn_blocking(move || sapphire_chk.get_job_status_info(&id_raw)).await;
        if let Ok(Ok(info)) = status_chk {
            if info.status != XMR_STATUS_NONE {
                if let Ok(mut seen) = st.seen_job_ids.lock() {
                    seen.insert(id_raw, Instant::now());
                }
                return (
                    StatusCode::CONFLICT,
                    Json(ErrResp {
                        error: "duplicate_job_id",
                    }),
                )
                    .into_response();
            }
        }
        let ct_for_chain = ct.clone();
        let chain_res =
            tokio::task::spawn_blocking(move || sapphire.submit_job(&id_raw, &ct_for_chain)).await;
        // Drop RAII guard immediately once Sapphire call completes
        drop(inflight_guard);
        match chain_res {
            Ok(Ok(_)) => {
                sapphire_persisted = true;
            }
            _ => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(ErrResp {
                        error: "sapphire_submit_failed",
                    }),
                )
                    .into_response();
            }
        }
    } else {
        // Local dev mock mode without Sapphire keeps entry in inflight_submits for status lookup
        inflight_guard.armed = false;
    }

    if let Ok(mut seen) = st.seen_job_ids.lock() {
        seen.insert(id_raw, Instant::now());
    }

    if let Ok(mut cursors) = st.job_cursors.lock() {
        cursors
            .entry(id_raw)
            .or_insert(JobStepCursor::AwaitingDeposit);
    }

    let attest_sig = st.pq_keypair.sign_ingress_attestation(&id_raw, &sol_addr);

    (
        StatusCode::CREATED,
        Json(SubmitXmrJobResp {
            status: "queued",
            job_id: format!("0x{}", hex::encode(id_raw)),
            job_sol_ingress_addr: sol_addr,
            ingress_attestation_sig_hex: format!("0x{}", hex::encode(attest_sig)),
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
