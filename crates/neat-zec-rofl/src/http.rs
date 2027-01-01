//! Hardened Axum HTTP Relay API for `neat-zec-rofl`:
//! - `GET /v1/zec/health` (zero PII, publishes Hybrid PQ pubkeys, Ed25519 attest pubkey, commitment, readiness)
//! - `POST /v1/zec/jobs` (22-bit PoW, replay cache, RAII inflight guard, Deoxys-II `pendingCount < 500` gate)
//! - `GET /v1/zec/jobs/:job_id` (coarse status/stage labels only)

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path as AxumPath, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, options, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::drivers::LiveSapphireZecDriver;
use crate::pq_crypto::{
    validate_zec_job_payload, verify_pow_header, HybridPqKeypair, PqEnvelopeContext, ZecJobPayload,
    MAX_SEALED_PAYLOAD_BYTES, PQ_HYBRID_ENVELOPE_VERSION,
};
use crate::sapphire_queue::{XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED, XMR_STATUS_PENDING};
use crate::sol_splitter::{
    EnclaveSolIngressSeed, NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TOTAL_FEE_BPS, NEAT_TREASURY_SOL_ADDR,
};
use crate::worker::ZecJobCursor;

const MAX_PENDING_QUEUE_CAPACITY: u64 = 500;
const SEEN_JOB_ID_TTL_SECS: u64 = 3600;
const SEEN_JOB_ID_MAX_ENTRIES: usize = 8192;
const STATUS_CACHE_TTL_SECS: u64 = 10;
const STATUS_CACHE_MAX_ENTRIES: usize = 4096;

static CACHED_PENDING_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn update_cached_pending_count(count: u64) {
    CACHED_PENDING_COUNT.store(count, Ordering::Relaxed);
}

/// Adaptive Hashcash PoW difficulty scaling up as pending queue fills (mitigates 500-job queue fill DoS).
pub fn effective_pow_difficulty_bits(base_bits: u32) -> u32 {
    let pending = CACHED_PENDING_COUNT.load(Ordering::Relaxed);
    let bump = (pending / 100).min(6) as u32;
    base_bits.saturating_add(bump).min(28)
}

struct IpTokenBucket {
    buckets: HashMap<[u8; 32], (f64, Instant)>,
    burst: f64,
    refill_per_sec: f64,
}

impl IpTokenBucket {
    fn new(burst: f64, refill_per_sec: f64) -> Self {
        Self {
            buckets: HashMap::new(),
            burst,
            refill_per_sec,
        }
    }

    fn allow(&mut self, ip: IpAddr) -> bool {
        use sha2::{Digest, Sha256};
        let key: [u8; 32] = Sha256::digest(ip.to_string().as_bytes()).into();
        let now = Instant::now();
        if self.buckets.len() > 8192 {
            self.buckets.retain(|_, (_, ts)| now.duration_since(*ts).as_secs() < 600);
            if self.buckets.len() > 8192 {
                self.buckets.clear();
            }
        }
        let entry = self.buckets.entry(key).or_insert((self.burst, now));
        let dt = now.duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + dt * self.refill_per_sec).min(self.burst);
        entry.1 = now;
        if entry.0 >= 1.0 {
            entry.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy)]
struct CachedStatusEntry {
    status: &'static str,
    stage: &'static str,
    wal_epoch: u64,
    fetched_at: Instant,
}

#[derive(Clone)]
pub struct ZecRelayState {
    pub pq_keypair: Arc<HybridPqKeypair>,
    pub enclave_sol_seed: Arc<EnclaveSolIngressSeed>,
    pub pow_difficulty_bits: u32,
    pub inflight_submits: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    pub seen_job_ids: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    pub job_cursors: Arc<Mutex<HashMap<[u8; 32], ZecJobCursor>>>,
    pub sapphire: Option<Arc<LiveSapphireZecDriver>>,
    pub zingo_ready: Arc<AtomicBool>,
    pub worker_last_heartbeat_unix: Arc<AtomicU64>,
    pub exit_gas_sponsor_sol: String,
    pub mode_b_enabled: bool,
    pub solana_rpc_urls: Vec<String>,
    pub helius_registry_snapshot: crate::helius_ring::HeliusRegistrySnapshot,
}

#[derive(Serialize)]
struct ZecHealthResp {
    status: &'static str,
    version: &'static str,
    pool: &'static str,
    envelope_version: u8,
    pq_kem: &'static str,
    pow_difficulty_bits: u32,
    neat_x25519_pubkey: String,
    neat_mlkem768_pubkey: String,
    neat_attest_ed25519_pubkey: String,
    pq_pubkey_commitment: String,
    sapphire_job_queue: Option<String>,
    zingo_ready: bool,
    worker_healthy: bool,
    supported_modes: Vec<&'static str>,
    neat_treasury_sol: &'static str,
    neat_burn_collector_sol: &'static str,
    exit_gas_sponsor_sol: String,
    fee_bps_total: u64,
    helius_ring_exit_enabled: bool,
    helius_ring_tdx_quorum: bool,
}

#[derive(Deserialize)]
pub struct SubmitZecJobReq {
    pub job_id: String,
    pub encrypted_payload_hex: String,
}

#[derive(Serialize)]
struct SubmitZecJobResp {
    status: &'static str,
    job_id: String,
    job_sol_ingress_addr: String,
    ingress_attestation_sig_hex: String,
    sapphire_persisted: bool,
}

#[derive(Serialize)]
struct ZecJobStatusResp {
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
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    h.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("content-type, x-neat-pow"));
    resp
}

async fn preflight() -> Response {
    with_cors(StatusCode::NO_CONTENT.into_response())
}

fn is_worker_healthy(st: &ZecRelayState) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = st.worker_last_heartbeat_unix.load(Ordering::Relaxed);
    last > 0 && now.saturating_sub(last) <= 120
}

fn parse_bytes32_hex(s: &str) -> Result<[u8; 32], &'static str> {
    let raw = hex::decode(s.trim().trim_start_matches("0x")).map_err(|_| "bad_hex")?;
    if raw.len() != 32 {
        return Err("bad_len");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

async fn health(State(st): State<ZecRelayState>) -> Response {
    let mut modes = vec!["sol_to_zec"];
    if st.mode_b_enabled {
        modes.push("sol_zec_sol");
    }
    let worker_ok = is_worker_healthy(&st);
    let zingo_ok = st.zingo_ready.load(Ordering::Relaxed) && worker_ok;
    with_cors(
        Json(ZecHealthResp {
            status: if worker_ok { "ok" } else { "degraded" },
            version: "v4.8.0-ironwood-helius",
            pool: "zcash-ironwood-nu8",
            envelope_version: PQ_HYBRID_ENVELOPE_VERSION,
            pq_kem: "ML-KEM-768+X25519+AES-256-GCM",
            pow_difficulty_bits: effective_pow_difficulty_bits(st.pow_difficulty_bits),
            neat_x25519_pubkey: format!("0x{}", hex::encode(st.pq_keypair.public_key.x25519_public_key)),
            neat_mlkem768_pubkey: format!("0x{}", hex::encode(&st.pq_keypair.public_key.ml_kem768_public_key)),
            neat_attest_ed25519_pubkey: format!("0x{}", hex::encode(st.pq_keypair.attest_ed25519_pubkey)),
            pq_pubkey_commitment: format!("0x{}", hex::encode(st.pq_keypair.pq_pubkey_commitment())),
            sapphire_job_queue: st.sapphire.as_ref().map(|s| s.contract_hex().to_string()),
            zingo_ready: zingo_ok,
            worker_healthy: worker_ok,
            supported_modes: modes,
            neat_treasury_sol: NEAT_TREASURY_SOL_ADDR,
            neat_burn_collector_sol: NEAT_BURN_COLLECTOR_SOL_ADDR,
            exit_gas_sponsor_sol: st.exit_gas_sponsor_sol.clone(),
            fee_bps_total: NEAT_TOTAL_FEE_BPS,
            helius_ring_exit_enabled: st.mode_b_enabled,
            helius_ring_tdx_quorum: st.mode_b_enabled,
        })
        .into_response(),
    )
}

struct InflightGuard {
    map: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    job_id: [u8; 32],
}
impl Drop for InflightGuard {
    fn drop(&mut self) {
        if let Ok(mut g) = self.map.lock() {
            g.remove(&self.job_id);
        }
    }
}

async fn submit_job(
    State(st): State<ZecRelayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SubmitZecJobReq>,
) -> Response {
    if !is_worker_healthy(&st) || !st.zingo_ready.load(Ordering::Relaxed) {
        return with_cors((StatusCode::SERVICE_UNAVAILABLE, Json(ErrResp { error: "enclave_not_ready" })).into_response());
    }
    let Ok(id_raw) = parse_bytes32_hex(&req.job_id) else {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "invalid_job_id" })).into_response());
    };
    let Ok(ct_bytes) = hex::decode(req.encrypted_payload_hex.trim().trim_start_matches("0x")) else {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "invalid_payload_hex" })).into_response());
    };
    if ct_bytes.len() > MAX_SEALED_PAYLOAD_BYTES {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "payload_too_large" })).into_response());
    }
    let req_pow_bits = effective_pow_difficulty_bits(st.pow_difficulty_bits);
    let pow_hdr = headers.get("x-neat-pow").and_then(|v| v.to_str().ok()).unwrap_or("");
    if verify_pow_header(&id_raw, &ct_bytes, pow_hdr, req_pow_bits).is_err() {
        return with_cors((StatusCode::TOO_MANY_REQUESTS, Json(ErrResp { error: "invalid_pow" })).into_response());
    }
    static SUBMIT_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let Ok(_submit_permit) = SUBMIT_SEM
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(8)))
        .clone()
        .try_acquire_owned()
    else {
        return with_cors((StatusCode::TOO_MANY_REQUESTS, Json(ErrResp { error: "submit_busy" })).into_response());
    };

    let Ok(mut plain) = st.pq_keypair.open_hybrid_pq(&id_raw, &ct_bytes, PqEnvelopeContext::Job) else {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "pq_decrypt_failed" })).into_response());
    };
    let parsed: Result<ZecJobPayload, _> = serde_json::from_slice(&plain);
    plain.zeroize();
    let Ok(job) = parsed else {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "invalid_job_json" })).into_response());
    };
    if validate_zec_job_payload(&id_raw, &job).is_err() {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "invalid_job_policy" })).into_response());
    }
    // Proxy-safe submit rate guard placed AFTER PQ decrypt + policy validation (kills single-proxy-IP DoS ZEC-P1-1!)
    static SUBMIT_RL: std::sync::OnceLock<Mutex<IpTokenBucket>> = std::sync::OnceLock::new();
    let allowed = SUBMIT_RL
        .get_or_init(|| Mutex::new(IpTokenBucket::new(120.0, 5.0)))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(addr.ip());
    if !allowed {
        return with_cors((StatusCode::TOO_MANY_REQUESTS, Json(ErrResp { error: "rate_limited" })).into_response());
    }
    if job.mode == crate::planner::ZecRouteMode::SolZecSol && !st.mode_b_enabled {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "mode_b_disabled" })).into_response());
    }
    // Reject legacy client-supplied owner_hash on NEW submissions (P0-1) and require payload v2 for Helius (P1-3)
    if job.helius_ring_owner_hash_hex.is_some() {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "client_owner_hash_forbidden" })).into_response());
    }
    if job.exit_to_helius_ring && job.version < 2 {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "helius_requires_payload_v2" })).into_response());
    }

    // Replay guard
    {
        let mut seen = st.seen_job_ids.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(&ts) = seen.get(&id_raw) {
            if now.duration_since(ts).as_secs() < SEEN_JOB_ID_TTL_SECS {
                return with_cors((StatusCode::CONFLICT, Json(ErrResp { error: "duplicate_job_id" })).into_response());
            }
        }
        if seen.len() >= SEEN_JOB_ID_MAX_ENTRIES {
            seen.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(SEEN_JOB_ID_TTL_SECS));
            if seen.len() >= SEEN_JOB_ID_MAX_ENTRIES {
                seen.clear();
            }
        }
    }

    // Fail-closed Sapphire capacity check
    if let Some(sap_cap) = st.sapphire.clone() {
        match tokio::task::spawn_blocking(move || sap_cap.pending_count()).await {
            Ok(Ok(cnt)) if cnt >= MAX_PENDING_QUEUE_CAPACITY => {
                return with_cors((StatusCode::SERVICE_UNAVAILABLE, Json(ErrResp { error: "queue_capacity_reached" })).into_response());
            }
            Ok(Ok(_)) => {}
            _ => {
                return with_cors((StatusCode::SERVICE_UNAVAILABLE, Json(ErrResp { error: "queue_capacity_unknown" })).into_response());
            }
        }
    }

    // Inflight dedup with RAII guard
    {
        let mut inf = st.inflight_submits.lock().unwrap_or_else(|e| e.into_inner());
        if inf.contains_key(&id_raw) {
            return with_cors((StatusCode::CONFLICT, Json(ErrResp { error: "job_submit_in_flight" })).into_response());
        }
        inf.insert(id_raw, Instant::now());
    }
    let _guard = InflightGuard {
        map: Arc::clone(&st.inflight_submits),
        job_id: id_raw,
    };

    // Oblivious in-RAM Helius registry check AFTER replay/capacity/inflight guards:
    // ZERO outbound per-destination Solana RPC at submit time (kills P1-4 DoS & P1-5 RPC timing oracle!).
    if job.exit_to_helius_ring {
        let Some(dest_sol) = job.dest_sol_address.as_deref() else {
            return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "missing_dest_sol_address" })).into_response());
        };
        let Ok(dest_pk) = crate::sol_splitter::decode_solana_pubkey(dest_sol) else {
            return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "invalid_dest_sol_address" })).into_response());
        };
        let snap_guard = st
            .helius_registry_snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner());
        match snap_guard.as_ref() {
            None => {
                return with_cors((StatusCode::SERVICE_UNAVAILABLE, Json(ErrResp { error: "helius_registry_syncing" })).into_response());
            }
            Some(set) if !set.contains(&dest_pk) => {
                return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "helius_recipient_not_registered" })).into_response());
            }
            Some(_) => {}
        }
    }

    let Ok(sol_key) = st.enclave_sol_seed.derive_job_key(&id_raw) else {
        return with_cors((StatusCode::INTERNAL_SERVER_ERROR, Json(ErrResp { error: "ingress_key_derive_failed" })).into_response());
    };
    let sol_addr = sol_key.address_base58();
    let attest_sig = st.pq_keypair.sign_ingress_attestation(&id_raw, &sol_key.pubkey_bytes);

    let mut persisted = false;
    if let Some(sap) = st.sapphire.clone() {
        let ct_clone = ct_bytes.clone();
        match tokio::task::spawn_blocking(move || sap.submit_job(&id_raw, &ct_clone)).await {
            Ok(Ok(_)) => persisted = true,
            _ => {
                return with_cors((StatusCode::BAD_GATEWAY, Json(ErrResp { error: "sapphire_submit_failed" })).into_response());
            }
        }
    }

    if let Ok(mut seen) = st.seen_job_ids.lock() {
        seen.insert(id_raw, Instant::now());
    }
    if let Ok(mut cur) = st.job_cursors.lock() {
        cur.entry(id_raw).or_insert(ZecJobCursor::AwaitingDeposit);
    }

    with_cors(
        (
            StatusCode::CREATED,
            Json(SubmitZecJobResp {
                status: "queued",
                job_id: format!("0x{}", hex::encode(id_raw)),
                job_sol_ingress_addr: sol_addr,
                ingress_attestation_sig_hex: format!("0x{}", hex::encode(attest_sig)),
                sapphire_persisted: persisted,
            }),
        )
            .into_response(),
    )
}

async fn get_job_status(
    State(st): State<ZecRelayState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    AxumPath(job_id_str): AxumPath<String>,
) -> Response {
    let Ok(id_raw) = parse_bytes32_hex(&job_id_str) else {
        return with_cors((StatusCode::BAD_REQUEST, Json(ErrResp { error: "invalid_job_id" })).into_response());
    };

    // Proxy-safe status rate guard (behind ROFL terminate-tls single proxy IP!) + 10s cache + 16-permit sem (fixes ZEC-P1-1!)
    static STATUS_RL: std::sync::OnceLock<Mutex<IpTokenBucket>> = std::sync::OnceLock::new();
    let allowed = STATUS_RL
        .get_or_init(|| Mutex::new(IpTokenBucket::new(300.0, 60.0)))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(addr.ip());
    if !allowed {
        return with_cors((StatusCode::TOO_MANY_REQUESTS, Json(ErrResp { error: "status_rate_limited" })).into_response());
    }

    static STATUS_CACHE: std::sync::OnceLock<Mutex<HashMap<[u8; 32], CachedStatusEntry>>> =
        std::sync::OnceLock::new();
    let cache_lock = STATUS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache_lock.lock() {
        if let Some(hit) = g.get(&id_raw) {
            if hit.fetched_at.elapsed().as_secs() < STATUS_CACHE_TTL_SECS {
                return with_cors(
                    Json(ZecJobStatusResp {
                        job_id: format!("0x{}", hex::encode(id_raw)),
                        status: hit.status,
                        stage: hit.stage,
                        wal_epoch: hit.wal_epoch,
                    })
                    .into_response(),
                );
            }
        }
    }

    let local_stage = st
        .job_cursors
        .lock()
        .ok()
        .and_then(|g| g.get(&id_raw).cloned())
        .map(|c| match c {
            ZecJobCursor::AwaitingDeposit => "awaiting_deposit",
            _ => "processing",
        })
        .unwrap_or("awaiting_deposit");

    if let Some(sap) = st.sapphire.clone() {
        static STATUS_SEM: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
        let Ok(_permit) = STATUS_SEM
            .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(16)))
            .clone()
            .try_acquire_owned()
        else {
            return with_cors((StatusCode::TOO_MANY_REQUESTS, Json(ErrResp { error: "status_busy" })).into_response());
        };
        match tokio::task::spawn_blocking(move || sap.get_job_status_info(&id_raw)).await {
            Ok(Ok(info)) => {
                let (status, stage) = match info.status {
                    XMR_STATUS_PENDING => ("pending", local_stage),
                    XMR_STATUS_COMPLETED => ("completed", "completed"),
                    XMR_STATUS_ABORTED_TO_ORIGIN => ("aborted", "aborted"),
                    _ => ("unknown", "unknown"),
                };
                if status != "unknown" {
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
                                status,
                                stage,
                                wal_epoch: info.latest_transcript_epoch,
                                fetched_at: Instant::now(),
                            },
                        );
                    }
                }
                return with_cors(
                    Json(ZecJobStatusResp {
                        job_id: format!("0x{}", hex::encode(id_raw)),
                        status,
                        stage,
                        wal_epoch: info.latest_transcript_epoch,
                    })
                    .into_response(),
                );
            }
            _ => {
                return with_cors((StatusCode::SERVICE_UNAVAILABLE, Json(ErrResp { error: "sapphire_status_unavailable" })).into_response());
            }
        }
    }
    with_cors(
        Json(ZecJobStatusResp {
            job_id: format!("0x{}", hex::encode(id_raw)),
            status: "pending",
            stage: local_stage,
            wal_epoch: 0,
        })
        .into_response(),
    )
}

pub fn build_zec_relay_router(state: ZecRelayState) -> Router {
    let _unused: Option<IpAddr> = None;
    Router::new()
        .route("/v1/zec/health", get(health))
        .route("/v1/zec/jobs", post(submit_job))
        .route("/v1/zec/jobs", options(preflight))
        .route("/v1/zec/jobs/:job_id", get(get_job_status))
        .route("/v1/zec/jobs/:job_id", options(preflight))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}
