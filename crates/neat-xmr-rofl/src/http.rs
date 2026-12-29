//! Zero-PII HTTPS relay for Neat v3.2 Native Monero (XMR) TDX Enclave:
//! - `GET /v1/xmr/health`: publishes enclave Hybrid PQ (`X25519` + `ML-KEM-768`) public keys and
//!   their on-chain Sapphire commitment `pq_pubkey_commitment`.
//! - `POST /v1/xmr/jobs`: verifies stateless SHA-256 Hashcash PoW, bounded hashed per-IP rate
//!   limit, Hybrid PQ Envelope `v2` decryption + `validate_xmr_job_payload` BEFORE returning the
//!   job's deterministic `job_sol_ingress_addr` (eliminates garbage-ciphertext DoS & ingress oracle).

use crate::pq_crypto::{
    open_hybrid_pq_bytes, HybridPqKeypair, PqEnvelopeContext, MAX_SEALED_PAYLOAD_BYTES,
    PQ_HYBRID_ENVELOPE_VERSION, PQ_HYBRID_OVERHEAD_BYTES,
};
use crate::sol_splitter::{
    JobSolIngressKey, NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TREASURY_SOL_ADDR,
};
use crate::wal::{validate_xmr_job_payload, XmrJobPayload};
use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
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
            // Bounded eviction of oldest half instead of wiping all rate-limit buckets (Neon H4)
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
}

#[derive(Serialize)]
struct XmrHealthResp {
    status: &'static str,
    envelope_version: u8,
    pq_kem: &'static str,
    pow_difficulty_bits: u32,
    neat_x25519_pubkey: String,
    neat_mlkem768_pubkey: String,
    pq_pubkey_commitment: String,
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

async fn health(State(st): State<XmrRelayState>) -> Response {
    with_cors(
        Json(XmrHealthResp {
            status: "ok",
            envelope_version: PQ_HYBRID_ENVELOPE_VERSION,
            pq_kem: "ML-KEM-768+X25519+AES-256-GCM",
            pow_difficulty_bits: st.pow_difficulty_bits,
            neat_x25519_pubkey: format!("0x{}", hex::encode(st.pq_keypair.public_key.x25519_public_key)),
            neat_mlkem768_pubkey: format!(
                "0x{}",
                hex::encode(&st.pq_keypair.public_key.ml_kem768_public_key)
            ),
            pq_pubkey_commitment: format!("0x{}", hex::encode(st.pq_keypair.pq_pubkey_commitment())),
            neat_treasury_sol: NEAT_TREASURY_SOL_ADDR,
            neat_burn_collector_sol: NEAT_BURN_COLLECTOR_SOL_ADDR,
            fee_bps_total: 30,
        })
        .into_response(),
    )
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
    // Use rightmost X-Forwarded-For hop added by reverse proxy (blocks attacker-spoofed leftmost IP)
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

    // HARD AUTHENTICATION GATE (Neon C2 & H4 + Claude M3): decrypt Hybrid PQ ciphertext with
    // strict `PqEnvelopeContext::Job` domain separation BEFORE accepting or returning ingress addr!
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
        q.insert(id_raw, ct);
    }

    (
        StatusCode::CREATED,
        Json(SubmitXmrJobResp {
            status: "queued",
            job_id: format!("0x{}", hex::encode(id_raw)),
            job_sol_ingress_addr: sol_addr,
        }),
    )
        .into_response()
}

pub fn build_xmr_relay_router(state: XmrRelayState) -> Router {
    Router::new()
        .route("/v1/xmr/health", get(health).options(preflight))
        .route("/v1/xmr/jobs", post(submit_job).options(preflight))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}
