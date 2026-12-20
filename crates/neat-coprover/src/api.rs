//! Axum HTTP/TLS API for `neat-coprover` (`POST /v1/jobs`, `GET /v1/jobs/:id`, `GET /health`).

use crate::config::{MIN_DWELL_SECS, RAILGUN_01X02_VKEY_IPFS, RAILGUN_SMART_WALLET_HEX};
use crate::store::{JobStore, StoreError};
use crate::types::{JobStatusView, SubmitJobRequest};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone)]
pub struct ApiState {
    pub party_id: u8,
    pub store: JobStore,
    pub allow_short_dwell: bool,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    party_id: u8,
    railgun_contract: &'static str,
    vkey_01x02_ipfs: &'static str,
    min_dwell_secs: u64,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs()
}

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/jobs", post(submit_job))
        .route("/v1/jobs/{job_id}", get(get_job))
        .with_state(state)
}

async fn health(State(st): State<ApiState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        party_id: st.party_id,
        railgun_contract: RAILGUN_SMART_WALLET_HEX,
        vkey_01x02_ipfs: RAILGUN_01X02_VKEY_IPFS,
        min_dwell_secs: MIN_DWELL_SECS,
    })
}

async fn submit_job(
    State(st): State<ApiState>,
    Json(req): Json<SubmitJobRequest>,
) -> Response {
    let now = now_unix();
    if let Err(msg) = req.validate(now, st.allow_short_dwell) {
        return (StatusCode::BAD_REQUEST, Json(ErrorBody { error: msg })).into_response();
    }

    match st.store.insert_job(&req, now) {
        Ok(stored) => (StatusCode::CREATED, Json(stored.to_status_view())).into_response(),
        Err(StoreError::DuplicateJob(id)) => (
            StatusCode::CONFLICT,
            Json(ErrorBody {
                error: format!("job already exists: {id}"),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn get_job(State(st): State<ApiState>, Path(job_id): Path<String>) -> Response {
    match st.store.get_job(&job_id) {
        Ok(Some(stored)) => {
            let view: JobStatusView = stored.to_status_view();
            (StatusCode::OK, Json(view)).into_response()
        }
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(ErrorBody {
                error: format!("job not found: {job_id}"),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorBody {
                error: e.to_string(),
            }),
        )
            .into_response(),
    }
}
