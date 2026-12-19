//! axum HTTP layer. Bodies are parsed by hand so every error is a JSON [`ErrorBody`].

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;

use crate::board::{BResult, Board, BoardError};
use crate::wire::*;

pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

#[derive(Clone)]
pub struct AppState {
    pub board: Arc<Board>,
    /// Use the left-most `X-Forwarded-For` entry as the client IP (only behind a trusted proxy).
    pub trust_forwarded_for: bool,
    pub clock: Clock,
}

pub struct ApiError(pub BoardError);

impl From<BoardError> for ApiError {
    fn from(e: BoardError) -> Self {
        ApiError(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            BoardError::BadRequest(_) => StatusCode::BAD_REQUEST,
            BoardError::BadSignature(_) => StatusCode::UNAUTHORIZED,
            BoardError::Forbidden(_) => StatusCode::FORBIDDEN,
            BoardError::NotFound => StatusCode::NOT_FOUND,
            BoardError::Conflict(_) | BoardError::WrongRound(_) => StatusCode::CONFLICT,
            BoardError::SecretRejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
            BoardError::Underfunded(_) => StatusCode::PAYMENT_REQUIRED,
            BoardError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            BoardError::Upstream(_) => StatusCode::BAD_GATEWAY,
            BoardError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        let body = ErrorBody { error: self.0.code().to_string(), message: self.0.to_string() };
        (status, Json(body)).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// Client IP from the socket (or `X-Forwarded-For` when trusted). `unknown` when absent
/// (e.g. in-process tests).
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> Result<Self, Self::Rejection> {
        if st.trust_forwarded_for {
            if let Some(ip) = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            {
                return Ok(ClientIp(ip));
            }
        }
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_else(|| "unknown".into());
        Ok(ClientIp(ip))
    }
}

fn parse_body<T: DeserializeOwned>(b: &Bytes) -> ApiResult<T> {
    serde_json::from_slice(b).map_err(|e| ApiError(BoardError::BadRequest(format!("invalid JSON body: {e}"))))
}

async fn run<T: Send + 'static>(
    st: &AppState,
    f: impl FnOnce(&Board, u64) -> BResult<T> + Send + 'static,
) -> ApiResult<T> {
    let board = st.board.clone();
    let now = (st.clock)();
    tokio::task::spawn_blocking(move || f(&board, now))
        .await
        .map_err(|e| ApiError(BoardError::Internal(e.to_string())))?
        .map_err(ApiError)
}

async fn limit(st: &AppState, ip: &str, write: bool) -> ApiResult<()> {
    let ip = ip.to_string();
    run(st, move |b, now| b.limit_ip(&ip, write, now)).await
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/otc/health", get(health))
        .route("/api/otc/offers", get(list_offers).post(post_offer))
        .route("/api/otc/offers/{id}", get(get_offer).delete(delete_offer))
        .route("/api/otc/swaps", get(list_swaps).post(take_offer))
        .route("/api/otc/swaps/{swap_id}", get(get_swap))
        .route("/api/otc/swaps/{swap_id}/messages", get(get_messages).post(post_message))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .with_state(state)
}

async fn health(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "ok": true,
        "program_id": st.board.cfg.program_id.to_string(),
        "schema_version": crate::db::SCHEMA_VERSION,
        "now_unix": (st.clock)(),
    }))
}

#[derive(Deserialize)]
struct OffersQuery {
    side: Option<String>,
}

async fn list_offers(State(st): State<AppState>, ip: ClientIp, Query(q): Query<OffersQuery>) -> ApiResult<Response> {
    limit(&st, &ip.0, false).await?;
    let side = match q.side.as_deref() {
        None | Some("") => None,
        Some(s) => Some(Side::parse(s).map_err(BoardError::from)?),
    };
    let offers = run(&st, move |b, now| b.list_offers(side, now)).await?;
    Ok(Json(json!({ "offers": offers })).into_response())
}

async fn post_offer(State(st): State<AppState>, ip: ClientIp, body: Bytes) -> ApiResult<Response> {
    limit(&st, &ip.0, true).await?;
    let offer: Offer = parse_body(&body)?;
    let v = run(&st, move |b, now| b.post_offer(&offer, now)).await?;
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

async fn get_offer(State(st): State<AppState>, ip: ClientIp, Path(id): Path<String>) -> ApiResult<Json<OfferView>> {
    limit(&st, &ip.0, false).await?;
    Ok(Json(run(&st, move |b, now| b.get_offer(&id, now)).await?))
}

async fn delete_offer(State(st): State<AppState>, ip: ClientIp, Path(id): Path<String>, body: Bytes) -> ApiResult<Response> {
    limit(&st, &ip.0, true).await?;
    let req: CancelRequest = parse_body(&body)?;
    run(&st, move |b, now| b.cancel_offer(&id, &req, now)).await?;
    Ok(Json(json!({ "deleted": true })).into_response())
}

#[derive(Deserialize)]
struct SwapsQuery {
    party: String,
}

async fn list_swaps(State(st): State<AppState>, ip: ClientIp, Query(q): Query<SwapsQuery>) -> ApiResult<Response> {
    limit(&st, &ip.0, false).await?;
    let swaps = run(&st, move |b, now| b.list_rooms(&q.party, now)).await?;
    Ok(Json(json!({ "swaps": swaps })).into_response())
}

async fn take_offer(State(st): State<AppState>, ip: ClientIp, body: Bytes) -> ApiResult<Response> {
    limit(&st, &ip.0, true).await?;
    let req: TakeRequest = parse_body(&body)?;
    let v = run(&st, move |b, now| b.take_offer(&req, now)).await?;
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

async fn get_swap(State(st): State<AppState>, ip: ClientIp, Path(swap_id): Path<String>) -> ApiResult<Json<RoomView>> {
    limit(&st, &ip.0, false).await?;
    Ok(Json(run(&st, move |b, now| b.get_room(&swap_id, now)).await?))
}

async fn post_message(State(st): State<AppState>, ip: ClientIp, Path(swap_id): Path<String>, body: Bytes) -> ApiResult<Response> {
    limit(&st, &ip.0, true).await?;
    let m: PostMessage = parse_body(&body)?;
    let v = run(&st, move |b, now| b.post_message(&swap_id, &m, now)).await?;
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

#[derive(Deserialize)]
struct MessagesQuery {
    #[serde(default)]
    since: u64,
    /// Long-poll: wait up to this many ms (max 25 000) for a new message.
    #[serde(default)]
    wait_ms: u64,
}

fn read_auth(h: &HeaderMap) -> ApiResult<ReadAuth> {
    let get = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(str::to_string);
    let missing = || ApiError(BoardError::BadSignature(format!("missing {HDR_PUBKEY} / {HDR_TIMESTAMP} / {HDR_SIGNATURE} headers")));
    Ok(ReadAuth {
        pubkey: get(HDR_PUBKEY).ok_or_else(missing)?,
        timestamp: get(HDR_TIMESTAMP).and_then(|t| t.parse().ok()).ok_or_else(missing)?,
        signature: get(HDR_SIGNATURE).ok_or_else(missing)?,
    })
}

async fn get_messages(
    State(st): State<AppState>,
    ip: ClientIp,
    Path(swap_id): Path<String>,
    Query(q): Query<MessagesQuery>,
    headers: HeaderMap,
) -> ApiResult<Json<MessagesResponse>> {
    limit(&st, &ip.0, false).await?;
    let auth = read_auth(&headers)?;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(q.wait_ms.min(25_000));
    loop {
        let (sid, a) = (swap_id.clone(), auth.clone());
        let since = q.since;
        let r = run(&st, move |b, now| b.get_messages(&sid, &a, since, now)).await?;
        if !r.messages.is_empty() || tokio::time::Instant::now() >= deadline {
            return Ok(Json(r));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Periodic pruning task (expired / underfunded offers, expired rooms).
pub fn spawn_pruner(board: Arc<Board>, clock: Clock, every: Duration) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(every);
        loop {
            iv.tick().await;
            let b = board.clone();
            let now = clock();
            let _ = tokio::task::spawn_blocking(move || b.prune(now)).await;
        }
    })
}
