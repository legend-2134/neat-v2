//! HTTP layer through the axum router (in-process, `tower::ServiceExt::oneshot`).

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use http_body_util::BodyExt;
use otc_board::api::{router, AppState};
use otc_board::wire::*;
use serde_json::{json, Value};
use tower::ServiceExt;

fn app(board: otc_board::board::Board) -> axum::Router {
    router(AppState { board: Arc::new(board), trust_forwarded_for: true, clock: Arc::new(|| NOW) })
}

async fn call(app: &axum::Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn post(uri: &str, body: &impl serde::Serialize) -> Request<Body> {
    Request::post(uri)
        .header("content-type", "application/json")
        .header("x-forwarded-for", "203.0.113.7")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

#[tokio::test]
async fn offers_swaps_and_messages_over_http() {
    let (board, rpc) = setup();
    let app = app(board);
    let (s, v) = call(&app, Request::get("/api/otc/health").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["program_id"], program_id().to_string());

    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    let t = terms(&maker, Side::XmrToSol);
    let offer = t.sign(&maker);
    let (s, v) = call(&app, post("/api/otc/offers", &offer)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["side"], "XMR_TO_SOL");
    assert_eq!(v["created_at_unix"], NOW);

    // Tampered offer: 401 with a JSON error body.
    let mut bad = offer.clone();
    bad.offer_id = hex::encode(rand16());
    let (s, v) = call(&app, post("/api/otc/offers", &bad)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "bad_signature");
    // Not JSON at all: 400.
    let req = Request::post("/api/otc/offers").body(Body::from("nope")).unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")));

    let (s, v) = call(&app, Request::get("/api/otc/offers?side=XMR_TO_SOL").body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["offers"].as_array().unwrap().len(), 1);
    let (_, v) = call(&app, Request::get("/api/otc/offers?side=SOL_TO_XMR").body(Body::empty()).unwrap()).await;
    assert!(v["offers"].as_array().unwrap().is_empty());

    // Take.
    let taker = Party::new();
    let swap_id = rand32();
    let take = TakeRequest::sign(&swap_id, &t.offer_id, 2 * SOL, NOW, &taker);
    let (s, room) = call(&app, post("/api/otc/swaps", &take)).await;
    assert_eq!(s, StatusCode::CREATED, "{room}");
    assert_eq!(room["status"], "handshake");
    let sid = hex::encode(swap_id);
    let (_, v) = call(&app, Request::get(format!("/api/otc/swaps?party={}", maker.b58())).body(Body::empty()).unwrap()).await;
    assert_eq!(v["swaps"][0]["swap_id"], sid);

    // A message carrying the announcer's own secret spend scalar: 422.
    let keys = xmr_core::swap::PartyKeys::generate(xmr_core::pok::Role::Alice, &mut rand_core::OsRng);
    let mut body = announce_body(&keys);
    body["commitment"] = json!(hex::encode(keys.spend_share().to_bytes()));
    let leak = PostMessage::sign(&swap_id, 1, kind::ANNOUNCE, body.to_string(), NOW, &taker);
    let (s, v) = call(&app, post(&format!("/api/otc/swaps/{sid}/messages"), &leak)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["error"], "secret_rejected");

    let ok = PostMessage::sign(&swap_id, 1, kind::ANNOUNCE, announce_body(&keys).to_string(), NOW, &taker);
    let (s, v) = call(&app, post(&format!("/api/otc/swaps/{sid}/messages"), &ok)).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let (s, v) = call(&app, post(&format!("/api/otc/swaps/{sid}/messages"), &ok)).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::CONFLICT, Some("wrong_round")));

    // Reads need the party's signed headers.
    let (s, _) = call(&app, Request::get(format!("/api/otc/swaps/{sid}/messages")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let a = ReadAuth::sign(&swap_id, NOW, &maker);
    let req = Request::get(format!("/api/otc/swaps/{sid}/messages?since=0&wait_ms=100"))
        .header(HDR_PUBKEY, &a.pubkey)
        .header(HDR_TIMESTAMP, a.timestamp.to_string())
        .header(HDR_SIGNATURE, &a.signature)
        .body(Body::empty())
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!(s, StatusCode::OK);
    let r: MessagesResponse = serde_json::from_value(v).unwrap();
    assert_eq!(r.messages.len(), 1);
    // Long-poll with nothing new returns empty after the wait.
    let req = Request::get(format!("/api/otc/swaps/{sid}/messages?since={}&wait_ms=300", r.next_since))
        .header(HDR_PUBKEY, &a.pubkey)
        .header(HDR_TIMESTAMP, a.timestamp.to_string())
        .header(HDR_SIGNATURE, &a.signature)
        .body(Body::empty())
        .unwrap();
    let (_, v) = call(&app, req).await;
    assert!(v["messages"].as_array().unwrap().is_empty());

    // Cancel via DELETE with a signed body.
    let cancel = CancelRequest::sign(&t.offer_id, NOW, &maker);
    let req = Request::delete(format!("/api/otc/offers/{}", offer.offer_id))
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(&cancel).unwrap()))
        .unwrap();
    let (s, v) = call(&app, req).await;
    assert_eq!((s, v["deleted"].as_bool()), (StatusCode::OK, Some(true)));
    let (s, _) = call(&app, Request::get(format!("/api/otc/offers/{}", offer.offer_id)).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn per_ip_rate_limit_over_http() {
    let (board, rpc) = setup_with(|c| c.limits.ip_writes_per_min = 2);
    let app = app(board);
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    for i in 0..3 {
        let (s, _) = call(&app, post("/api/otc/offers", &terms(&maker, Side::XmrToSol).sign(&maker))).await;
        assert_eq!(s, if i < 2 { StatusCode::CREATED } else { StatusCode::TOO_MANY_REQUESTS });
    }
}
