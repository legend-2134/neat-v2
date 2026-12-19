//! XMR.XMR -> SOL.SOL memoless: registrars (mocked HTTP), registration polling and the
//! full pre-flight against a mocked THORNode.

mod common;

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use common::*;
use thorchain_router::memoless::*;
use thorchain_router::transport::mock::MockTransport;
use thorchain_router::{Error, HttpResponse, XmrAddressPolicy};

const HASH: &str = "AF524818D42B63D25BBA0CCC4909F127CAA645C0F9CD07324F2824CC151A64C8";
const REG_HEIGHT: i64 = 29_159_000;

fn memo() -> String {
    XmrToSolMemo {
        sol_destination: SOL_USER.into(),
        xmr_refund: XMR_ADDR.into(),
        limit_1e8: 4_900_000_000,
        stream_interval: 1,
        stream_quantity: 0,
        affiliate: Some(("xs".into(), 25)),
    }
    .encode(&XmrAddressPolicy::default())
    .unwrap()
}

fn req() -> RegistrationRequest {
    RegistrationRequest { asset: "XMR.XMR".into(), memo: memo() }
}

#[test]
fn xmr_to_sol_memo_shape() {
    let m = memo();
    assert_eq!(m, format!("=:SOL.SOL:{SOL_USER}/{XMR_ADDR}:4900000000/1/0:xs:25"));
    assert!(m.len() <= 250);
    // Also fits a MsgDeposit `REFERENCE:XMR.XMR:` registration.
    assert!(registration_deposit_memo("XMR.XMR", &m).is_ok());
}

#[test]
fn registration_validation_mirrors_upstream() {
    let p = XmrAddressPolicy::default();
    assert!(validate_registration("XMR.XMR", &memo(), &p).is_ok());
    // XMR inbound without refund address is rejected upstream.
    assert!(validate_registration("XMR.XMR", &format!("=:SOL.SOL:{SOL_USER}"), &p).is_err());
    // Refund must be an XMR address.
    assert!(validate_registration("XMR.XMR", &format!("=:SOL.SOL:{SOL_USER}/{SOL_USER}"), &p).is_err());
    // Destination must be valid for the target chain.
    assert!(validate_registration("XMR.XMR", &format!("=:SOL.SOL:{XMR_ADDR}/{XMR_ADDR}"), &p).is_err());
    // Control chars / length.
    assert!(validate_registration("XMR.XMR", &format!("=:SOL.SOL:{SOL_USER}/{XMR_ADDR}\u{202e}"), &p).is_err());
    // Non-swap memos are not supported by this crate's registrars.
    assert!(validate_registration("XMR.XMR", "+:XMR.XMR", &p).is_err());
}

#[test]
fn relay_registrar_posts_json_and_parses_hash() {
    let t = MockTransport::new().route_json("https://relay.test/v1/memoless/register", &format!("{{\"registration_hash\":\"{}\"}}", HASH.to_lowercase()));
    let r = RelayServiceRegistrar { base_url: "https://relay.test/".into(), api_key: Some("k1".into()), transport: t, xmr_policy: Default::default() };
    let receipt = r.register(&req()).unwrap();
    assert_eq!(receipt.registration_hash, HASH);
    let sent = &r.transport.requests()[0];
    assert_eq!(sent.method, "POST");
    assert_eq!(sent.url, "https://relay.test/v1/memoless/register");
    let body: serde_json::Value = serde_json::from_str(sent.body.as_ref().unwrap()).unwrap();
    assert_eq!(body["asset"], "XMR.XMR");
    assert_eq!(body["memo"], memo());
    assert_eq!(sent.headers, vec![("Authorization".to_string(), "Bearer k1".to_string())]);
}

#[test]
fn relay_registrar_errors() {
    for (resp, want_http) in [
        (HttpResponse::status(503, "{\"message\":\"relay busy\"}"), true),
        (HttpResponse::ok("{\"registration_hash\":\"abc\"}"), false),
        (HttpResponse::ok("{}"), false),
    ] {
        let t = MockTransport::new().route("relay.test", resp);
        let r = RelayServiceRegistrar { base_url: "https://relay.test".into(), api_key: None, transport: t, xmr_policy: Default::default() };
        let e = r.register(&req()).unwrap_err();
        assert_eq!(matches!(e, Error::Http { .. }), want_http, "{e:?}");
    }
    // Invalid memo is rejected before any request.
    let t = MockTransport::new();
    let r = RelayServiceRegistrar { base_url: "https://relay.test".into(), api_key: None, transport: t, xmr_policy: Default::default() };
    let bad = RegistrationRequest { asset: "XMR.XMR".into(), memo: format!("=:SOL.SOL:{SOL_USER}") };
    assert!(r.register(&bad).is_err());
    assert!(r.transport.requests().is_empty());
}

#[test]
fn whitelabel_registrar_contract() {
    let t = MockTransport::new().route_json("https://wl.test/register", &format!("{{\"txhash\":\"{HASH}\"}}"));
    let r = WhitelabelRegistrar {
        endpoint: "https://wl.test/register".into(),
        partner_id: "acme".into(),
        partner_key: "secret".into(),
        transport: t,
        xmr_policy: Default::default(),
    };
    assert_eq!(r.register(&req()).unwrap().registration_hash, HASH);
    let sent = &r.transport.requests()[0];
    let body: serde_json::Value = serde_json::from_str(sent.body.as_ref().unwrap()).unwrap();
    assert_eq!(body["partner_id"], "acme");
    assert_eq!(body["asset"], "XMR.XMR");
    assert_eq!(sent.headers, vec![("X-Partner-Key".to_string(), "secret".to_string())]);
}

fn registration_json(reference: &str, memo: &str, height: i64) -> String {
    serde_json::json!({
        "asset": "XMR.XMR", "memo": memo, "reference": reference, "height": height.to_string(),
        "registration_hash": HASH, "registered_by": "thor1jwm2a2z9prnv6j9c7ummgm222vuz8jfwj6qxrf", "used_by_txs": []
    })
    .to_string()
}

#[test]
fn polls_registration_until_indexed() {
    let calls = Arc::new(AtomicU32::new(0));
    let c2 = calls.clone();
    let body = registration_json("04242", &memo(), REG_HEIGHT);
    let t = MockTransport::new().route_fn(&format!("/thorchain/memo/{HASH}"), move || {
        if c2.fetch_add(1, Ordering::SeqCst) < 2 {
            Ok(HttpResponse::status(404, format!("{{\"code\":5,\"message\":\"reference memo not found for hash: {HASH}\"}}")))
        } else {
            Ok(HttpResponse::ok(body.clone()))
        }
    });
    let c = client(t);
    let receipt = RegistrationReceipt { registration_hash: HASH.into() };
    let r = poll_registration(&c, &receipt, &req(), PollOptions { max_attempts: 5, interval_ms: 6_000 }).unwrap();
    assert_eq!(r.reference, "04242");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(*c.clock().sleeps.lock().unwrap(), vec![6_000, 6_000]);

    // Gives up after max_attempts.
    let t = MockTransport::new().route(&format!("/thorchain/memo/{HASH}"), HttpResponse::status(404, "{\"message\":\"not found\"}"));
    let c = client(t);
    assert!(matches!(poll_registration(&c, &receipt, &req(), PollOptions { max_attempts: 3, interval_ms: 1 }), Err(Error::Memoless(_))));
    assert_eq!(c.transport().requests().len(), 3);

    // Registered memo differs from what we submitted.
    let t = MockTransport::new().route_json(&format!("/thorchain/memo/{HASH}"), &registration_json("04242", "=:SOL.SOL:other", REG_HEIGHT));
    let c = client(t);
    assert!(poll_registration(&c, &receipt, &req(), PollOptions::default()).is_err());
}

/// Mock THORNode for the pre-flight. `check` is the preflight body for the encoded amount.
fn node(check: serde_json::Value, height: i64, halt: i64, ttl_mimir: i64) -> MockTransport {
    MockTransport::new()
        .route_json("/thorchain/constants", CONSTANTS)
        .route_json("/thorchain/mimir/key/", "-1")
        .route_json("/thorchain/mimir/key/HaltMemoless", &halt.to_string())
        .route_json("/thorchain/mimir/key/MemolessTxnTTL", &ttl_mimir.to_string())
        .route_json("/thorchain/inbound_addresses", &inbound_with_xmr_json())
        .route_json("/thorchain/memo/check/XMR.XMR/", &check.to_string())
        .route_json(
            "/thorchain/lastblock",
            &serde_json::json!([{ "chain": "XMR", "last_observed_in": 3_300_000, "last_signed_out": height - 5, "thorchain": height }]).to_string(),
        )
}

fn check_body(reference: &str, memo: &str, expires_at: i64, usage: i64, max_use: i64) -> serde_json::Value {
    serde_json::json!({
        "reference": reference, "available": false, "can_register": false,
        "expires_at": expires_at.to_string(), "memo": memo,
        "usage_count": usage.to_string(), "max_use": max_use.to_string()
    })
}

fn registration() -> thorchain_router::ReferenceMemoResponse {
    serde_json::from_str(&registration_json("04242", &memo(), REG_HEIGHT)).unwrap()
}

#[test]
fn prepare_happy_path() {
    let expires = REG_HEIGHT + 3_600;
    let now_h = REG_HEIGHT + 10;
    let c = client(node(check_body("04242", &memo(), expires, 0, 1), now_h, 0, -1));
    let plan = prepare_xmr_memoless(&c, &registration(), &req(), 1_500_000_000_000, BroadcastGuard::default()).unwrap();
    assert_eq!(plan.reference, "04242");
    assert_eq!(plan.amount_1e8, 149_904_242);
    assert_eq!(plan.piconeros, 1_499_042_420_000);
    assert_eq!(plan.inbound_address, XMR_VAULT_SYNTH);
    assert_eq!(plan.expires_at_height, expires);
    assert_eq!(plan.remaining_secs, (expires - now_h) * 6);
    assert_eq!(decode_xmr_amount(&ReferenceCodec::new(99_999).unwrap(), plan.piconeros).unwrap(), "04242");
    // The preflight was asked about exactly the encoded 1e8 amount.
    assert_eq!(c.transport().count("/thorchain/memo/check/XMR.XMR/149904242"), 1);
    assert!(c.transport().requests().iter().all(|r| r.method == "GET"));
}

#[test]
fn prepare_rejections() {
    let expires = REG_HEIGHT + 3_600;
    let reg = registration();
    let run = |t: MockTransport| prepare_xmr_memoless(&client(t), &reg, &req(), 1_500_000_000_000, BroadcastGuard::default());
    let ok_check = || check_body("04242", &memo(), expires, 0, 1);

    // HaltMemoless.
    assert_eq!(run(node(ok_check(), REG_HEIGHT + 10, 1, -1)), Err(Error::MemolessHalted));
    // TTL disabled via mimir.
    assert!(matches!(run(node(ok_check(), REG_HEIGHT + 10, 0, 0)), Err(Error::Memoless(_))));
    // Same block as registration.
    assert!(matches!(run(node(ok_check(), REG_HEIGHT, 0, -1)), Err(Error::Memoless(m)) if m.contains("same-block")));
    // Usage exhausted.
    assert!(matches!(run(node(check_body("04242", &memo(), expires, 1, 1), REG_HEIGHT + 10, 0, -1)), Err(Error::Memoless(m)) if m.contains("used")));
    // max_use 0 = unlimited.
    assert!(run(node(check_body("04242", &memo(), expires, 7, 0), REG_HEIGHT + 10, 0, -1)).is_ok());
    // Registered to someone else's memo.
    assert!(run(node(check_body("04242", "=:BTC.BTC:x", expires, 0, 1), REG_HEIGHT + 10, 0, -1)).is_err());
    // Amount maps to another reference.
    assert!(run(node(check_body("04243", &memo(), expires, 0, 1), REG_HEIGHT + 10, 0, -1)).is_err());
    // Not registered / expired.
    let avail = serde_json::json!({"reference":"04242","available":true,"can_register":true,"expires_at":"0","usage_count":"0","max_use":"1"});
    assert!(run(node(avail, REG_HEIGHT + 10, 0, -1)).is_err());
    // Broadcast guard: 299 blocks * 6 s = 1794 s < 30 min.
    assert_eq!(
        run(node(ok_check(), expires - 299, 0, -1)),
        Err(Error::TtlTooShort { remaining_secs: 1_794, min_secs: 1_800 })
    );
    assert!(run(node(ok_check(), expires - 300, 0, -1)).is_ok());
    // Past expiry.
    assert!(run(node(ok_check(), expires + 1, 0, -1)).is_err());
    // Desired amount too small to carry the reference above dust.
    assert!(prepare_xmr_memoless(&client(node(ok_check(), REG_HEIGHT + 10, 0, -1)), &reg, &req(), 40_000_000, BroadcastGuard::default()).is_err());
}

#[test]
fn prepare_fails_when_xmr_inbound_absent_like_mainnet_today() {
    let t = node(check_body("04242", &memo(), REG_HEIGHT + 3_600, 0, 1), REG_HEIGHT + 10, 0, -1).route_json("/thorchain/inbound_addresses", INBOUND);
    let r = prepare_xmr_memoless(&client(t), &registration(), &req(), 1_500_000_000_000, BroadcastGuard::default());
    assert_eq!(r, Err(Error::ChainNotFound("XMR".into())));
}

#[test]
fn guard_parameterised_block_time() {
    let g = BroadcastGuard { block_time_secs: 2, min_remaining_secs: 1_800 };
    assert!(g.check(1_900, 1_000).is_ok());
    assert!(g.check(1_899, 1_000).is_err());
}
