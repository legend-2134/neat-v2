//! Byte-exact wire fixture for the web client (`apps/web/src/otc.ts`).
//!
//! Deterministic keys + Ed25519 (deterministic signatures) → the exact signing bytes and
//! signatures the board accepts for every signed payload. The web unit tests rebuild the
//! same bytes in TypeScript and compare them to this file. The test fails if the
//! committed fixture drifts from the Rust encoding; regenerate with
//! `OTC_WRITE_FIXTURE=1 cargo test -p otc-board --test web_fixture`.

use ed25519_dalek::SigningKey;
use otc_board::wire::*;
use serde_json::{json, Value};

fn fixture_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../web/src/__tests__/fixtures/otc-wire.json")
}

fn build() -> Value {
    let maker = SigningKey::from_bytes(&[0x11; 32]);
    let taker = SigningKey::from_bytes(&[0x22; 32]);
    let terms = OfferTerms {
        offer_id: *b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10",
        maker: maker.pubkey(),
        side: Side::XmrToSol,
        min_sol_lamports: 100_000_000,
        max_sol_lamports: 5_000_000_000,
        rate_piconeros_per_sol: 412_345_678_901,
        required_xmr_confs: 10,
        t1_window_slots: 1_500,
        t2_window_slots: 18_000,
        expires_at_unix: 1_800_000_600,
    };
    let offer = terms.sign(&maker);
    offer.verify().expect("offer verifies");

    let swap_id = [0x5au8; 32];
    let take = TakeRequest::sign(&swap_id, &terms.offer_id, 1_000_000_000, 1_800_000_010, &taker);
    let cancel = CancelRequest::sign(&terms.offer_id, 1_800_000_020, &maker);
    let body = r#"{"spend_pub":"aa","view_pub":"bb"}"#.to_string();
    let msg = PostMessage::sign(&swap_id, ROUND_ANNOUNCE, kind::ANNOUNCE, body.clone(), 1_800_000_030, &taker);
    let read = ReadAuth::sign(&swap_id, 1_800_000_040, &taker);
    let taker_pk = taker.pubkey();

    json!({
        "maker_pubkey": b58(&maker.pubkey()),
        "taker_pubkey": b58(&taker_pk),
        "offer": serde_json::to_value(&offer).unwrap(),
        "offer_signing_hex": hex::encode(terms.signing_bytes()),
        "swap_id": hex::encode(swap_id),
        "take": serde_json::to_value(&take).unwrap(),
        "take_signing_hex": hex::encode(take_signing_bytes(&swap_id, &terms.offer_id, &taker_pk, 1_000_000_000, 1_800_000_010)),
        "cancel": serde_json::to_value(&cancel).unwrap(),
        "cancel_signing_hex": hex::encode(cancel_signing_bytes(&terms.offer_id, 1_800_000_020)),
        "message": serde_json::to_value(&msg).unwrap(),
        "message_signing_hex": hex::encode(msg_signing_bytes(&swap_id, &taker_pk, ROUND_ANNOUNCE, kind::ANNOUNCE, &body, 1_800_000_030)),
        "read": { "pubkey": read.pubkey, "timestamp": read.timestamp, "signature": read.signature },
        "read_signing_hex": hex::encode(read_signing_bytes(&swap_id, &taker_pk, 1_800_000_040)),
        "xmr_for_1_sol": xmr_for(terms.rate_piconeros_per_sol, 1_000_000_000).unwrap(),
        "xmr_for_0_123456789_sol": xmr_for(terms.rate_piconeros_per_sol, 123_456_789).unwrap(),
    })
}

#[test]
fn web_wire_fixture_matches_rust_encoding() {
    let v = build();
    let text = serde_json::to_string_pretty(&v).unwrap() + "\n";
    let path = fixture_path();
    if std::env::var_os("OTC_WRITE_FIXTURE").is_some() || !path.exists() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert_eq!(on_disk, text, "fixture drifted from the Rust wire encoding; regenerate with OTC_WRITE_FIXTURE=1");
}
