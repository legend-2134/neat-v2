//! Layer 3 Pre-Mainnet Adversarial Enclave & Container Security Audit for `neat-rofl`.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use neat_coprover::config::{
    parse_bytes32, parse_evm_address, ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ARBITRUM,
    NEAT_V2_MAYAN_REFERRER_HEX,
};
use neat_coprover::types::{Eip3009Authorization, ExitParams};
use neat_rofl::appd::RoflAppdClient;
use neat_rofl::crypto::{
    open_job_payload, seal_job_payload, RoflJobPayload, ShieldForwarderJob,
    MAX_SEALED_PAYLOAD_BYTES, SEALED_ENVELOPE_VERSION,
};
use neat_rofl::logging::AuditLogger;
use neat_rofl::policy::{
    validate_enclave_job_policy, validate_shield_forwarder_policy, EnclavePolicy,
    MAX_BETA_TRANCHE_USDC, MAX_SHIELD_KEEPER_TIP_USDC, MIN_SHIELD_REFUND_DELAY_SECS,
};
use neat_rofl::queue::{
    build_relay_router, compute_hashcash_pow_digest, leading_zero_bits, solve_hashcash_pow,
    IpRateLimiter, RelayApiState, RelaySealedJobRequest, DEFAULT_POW_DIFFICULTY_BITS,
    POW_HEADER_NAME,
};
use neat_rofl::router::{
    predict_shield_forwarder_address, ShieldParamsAbi, ARBITRUM_FORWARDER_INIT_CODE_HASH_HEX,
    ARBITRUM_NEAT_EXIT_ROUTER_HEX, ARBITRUM_SHIELD_FORWARDER_FACTORY_HEX,
};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;

const CANARY_EXIT_EOA: &str = "0xCa0a470000000000000000000000000000001111";
const CANARY_ORIGIN_EOA: &str = "0xCa0a470000000000000000000000000000009999";
const CANARY_WALLET_B: &str = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
const CANARY_SPEND_SCALAR: &str = "987654321987654321987654321987654321";
const CANARY_CLIENT_IP: &str = "203.0.113.77";

fn base_valid_payload() -> (RoflJobPayload, [u8; 32]) {
    let created_at = 1_800_000_000u64;
    let factory_bytes = parse_evm_address(ARBITRUM_SHIELD_FORWARDER_FACTORY_HEX).unwrap();
    let init_hash = parse_bytes32(ARBITRUM_FORWARDER_INIT_CODE_HASH_HEX).unwrap();
    let recovery_bytes = parse_evm_address(CANARY_ORIGIN_EOA).unwrap();
    let npk = [0x42u8; 32];
    let bundle = [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]];
    let shield_key = [0x44u8; 32];
    let refund_after = created_at + MIN_SHIELD_REFUND_DELAY_SECS;

    let abi_params = ShieldParamsAbi {
        npk,
        encrypted_bundle: bundle,
        shield_key,
        recovery_addr: recovery_bytes,
        refund_after,
        max_keeper_tip_usdc: 100_000,
    };
    let predicted = predict_shield_forwarder_address(factory_bytes, init_hash, &abi_params);

    let payload = RoflJobPayload {
        job_id: format!("0x{}", "ab".repeat(32)),
        chain_id: CHAIN_ID_ARBITRUM,
        token: ARBITRUM_NATIVE_USDC_HEX.to_string(),
        tree_number: 2,
        scan_window_start: 0,
        scan_window_end: 255,
        created_at_unix: created_at,
        target_dwell_unix: created_at + 3_600,
        exit_jitter_secs: 120,
        tranche_usdc: MAX_BETA_TRANCHE_USDC,
        exit_eoa: CANARY_EXIT_EOA.to_string(),
        unshield_to_origin_addr: CANARY_ORIGIN_EOA.to_string(),
        spending_key_scalar_dec: CANARY_SPEND_SCALAR.to_string(),
        public_key_x_dec: "67890".to_string(),
        public_key_y_dec: "11111".to_string(),
        nullifying_key_dec: "22222".to_string(),
        npk_dec: "33333".to_string(),
        random_in_dec: "44444".to_string(),
        random_change_dec: "55555".to_string(),
        eip3009_auth: Eip3009Authorization {
            from: CANARY_EXIT_EOA.to_string(),
            to: ARBITRUM_NEAT_EXIT_ROUTER_HEX.to_string(),
            value: MAX_BETA_TRANCHE_USDC,
            valid_after: created_at + 3_600,
            valid_before: created_at + 86_400,
            nonce: format!("0x{}", "cc".repeat(32)),
            v: 27,
            r: format!("0x{}", "11".repeat(32)),
            s: format!("0x{}", "22".repeat(32)),
        },
        exit_intent_sig: format!("0x{}", "33".repeat(65)),
        exit_params: ExitParams {
            wallet_b_solana: CANARY_WALLET_B.to_string(),
            min_out_lamports: 1_000_000,
            keeper_tip_usdc: 100_000,
            deadline_unix: created_at + 86_400,
            mayan_referrer: NEAT_V2_MAYAN_REFERRER_HEX.to_string(),
            exit_router_contract: ARBITRUM_NEAT_EXIT_ROUTER_HEX.to_string(),
        },
        shield_forwarder: Some(ShieldForwarderJob {
            factory_addr: ARBITRUM_SHIELD_FORWARDER_FACTORY_HEX.to_string(),
            predicted_forwarder: format!("0x{}", hex::encode(predicted)),
            npk: format!("0x{}", hex::encode(npk)),
            encrypted_bundle: [
                format!("0x{}", hex::encode(bundle[0])),
                format!("0x{}", hex::encode(bundle[1])),
                format!("0x{}", hex::encode(bundle[2])),
            ],
            shield_key: format!("0x{}", hex::encode(shield_key)),
            recovery_addr: CANARY_ORIGIN_EOA.to_string(),
            refund_after,
            max_keeper_tip_usdc: 100_000,
        }),
        track_b_exit: None,
        split_legs_b64: None,
        split_seed_hex: None,
        compact_legs_b64: None,
        solana_deposit_address: None,
        solana_source_wallet: None,
    };
    (payload, init_hash)
}

#[test]
fn adversarial_policy_boundary_matrix_and_zero_pii_errors() {
    let policy = EnclavePolicy::default();
    let (valid, init_hash) = base_valid_payload();

    // 1. Exact upper/lower boundaries MUST accept
    assert!(validate_enclave_job_policy(&valid, policy).is_ok());
    let mut upper_valid = valid.clone();
    upper_valid.exit_jitter_secs = 900;
    upper_valid.shield_forwarder.as_mut().unwrap().max_keeper_tip_usdc = MAX_SHIELD_KEEPER_TIP_USDC;
    assert!(validate_enclave_job_policy(&upper_valid, policy).is_ok());

    // 2. Every adversarial boundary violation MUST reject with bounded zero-PII error code
    let mut errors = Vec::new();

    // tranche_usdc = 5_000_000_001 -> reject
    let mut p = valid.clone();
    p.tranche_usdc = MAX_BETA_TRANCHE_USDC + 1;
    p.eip3009_auth.value = p.tranche_usdc;
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "tranche_exceeds_beta_cap");

    // target_dwell_unix = created_at + 3599 -> reject
    let mut p = valid.clone();
    p.target_dwell_unix = p.created_at_unix + 3_599;
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "dwell_below_minimum_3600s");

    // exit_jitter_secs = 119 -> reject
    let mut p = valid.clone();
    p.exit_jitter_secs = 119;
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "exit_jitter_out_of_bounds");

    // exit_jitter_secs = 901 -> reject
    let mut p = valid.clone();
    p.exit_jitter_secs = 901;
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "exit_jitter_out_of_bounds");

    // mayan_referrer = 0x00..01 -> reject
    let mut p = valid.clone();
    p.exit_params.mayan_referrer = "0x0000000000000000000000000000000000000001".to_string();
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "nonzero_mayan_referrer_rejected");

    // exit_eoa == unshield_to_origin_addr -> reject
    let mut p = valid.clone();
    p.exit_eoa = CANARY_ORIGIN_EOA.to_string();
    p.eip3009_auth.from = CANARY_ORIGIN_EOA.to_string();
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "exit_eoa_equals_origin_rejected");

    // recovery_addr != unshield_to_origin_addr -> reject
    let mut p = valid.clone();
    p.shield_forwarder.as_mut().unwrap().recovery_addr =
        "0xDeaD000000000000000000000000000000000001".to_string();
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "shield_recovery_mismatch_origin");

    // refund_after = created_at + 86399 -> reject
    let mut p = valid.clone();
    p.shield_forwarder.as_mut().unwrap().refund_after = p.created_at_unix + 86_399;
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "shield_refund_after_below_24h");

    // max_keeper_tip_usdc = 5_000_001 -> reject
    let mut p = valid.clone();
    p.shield_forwarder.as_mut().unwrap().max_keeper_tip_usdc = MAX_SHIELD_KEEPER_TIP_USDC + 1;
    errors.push(validate_enclave_job_policy(&p, policy).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "shield_keeper_tip_exceeds_5_usdc");

    // invalid predicted_forwarder (tampered CREATE2 address) -> reject
    let mut p = valid.clone();
    p.shield_forwarder.as_mut().unwrap().predicted_forwarder =
        "0x1111111111111111111111111111111111111111".to_string();
    let sf = p.shield_forwarder.as_ref().unwrap();
    errors.push(validate_shield_forwarder_policy(&p, sf, None, Some(init_hash)).unwrap_err());
    assert_eq!(*errors.last().unwrap(), "predicted_forwarder_create2_mismatch");

    // Zero-PII assertion across ALL error messages
    let combined = errors.join("\n");
    for canary in [
        CANARY_EXIT_EOA,
        CANARY_ORIGIN_EOA,
        CANARY_WALLET_B,
        CANARY_SPEND_SCALAR,
        "5000000000",
        "5000000001",
    ] {
        assert!(
            !combined.to_lowercase().contains(&canary.to_lowercase()),
            "PII canary leaked in policy error: {canary}"
        );
    }
}

#[tokio::test]
async fn adversarial_http_relay_abuse_aead_tamper_and_zero_pii_logs() {
    assert_eq!(DEFAULT_POW_DIFFICULTY_BITS, 20);
    let appd = RoflAppdClient::local_dev_mock("hardening-audit");
    let keys = appd.derive_enclave_keys().await.unwrap();
    let (payload, _) = base_valid_payload();
    let job_id_bytes = parse_bytes32(&payload.job_id).unwrap();

    // Real X25519 + AES-256-GCM seal -> corrupt GCM authentication tag -> open MUST reject with zero PII
    let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id_bytes, &payload).unwrap();
    let mut corrupted = sealed.clone();
    let last_idx = corrupted.len() - 1;
    corrupted[last_idx] ^= 0xFF;
    let open_err = open_job_payload(&keys.x25519_secret(), &job_id_bytes, &corrupted).unwrap_err();
    assert_eq!(open_err, "x25519_decrypt_failed");

    let logger = AuditLogger::capturing();
    let app = build_relay_router(RelayApiState {
        replica_index: 0,
        x25519_pubkey_hex: keys.x25519_pubkey_hex(),
        ingress_submitter_addr_hex: keys.ingress_submitter_address_hex(),
        egress_submitter_addr_hex: keys.egress_submitter_address_hex(),
        sapphire_submitter_addr_hex: keys.sapphire_submitter_address_hex(),
        pow_difficulty_bits: 20,
        rate_limiter: Arc::new(Mutex::new(IpRateLimiter::new(6, 60))),
        logger: logger.clone(),
        relayed_jobs: Arc::new(Mutex::new(Vec::new())),
        sapphire_relay: None,
        solana_screen: None,
    });

    let mut all_http_bodies = Vec::new();

    // 1. Payload 4097 bytes -> 400 Bad Request
    let mut oversized = vec![SEALED_ENVELOPE_VERSION];
    oversized.resize(MAX_SEALED_PAYLOAD_BYTES + 1, 0xAA);
    let req_4097 = RelaySealedJobRequest {
        job_id: payload.job_id.clone(),
        not_before: payload.target_dwell_unix,
        encrypted_payload_hex: format!("0x{}", hex::encode(&oversized)),
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .body(Body::from(serde_json::to_vec(&req_4097).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    all_http_bodies.push(
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string(),
    );

    // 2. Truncated X25519 pubkey (20 bytes < 61B minimum overhead) -> 400 Bad Request
    let mut truncated = vec![SEALED_ENVELOPE_VERSION];
    truncated.extend_from_slice(&[0x55u8; 19]);
    let req_trunc = RelaySealedJobRequest {
        job_id: payload.job_id.clone(),
        not_before: payload.target_dwell_unix,
        encrypted_payload_hex: format!("0x{}", hex::encode(&truncated)),
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .body(Body::from(serde_json::to_vec(&req_trunc).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    all_http_bodies.push(
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string(),
    );

    // 3. Wrong envelope version byte -> 400 Bad Request
    let mut bad_ver = sealed.clone();
    bad_ver[0] = 99;
    let req_bad_ver = RelaySealedJobRequest {
        job_id: payload.job_id.clone(),
        not_before: payload.target_dwell_unix,
        encrypted_payload_hex: format!("0x{}", hex::encode(&bad_ver)),
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .body(Body::from(serde_json::to_vec(&req_bad_ver).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    all_http_bodies.push(
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string(),
    );

    // 4. Strictly 19-bit PoW when 20-bit required -> 403 Forbidden
    let mut nonce_19 = String::new();
    for counter in 0u64.. {
        let cand = format!("{counter:x}");
        let digest = compute_hashcash_pow_digest(&job_id_bytes, payload.target_dwell_unix, &sealed, &cand);
        if leading_zero_bits(&digest) == 19 {
            nonce_19 = cand;
            break;
        }
    }
    let req_sealed = RelaySealedJobRequest {
        job_id: payload.job_id.clone(),
        not_before: payload.target_dwell_unix,
        encrypted_payload_hex: format!("0x{}", hex::encode(&sealed)),
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .header(POW_HEADER_NAME, &nonce_19)
                .body(Body::from(serde_json::to_vec(&req_sealed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    all_http_bodies.push(
        String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_string(),
    );

    // 5. Real 20-bit PoW succeeds -> 201 Created
    let nonce_20 = solve_hashcash_pow(&job_id_bytes, payload.target_dwell_unix, &sealed, 20);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .header(POW_HEADER_NAME, &nonce_20)
                .body(Body::from(serde_json::to_vec(&req_sealed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 6. Burst exceeding per-IP rate limit (burst = 6; we used 5 so 6th hits Conflict, 7th hits 429)
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .header(POW_HEADER_NAME, &nonce_20)
                .body(Body::from(serde_json::to_vec(&req_sealed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    let resp_429 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/jobs")
                .header("content-type", "application/json")
                .header("x-forwarded-for", CANARY_CLIENT_IP)
                .header(POW_HEADER_NAME, &nonce_20)
                .body(Body::from(serde_json::to_vec(&req_sealed).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_429.status(), StatusCode::TOO_MANY_REQUESTS);
    all_http_bodies.push(
        String::from_utf8_lossy(&resp_429.into_body().collect().await.unwrap().to_bytes())
            .to_string(),
    );

    // 7. Zero-PII audit across ALL captured logs AND HTTP error bodies
    let logs = logger.captured_output();
    let http_dump = all_http_bodies.join("\n");
    for canary in [
        CANARY_EXIT_EOA,
        CANARY_ORIGIN_EOA,
        CANARY_WALLET_B,
        CANARY_SPEND_SCALAR,
        CANARY_CLIENT_IP,
        "5000000000",
    ] {
        assert!(
            !logs.to_lowercase().contains(&canary.to_lowercase()),
            "PII canary leaked into structured logs: {canary}"
        );
        assert!(
            !http_dump.to_lowercase().contains(&canary.to_lowercase()),
            "PII canary leaked into HTTP error response: {canary}"
        );
    }
}

#[test]
fn container_packaging_security_hardening_audit() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let dockerfile = std::fs::read_to_string(repo_root.join("deploy/rofl/Dockerfile")).unwrap();
    let compose = std::fs::read_to_string(repo_root.join("deploy/rofl/compose.yaml")).unwrap();

    // Dockerfile invariants: pinned sha256 digests, non-root USER 10001:10001, locked cargo build, sha256sum artifact verification
    assert!(dockerfile.contains("rust:slim-bookworm@sha256:"));
    assert!(dockerfile.contains("debian:bookworm-slim@sha256:"));
    assert!(dockerfile.contains("USER 10001:10001"));
    assert!(dockerfile.contains("cargo build --release --locked --bin neat-rofl"));
    assert!(dockerfile.contains("sha256sum -c -"));
    assert!(!dockerfile.contains(":latest"));
    assert!(!dockerfile.contains("PRIVATE_KEY"));
    assert!(!dockerfile.contains("MNEMONIC"));

    // Compose invariants: read_only, cap_drop ALL, no-new-privileges, RUST_BACKTRACE=0, pinned digest format
    assert!(compose.contains("read_only: true"));
    assert!(compose.contains("no-new-privileges:true"));
    assert!(compose.contains("cap_drop:\n      - ALL"));
    assert!(compose.contains("RUST_BACKTRACE=0"));
    assert!(compose.contains("@sha256:"));
    assert!(!compose.contains("PRIVATE_KEY"));
    assert!(!compose.contains("MNEMONIC"));
}
