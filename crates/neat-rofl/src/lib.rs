//! `neat-rofl` — Hardened, multi-replica Oasis ROFL TDX prover worker for Neat v2.

pub mod appd;
pub mod crypto;
pub mod logging;
pub mod policy;
pub mod queue;
pub mod witness;
pub mod worker;
pub mod zkey;

#[cfg(test)]
mod tests {
    use crate::appd::RoflAppdClient;
    use crate::crypto::{open_job_payload, seal_job_payload, RoflJobPayload};
    use crate::logging::AuditLogger;
    use crate::policy::{validate_enclave_job_policy, EnclavePolicy, MAX_BETA_TRANCHE_USDC};
    use crate::queue::{
        build_relay_router, decode_pending_jobs_return, encode_claim_and_complete_calldata,
        encode_submit_job_calldata, RelayApiState, RelaySealedJobRequest,
        QUEUE_STATUS_ABORTED_TO_ORIGIN, QUEUE_STATUS_COMPLETED,
    };
    use crate::worker::{replica_stagger_secs, run_rofl_dry_run_fork, RoflDryRunForkOpts};
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use neat_coprover::config::{
        ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ARBITRUM, ETHEREUM_NATIVE_USDC_HEX,
        NEAT_V2_MAYAN_REFERRER_HEX, RAILGUN_01X02_VKEY_IPFS,
    };
    use neat_coprover::merkle::push_u256_u64;
    use neat_coprover::types::{Eip3009Authorization, ExitParams};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tower::ServiceExt;

    fn sample_payload() -> (RoflJobPayload, [u8; 32]) {
        let mut job_id = [0u8; 32];
        job_id[0] = 0xDE;
        job_id[1] = 0xAD;
        job_id[2] = 0xBE;
        job_id[3] = 0xEF;
        let exit_eoa = "0x2222222222222222222222222222222222222222";
        let router = "0x1111111111111111111111111111111111111111";
        let p = RoflJobPayload {
            job_id: format!("0x{}", hex::encode(job_id)),
            chain_id: CHAIN_ID_ARBITRUM,
            token: ARBITRUM_NATIVE_USDC_HEX.to_string(),
            tree_number: 2,
            scan_window_start: 0,
            scan_window_end: 255,
            created_at_unix: 1_800_000_000,
            target_dwell_unix: 1_800_003_600,
            exit_jitter_secs: 300,
            tranche_usdc: 100_000_000,
            exit_eoa: exit_eoa.to_string(),
            unshield_to_origin_addr: "0x9999999999999999999999999999999999999999".to_string(),
            spending_key_scalar_dec: "12345".to_string(),
            public_key_x_dec: "67890".to_string(),
            public_key_y_dec: "11111".to_string(),
            nullifying_key_dec: "22222".to_string(),
            npk_dec: "33333".to_string(),
            random_in_dec: "44444".to_string(),
            random_change_dec: "55555".to_string(),
            eip3009_auth: Eip3009Authorization {
                from: exit_eoa.to_string(),
                to: router.to_string(),
                value: 100_000_000,
                valid_after: 1_800_003_600,
                valid_before: 1_800_010_000,
                nonce: format!("0x{}", "ab".repeat(32)),
                v: 27,
                r: format!("0x{}", "11".repeat(32)),
                s: format!("0x{}", "22".repeat(32)),
            },
            exit_intent_sig: format!("0x{}", "33".repeat(65)),
            exit_params: ExitParams {
                wallet_b_solana: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg".to_string(),
                min_out_lamports: 1_000_000,
                keeper_tip_usdc: 250_000,
                deadline_unix: 1_800_010_000,
                mayan_referrer: NEAT_V2_MAYAN_REFERRER_HEX.to_string(),
                exit_router_contract: router.to_string(),
            },
        };
        (p, job_id)
    }

    #[tokio::test]
    async fn test_appd_mock_key_derivation_and_x25519_seal_open() {
        let appd = RoflAppdClient::local_dev_mock("unit-test");
        let keys1 = appd.derive_enclave_keys().await.unwrap();
        let keys2 = appd.derive_enclave_keys().await.unwrap();
        assert_eq!(keys1.x25519_pubkey_bytes, keys2.x25519_pubkey_bytes);
        assert_eq!(keys1.submitter_evm_address, keys2.submitter_evm_address);

        let meta = appd
            .publish_boot_metadata(&keys1, RAILGUN_01X02_VKEY_IPFS)
            .await
            .unwrap();
        assert_eq!(meta["neat_x25519_pubkey"], keys1.x25519_pubkey_hex());
        assert_eq!(meta["neat_submitter_addr"], keys1.submitter_address_hex());

        let (payload, job_id) = sample_payload();
        let sealed = seal_job_payload(&keys1.x25519_pubkey_bytes, &job_id, &payload).unwrap();
        assert!(sealed.len() <= 4096);

        let opened = open_job_payload(&keys1.x25519_secret(), &job_id, &sealed).unwrap();
        assert_eq!(opened.job_id, payload.job_id);
        assert_eq!(opened.tranche_usdc, payload.tranche_usdc);

        // Wrong AAD (different job_id) MUST fail decryption
        let mut wrong_id = job_id;
        wrong_id[0] ^= 0xFF;
        assert!(open_job_payload(&keys1.x25519_secret(), &wrong_id, &sealed).is_err());

        // Bit-flip in ciphertext MUST fail GCM tag check
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(open_job_payload(&keys1.x25519_secret(), &job_id, &tampered).is_err());
    }

    #[test]
    fn test_enclave_policy_bounds_and_replica_stagger() {
        let policy = EnclavePolicy::default();
        let (good, _) = sample_payload();
        assert!(validate_enclave_job_policy(&good, policy).is_ok());

        // Exceeds $5,000 beta cap -> rejected
        let mut over_cap = good.clone();
        over_cap.tranche_usdc = MAX_BETA_TRANCHE_USDC + 1;
        over_cap.eip3009_auth.value = over_cap.tranche_usdc;
        assert_eq!(
            validate_enclave_job_policy(&over_cap, policy),
            Err("tranche_exceeds_beta_cap")
        );

        // Dwell < 3600s -> rejected
        let mut short_dwell = good.clone();
        short_dwell.target_dwell_unix = short_dwell.created_at_unix + 3599;
        assert_eq!(
            validate_enclave_job_policy(&short_dwell, policy),
            Err("dwell_below_minimum_3600s")
        );

        // Non-native USDC -> rejected
        let mut bad_tok = good.clone();
        bad_tok.token = ETHEREUM_NATIVE_USDC_HEX.to_string();
        assert_eq!(
            validate_enclave_job_policy(&bad_tok, policy),
            Err("non_native_usdc_rejected")
        );

        // Non-zero Mayan referrer -> rejected
        let mut bad_ref = good.clone();
        bad_ref.exit_params.mayan_referrer = "0xc75184932f8e1F9810F723Cd642b6b472eF33E23".to_string();
        assert_eq!(
            validate_enclave_job_policy(&bad_ref, policy),
            Err("nonzero_mayan_referrer_rejected")
        );

        // exit_eoa == unshield_to_origin_addr -> rejected
        let mut same_addr = good.clone();
        same_addr.unshield_to_origin_addr = same_addr.exit_eoa.clone();
        assert_eq!(
            validate_enclave_job_policy(&same_addr, policy),
            Err("exit_eoa_equals_origin_rejected")
        );

        assert_eq!(replica_stagger_secs(0), 0);
        assert_eq!(replica_stagger_secs(1), 15);
        assert_eq!(replica_stagger_secs(2), 30);
    }

    #[tokio::test]
    async fn test_sapphire_queue_abi_and_https_relay_zero_pii() {
        let (payload, job_id) = sample_payload();
        let cd_sub = encode_submit_job_calldata(&job_id, 1_800_003_600, &[0xAA, 0xBB, 0xCC]);
        assert_eq!(cd_sub.len(), 4 + 96 + 64);
        let cd_done = encode_claim_and_complete_calldata(&job_id, QUEUE_STATUS_COMPLETED);
        assert_eq!(cd_done.len(), 68);
        let cd_abort = encode_claim_and_complete_calldata(&job_id, QUEUE_STATUS_ABORTED_TO_ORIGIN);
        assert_eq!(cd_abort[67], 3);

        // Manually construct ABI-encoded PendingJob[] with 1 entry and verify decoder roundtrip
        let mut abi = Vec::new();
        push_u256_u64(&mut abi, 32); // offset to array
        push_u256_u64(&mut abi, 1); // len = 1
        push_u256_u64(&mut abi, 32); // offset to elem[0]
        abi.extend_from_slice(&job_id);
        push_u256_u64(&mut abi, 1_800_003_600);
        push_u256_u64(&mut abi, 96); // bytes offset inside elem
        push_u256_u64(&mut abi, 3); // bytes len
        abi.extend_from_slice(&[0xDE, 0xAD, 0x01]);
        abi.resize(abi.len() + 29, 0);
        let decoded = decode_pending_jobs_return(&abi).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].job_id, job_id);
        assert_eq!(decoded[0].not_before, 1_800_003_600);
        assert_eq!(decoded[0].encrypted_payload, vec![0xDE, 0xAD, 0x01]);

        // Test HTTPS POST /v1/jobs relay endpoint + duplicate rejection + zero-PII log capture
        let logger = AuditLogger::capturing();
        let app = build_relay_router(RelayApiState {
            replica_index: 0,
            x25519_pubkey_hex: format!("0x{}", "11".repeat(32)),
            submitter_addr_hex: format!("0x{}", "22".repeat(20)),
            logger: logger.clone(),
            relayed_jobs: Arc::new(Mutex::new(Vec::new())),
        });
        let req = RelaySealedJobRequest {
            job_id: payload.job_id.clone(),
            not_before: payload.target_dwell_unix,
            encrypted_payload_hex: "0xdeadbeef01020304".to_string(),
        };
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::CREATED);

        let r2 = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);

        let log_out = logger.captured_output();
        assert!(log_out.contains("0xdeadbeef"));
        assert!(!log_out.contains(&payload.exit_eoa));
        assert!(!log_out.contains(&payload.spending_key_scalar_dec));
    }

    #[tokio::test]
    async fn test_local_01x02_groth16_prove_ppoi_gate_and_zero_pii_audit() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../spikes/co-railgun/artifacts");
        let wasm = root.join("01x02.wasm");
        let zkey = root.join("01x02.zkey");
        if !wasm.exists() || !zkey.exists() {
            // Skip cleanly on CI hosts that have not fetched the 6MB Railgun artifacts yet
            return;
        }
        let rep = run_rofl_dry_run_fork(&RoflDryRunForkOpts {
            fork_rpc_url: None,
            wasm_01x02: wasm,
            zkey_01x02: zkey,
        })
        .await
        .expect("local 01x02.wasm + 01x02.zkey Groth16 prove & zero-PII audit must pass");

        assert_eq!(rep.live_unshield_fee_bps, 25);
        assert!(rep.flagged_aborted_to_origin);
        assert_eq!(rep.flagged_sapphire_status, QUEUE_STATUS_ABORTED_TO_ORIGIN);
        assert!(rep.flagged_router_forbidden);
        assert!(rep.zero_pii_log_audit_passed);
    }
}
