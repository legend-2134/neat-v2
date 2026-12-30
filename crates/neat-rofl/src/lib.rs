//! `neat-rofl` — Hardened, multi-replica Oasis ROFL TDX prover worker for Neat v2.

pub mod appd;
pub mod crypto;
pub mod daemon;
pub mod evm_tx;
pub mod logging;
pub mod policy;
pub mod queue;
pub mod router;
pub mod solana_screen;
pub mod witness;
pub mod worker;
pub mod zkey;

#[cfg(test)]
mod tests {
    use crate::appd::RoflAppdClient;
    use crate::crypto::{
        open_job_payload, seal_bytes_deterministic, seal_job_payload, RoflJobPayload,
        ShieldForwarderJob,
    };
    use crate::logging::AuditLogger;
    use crate::policy::{
        validate_enclave_job_policy, validate_shield_forwarder_policy,
        validate_track_b_exit_params, EnclavePolicy, MAX_BETA_TRANCHE_USDC,
        MAX_SHIELD_KEEPER_TIP_USDC,
    };
    use crate::queue::{
        build_relay_router, decode_pending_jobs_return, encode_claim_and_complete_calldata,
        encode_submit_job_calldata, solve_hashcash_pow, verify_hashcash_pow, IpRateLimiter,
        RelayApiState, RelaySealedJobRequest, DEFAULT_POW_DIFFICULTY_BITS, POW_HEADER_NAME,
        QUEUE_STATUS_ABORTED_TO_ORIGIN, QUEUE_STATUS_COMPLETED,
    };
    use crate::router::{
        compute_domain_separator, encode_execute_with_auth_calldata, hash_exit_intent,
        hash_exit_params, predict_shield_forwarder_address, ShieldParamsAbi, TrackBEip3009Auth,
        TrackBExitParams, ARBITRUM_NEAT_EXIT_ROUTER_HEX,
    };
    use crate::worker::{
        compute_effective_dwell_unix, evaluate_ingress_shield_watcher, replica_stagger_secs,
        run_rofl_dry_run_fork, IngressWatchOutcome, RoflDryRunForkOpts,
    };
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use neat_coprover::config::{
        parse_bytes32, parse_evm_address, ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ARBITRUM,
        ETHEREUM_NATIVE_USDC_HEX, NEAT_V2_MAYAN_REFERRER_HEX, RAILGUN_01X02_VKEY_IPFS,
    };
    use neat_coprover::merkle::push_u256_u64;
    use neat_coprover::mpc::ExitMode;
    use neat_coprover::types::{Eip3009Authorization, ExitParams};
    use serde::Deserialize;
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
            shield_forwarder: None,
            track_b_exit: None,
            split_legs_b64: None,
            split_seed_hex: None,
            compact_legs_b64: None,
            solana_deposit_address: None,
            solana_source_wallet: None,
        };
        (p, job_id)
    }

    #[tokio::test]
    async fn test_appd_mock_key_derivation_and_x25519_seal_open() {
        let appd = RoflAppdClient::local_dev_mock("unit-test");
        let keys1 = appd.derive_enclave_keys().await.unwrap();
        let keys2 = appd.derive_enclave_keys().await.unwrap();
        assert_eq!(keys1.x25519_pubkey_bytes, keys2.x25519_pubkey_bytes);
        assert_eq!(
            keys1.ingress_submitter_evm_address,
            keys2.ingress_submitter_evm_address
        );
        assert_eq!(
            keys1.egress_submitter_evm_address,
            keys2.egress_submitter_evm_address
        );
        assert_eq!(
            keys1.sapphire_submitter_evm_address,
            keys2.sapphire_submitter_evm_address
        );
        assert_ne!(
            keys1.ingress_submitter_evm_address,
            keys1.egress_submitter_evm_address
        );
        assert_ne!(
            keys1.ingress_submitter_evm_address,
            keys1.sapphire_submitter_evm_address
        );
        assert_ne!(
            keys1.egress_submitter_evm_address,
            keys1.sapphire_submitter_evm_address
        );

        let meta = appd
            .publish_boot_metadata(&keys1, RAILGUN_01X02_VKEY_IPFS)
            .await
            .unwrap();
        assert_eq!(meta["neat_x25519_pubkey"], keys1.x25519_pubkey_hex());
        assert_eq!(
            meta["neat_ingress_submitter_addr"],
            keys1.ingress_submitter_address_hex()
        );
        assert_eq!(
            meta["neat_egress_submitter_addr"],
            keys1.egress_submitter_address_hex()
        );
        assert_eq!(
            meta["neat_sapphire_submitter_addr"],
            keys1.sapphire_submitter_address_hex()
        );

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

        // Per-job CSPRNG stagger for identical REPLICA_INDEX=0 containers stays in [0, 25]s and varies across jobs
        let samples: std::collections::HashSet<u64> = (0..32)
            .map(|_| crate::worker::sample_per_job_replica_stagger_secs(0))
            .collect();
        assert!(samples.iter().all(|&s| s <= crate::worker::MULTI_REPLICA_CSPRNG_JITTER_MAX_SECS));
        assert!(samples.len() > 1, "CSPRNG stagger must decorrelate identical replicas");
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

        // Test HTTPS POST /v1/jobs relay endpoint + Hashcash PoW + per-IP rate limit + duplicate rejection + zero-PII log capture
        assert_eq!(DEFAULT_POW_DIFFICULTY_BITS, 20);
        let logger = AuditLogger::capturing();
        let test_difficulty = 10;
        let app = build_relay_router(RelayApiState {
            replica_index: 0,
            x25519_pubkey_hex: format!("0x{}", "11".repeat(32)),
            ingress_submitter_addr_hex: format!("0x{}", "22".repeat(20)),
            egress_submitter_addr_hex: format!("0x{}", "33".repeat(20)),
            sapphire_submitter_addr_hex: format!("0x{}", "44".repeat(20)),
            pow_difficulty_bits: test_difficulty,
            rate_limiter: Arc::new(Mutex::new(IpRateLimiter::new(4, 60))),
            logger: logger.clone(),
            relayed_jobs: Arc::new(Mutex::new(Vec::new())),
            sapphire_relay: None,
            solana_screen: None,
        });
        let mut ct_bytes = vec![0x01u8];
        ct_bytes.extend_from_slice(&[0xAAu8; 64]);
        let req = RelaySealedJobRequest {
            job_id: payload.job_id.clone(),
            not_before: payload.target_dwell_unix,
            encrypted_payload_hex: format!("0x{}", hex::encode(&ct_bytes)),
        };

        // 1. Missing X-Neat-Pow -> 403 FORBIDDEN
        let r_missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "203.0.113.42")
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_missing.status(), StatusCode::FORBIDDEN);

        // 2. Invalid X-Neat-Pow -> 403 FORBIDDEN
        let r_bad_pow = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "203.0.113.42")
                    .header(POW_HEADER_NAME, "definitely-invalid-pow-nonce")
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_pow.status(), StatusCode::FORBIDDEN);

        // 3. Valid Hashcash PoW -> 201 CREATED
        let pow_nonce = solve_hashcash_pow(&job_id, req.not_before, &ct_bytes, test_difficulty);
        assert!(verify_hashcash_pow(
            &job_id,
            req.not_before,
            &ct_bytes,
            &pow_nonce,
            test_difficulty
        ));
        let r1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "203.0.113.42")
                    .header(POW_HEADER_NAME, &pow_nonce)
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::CREATED);

        // 4. Duplicate job_id with valid PoW -> 409 CONFLICT
        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "203.0.113.42")
                    .header(POW_HEADER_NAME, &pow_nonce)
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::CONFLICT);

        // 5. 5th request from same IP exceeds burst=4 -> 429 TOO_MANY_REQUESTS
        let r_rl = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "203.0.113.42")
                    .header(POW_HEADER_NAME, &pow_nonce)
                    .body(Body::from(serde_json::to_vec(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_rl.status(), StatusCode::TOO_MANY_REQUESTS);

        // Zero-PII log audit: job_id prefix present, ZERO raw IPs, ZERO exit_eoa, ZERO spending keys
        let log_out = logger.captured_output();
        assert!(log_out.contains("0xdeadbeef"));
        assert!(!log_out.contains("203.0.113.42"));
        assert!(!log_out.contains(&payload.exit_eoa));
        assert!(!log_out.contains(&payload.spending_key_scalar_dec));
    }

    #[derive(Deserialize)]
    struct ExitIntentVectorJson {
        chain_id: u64,
        verifying_contract: String,
        exit_eoa: String,
        usdc_amount: u128,
        exit_params: ExitParamsVectorJson,
        eip3009_auth: Eip3009VectorJson,
        domain_separator: String,
        exit_params_hash: String,
        exit_intent_digest: String,
        intent_sig: String,
        execute_with_auth_calldata: String,
    }

    #[derive(Deserialize)]
    struct ExitParamsVectorJson {
        dest_solana_wallet: String,
        exit_recovery_eoa: String,
        max_slippage_bps: u16,
        not_before: u64,
        auction_duration: u64,
        max_keeper_tip_usdc: u128,
        gas_drop_sol: u64,
        salt: String,
    }

    #[derive(Deserialize)]
    struct Eip3009VectorJson {
        valid_after: u64,
        valid_before: u64,
        nonce: String,
        v: u8,
        r: String,
        s: String,
    }

    #[test]
    fn test_track_b_eip712_and_calldata_matches_solidity_vector() {
        let vec_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/evm/test/vectors/exit_intent_v2.json");
        let raw = std::fs::read_to_string(&vec_path)
            .expect("contracts/evm/test/vectors/exit_intent_v2.json must exist");
        let v: ExitIntentVectorJson =
            serde_json::from_str(&raw).expect("valid exit_intent_v2.json");

        let verifying_contract = parse_evm_address(&v.verifying_contract).unwrap();
        let exit_eoa = parse_evm_address(&v.exit_eoa).unwrap();
        let exit_params = TrackBExitParams {
            dest_solana_wallet: parse_bytes32(&v.exit_params.dest_solana_wallet).unwrap(),
            exit_recovery_eoa: parse_evm_address(&v.exit_params.exit_recovery_eoa).unwrap(),
            max_slippage_bps: v.exit_params.max_slippage_bps,
            not_before: v.exit_params.not_before,
            auction_duration: v.exit_params.auction_duration,
            max_keeper_tip_usdc: v.exit_params.max_keeper_tip_usdc,
            gas_drop_sol: v.exit_params.gas_drop_sol,
            salt: parse_bytes32(&v.exit_params.salt).unwrap(),
        };
        let auth = TrackBEip3009Auth {
            valid_after: v.eip3009_auth.valid_after,
            valid_before: v.eip3009_auth.valid_before,
            nonce: parse_bytes32(&v.eip3009_auth.nonce).unwrap(),
            v: v.eip3009_auth.v,
            r: parse_bytes32(&v.eip3009_auth.r).unwrap(),
            s: parse_bytes32(&v.eip3009_auth.s).unwrap(),
        };
        let intent_sig = hex::decode(v.intent_sig.strip_prefix("0x").unwrap()).unwrap();

        // 1. Validate Track B enclave policy bounds
        validate_track_b_exit_params(&exit_params, verifying_contract, [0x99u8; 20], v.usdc_amount)
            .expect("canonical Track B params must pass enclave policy");

        // 2. Bit-for-bit EIP-712 DOMAIN_SEPARATOR match
        let rust_domain_sep = compute_domain_separator(v.chain_id, verifying_contract);
        assert_eq!(
            format!("0x{}", hex::encode(rust_domain_sep)),
            v.domain_separator.to_lowercase(),
            "DOMAIN_SEPARATOR mismatch vs Solidity"
        );

        // 3. Bit-for-bit hashExitParams match
        let rust_params_hash = hash_exit_params(&exit_params);
        assert_eq!(
            format!("0x{}", hex::encode(rust_params_hash)),
            v.exit_params_hash.to_lowercase(),
            "exit_params_hash mismatch vs Solidity"
        );

        // 4. Bit-for-bit EIP-712 ExitIntent digest match
        let rust_digest = hash_exit_intent(
            v.chain_id,
            verifying_contract,
            exit_eoa,
            v.usdc_amount,
            rust_params_hash,
        );
        assert_eq!(
            format!("0x{}", hex::encode(rust_digest)),
            v.exit_intent_digest.to_lowercase(),
            "exit_intent_digest mismatch vs Solidity"
        );

        // 5. Bit-for-bit NeatExitRouter.executeWithAuth(...) calldata match
        let rust_calldata = encode_execute_with_auth_calldata(
            ExitMode::CleanModeB,
            exit_eoa,
            v.usdc_amount,
            &exit_params,
            &auth,
            &intent_sig,
        )
        .expect("CleanModeB calldata encoding must succeed");
        assert_eq!(
            format!("0x{}", hex::encode(&rust_calldata)),
            v.execute_with_auth_calldata.to_lowercase(),
            "executeWithAuth calldata mismatch vs Solidity"
        );

        // 6. Hard compliance invariant: AbortedUnshieldToOrigin MUST be forbidden
        assert_eq!(
            encode_execute_with_auth_calldata(
                ExitMode::AbortedUnshieldToOrigin,
                exit_eoa,
                v.usdc_amount,
                &exit_params,
                &auth,
                &intent_sig,
            ),
            Err("router_forbidden_on_flagged_abort")
        );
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

    #[tokio::test]
    async fn test_shield_forwarder_policy_ingress_watcher_and_dwell_anchor() {
        let appd = RoflAppdClient::local_dev_mock("ingress-test");
        let keys = appd.derive_enclave_keys().await.unwrap();
        let logger = AuditLogger::capturing();

        let (mut job, job_id) = sample_payload();
        let factory = [0x55u8; 20];
        let init_hash = [0xAAu8; 32];
        let npk = [0x12u8; 32];
        let abi_p = ShieldParamsAbi {
            npk,
            encrypted_bundle: [[0x01u8; 32], [0x02u8; 32], [0x03u8; 32]],
            shield_key: [0x04u8; 32],
            recovery_addr: parse_evm_address(&job.unshield_to_origin_addr).unwrap(),
            refund_after: job.created_at_unix + 86_400,
            max_keeper_tip_usdc: 250_000,
        };
        let predicted = predict_shield_forwarder_address(factory, init_hash, &abi_p);

        job.shield_forwarder = Some(ShieldForwarderJob {
            factory_addr: format!("0x{}", hex::encode(factory)),
            predicted_forwarder: format!("0x{}", hex::encode(predicted)),
            npk: format!("0x{}", hex::encode(npk)),
            encrypted_bundle: [
                format!("0x{}", hex::encode([0x01u8; 32])),
                format!("0x{}", hex::encode([0x02u8; 32])),
                format!("0x{}", hex::encode([0x03u8; 32])),
            ],
            shield_key: format!("0x{}", hex::encode([0x04u8; 32])),
            recovery_addr: job.unshield_to_origin_addr.clone(),
            refund_after: abi_p.refund_after,
            max_keeper_tip_usdc: abi_p.max_keeper_tip_usdc,
        });

        // 1. Valid policy passes with CREATE2 verification
        validate_shield_forwarder_policy(
            &job,
            job.shield_forwarder.as_ref().unwrap(),
            None,
            Some(init_hash),
        )
        .unwrap();

        // 2. Rejects tip > $5.00, refund_after < +24h, recovery != origin, and wrong CREATE2 address
        let mut bad_tip = job.shield_forwarder.clone().unwrap();
        bad_tip.max_keeper_tip_usdc = MAX_SHIELD_KEEPER_TIP_USDC + 1;
        assert_eq!(
            validate_shield_forwarder_policy(&job, &bad_tip, None, None),
            Err("shield_keeper_tip_exceeds_5_usdc")
        );

        let mut bad_refund = job.shield_forwarder.clone().unwrap();
        bad_refund.refund_after = job.created_at_unix + 86_399;
        assert_eq!(
            validate_shield_forwarder_policy(&job, &bad_refund, None, None),
            Err("shield_refund_after_below_24h")
        );

        let mut bad_rec = job.shield_forwarder.clone().unwrap();
        bad_rec.recovery_addr = job.exit_eoa.clone();
        assert_eq!(
            validate_shield_forwarder_policy(&job, &bad_rec, None, None),
            Err("shield_recovery_mismatch_origin")
        );

        let mut bad_pred = job.shield_forwarder.clone().unwrap();
        bad_pred.predicted_forwarder = format!("0x{}", "77".repeat(20));
        assert_eq!(
            validate_shield_forwarder_policy(&job, &bad_pred, None, Some(init_hash)),
            Err("predicted_forwarder_create2_mismatch")
        );

        // 3. Ingress watcher states: Waiting -> Stagger -> Ready -> Expired
        let now = job.created_at_unix + 100;
        assert_eq!(
            evaluate_ingress_shield_watcher(
                &job_id,
                &job,
                &keys,
                50_000_000, // too small for 100 USDC tranche
                None,
                25,
                25,
                None,
                Some(init_hash),
                0,
                now,
                &logger
            )
            .unwrap(),
            IngressWatchOutcome::WaitingForDeposit
        );

        // Replica 2 must wait 30s stagger after deposit first seen
        assert_eq!(
            evaluate_ingress_shield_watcher(
                &job_id,
                &job,
                &keys,
                102_000_000,
                Some(now),
                25,
                25,
                None,
                Some(init_hash),
                2,
                now + 10,
                &logger
            )
            .unwrap(),
            IngressWatchOutcome::WaitingReplicaStagger {
                ready_at_unix: now + 30
            }
        );

        // Replica 0 (or after stagger) -> ReadyDeployAndShield
        match evaluate_ingress_shield_watcher(
            &job_id,
            &job,
            &keys,
            102_000_000,
            Some(now),
            25,
            25,
            None,
            Some(init_hash),
            0,
            now,
            &logger,
        )
        .unwrap()
        {
            IngressWatchOutcome::ReadyDeployAndShield {
                predicted_forwarder,
                expected_shielded_usdc,
                keeper_tip_usdc,
                calldata,
                ..
            } => {
                assert_eq!(predicted_forwarder, predicted);
                assert_eq!(keeper_tip_usdc, 250_000);
                assert!(expected_shielded_usdc > 100_250_626);
                assert_eq!(calldata.len(), 4 + 9 * 32);
            }
            other => panic!("expected ReadyDeployAndShield, got {other:?}"),
        }

        // Past refund_after without deposit -> ExpiredRefundable
        match evaluate_ingress_shield_watcher(
            &job_id,
            &job,
            &keys,
            0,
            None,
            25,
            25,
            None,
            Some(init_hash),
            0,
            abi_p.refund_after,
            &logger,
        )
        .unwrap()
        {
            IngressWatchOutcome::ExpiredRefundable {
                sapphire_claim_calldata,
            } => {
                assert_eq!(sapphire_claim_calldata.len(), 68);
                assert_eq!(sapphire_claim_calldata[67], QUEUE_STATUS_ABORTED_TO_ORIGIN);
            }
            other => panic!("expected ExpiredRefundable, got {other:?}"),
        }

        // 4. Dwell anchoring strictly enforces `max(target_dwell, shield_block_timestamp + 3600)`
        let slow_bridge_shield_ts = job.created_at_unix + 420; // 7m bridge delay
        assert_eq!(
            compute_effective_dwell_unix(job.target_dwell_unix, slow_bridge_shield_ts),
            slow_bridge_shield_ts + 3_600
        );
        assert_eq!(
            compute_effective_dwell_unix(job.created_at_unix + 28_800, slow_bridge_shield_ts),
            job.created_at_unix + 28_800
        );
        assert_eq!(
            ARBITRUM_NEAT_EXIT_ROUTER_HEX,
            "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4"
        );
    }

    #[test]
    fn test_standardized_tier_sizing_satisfies_railgun_solvency_on_all_tiers() {
        use crate::policy::{compute_standardized_tier_sizing, STANDARDIZED_TRANCHE_TIERS_USD};
        use neat_coprover::config::CHAIN_ID_ETHEREUM;

        for chain_id in [CHAIN_ID_ARBITRUM, CHAIN_ID_ETHEREUM] {
            for &tier in &STANDARDIZED_TRANCHE_TIERS_USD {
                let s = compute_standardized_tier_sizing(tier, chain_id)
                    .expect("valid standardized tier");
                assert!(
                    s.expected_post_shield_usdc >= s.gross_unshield_usdc,
                    "tier ${tier} on chain {chain_id} violates RailgunSolvency"
                );
                assert!(
                    s.band_min_post_shield_usdc >= s.gross_unshield_usdc,
                    "tier ${tier} band_min violates RailgunSolvency"
                );
                assert!(s.band_min_post_shield_usdc <= s.expected_post_shield_usdc);
                assert!(s.expected_post_shield_usdc <= s.band_max_post_shield_usdc);
                assert_eq!(s.standardized_leg1_target_usdc % 250_000, 0);
            }
        }
    }

    #[test]
    fn test_export_and_verify_x25519_seal_v2_vector() {
        use x25519_dalek::{PublicKey, StaticSecret};

        let enclave_sk_bytes = [0x11u8; 32];
        let eph_sk_bytes = [0x22u8; 32];
        let nonce_bytes = [0x33u8; 12];
        let mut job_id = [0u8; 32];
        job_id[0] = 0xCA;
        job_id[1] = 0xFE;
        job_id[2] = 0xBA;
        job_id[3] = 0xBE;

        let enclave_sk = StaticSecret::from(enclave_sk_bytes);
        let enclave_pk = PublicKey::from(&enclave_sk);

        let (mut payload, _) = sample_payload();
        payload.job_id = format!("0x{}", hex::encode(job_id));
        payload.exit_params.exit_router_contract = ARBITRUM_NEAT_EXIT_ROUTER_HEX.to_string();
        payload.eip3009_auth.to = ARBITRUM_NEAT_EXIT_ROUTER_HEX.to_string();
        let plaintext_str = serde_json::to_string(&payload).unwrap();

        let det = seal_bytes_deterministic(
            enclave_pk.as_bytes(),
            eph_sk_bytes,
            nonce_bytes,
            &job_id,
            plaintext_str.as_bytes(),
        )
        .unwrap();
        let sealed = det.sealed;
        let eph_pk_bytes = det.eph_pubkey;
        let aead_key = det.aead_key;

        // Round-trip open_job_payload verification
        let opened = open_job_payload(&enclave_sk, &job_id, &sealed).unwrap();
        assert_eq!(opened.job_id, payload.job_id);
        assert_eq!(opened.tranche_usdc, payload.tranche_usdc);

        // Export canonical cross-language vector for apps/web Vitest
        let vec_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
        std::fs::create_dir_all(&vec_dir).unwrap();
        let vec_json = serde_json::json!({
            "envelope_version": 1,
            "hkdf_salt_utf8": "neat-rofl-x25519-v2",
            "enclave_secret_hex": format!("0x{}", hex::encode(enclave_sk_bytes)),
            "enclave_pubkey_hex": format!("0x{}", hex::encode(enclave_pk.as_bytes())),
            "ephemeral_secret_hex": format!("0x{}", hex::encode(eph_sk_bytes)),
            "ephemeral_pubkey_hex": format!("0x{}", hex::encode(eph_pk_bytes)),
            "nonce_hex": format!("0x{}", hex::encode(nonce_bytes)),
            "job_id_hex": format!("0x{}", hex::encode(job_id)),
            "derived_aead_key_hex": format!("0x{}", hex::encode(aead_key)),
            "plaintext_utf8": plaintext_str,
            "sealed_hex": format!("0x{}", hex::encode(&sealed)),
        });
        std::fs::write(
            vec_dir.join("x25519_seal_v2.json"),
            serde_json::to_string_pretty(&vec_json).unwrap() + "\n",
        )
        .unwrap();
    }

    #[tokio::test]
    async fn test_multi_wallet_8_legs_fits_4096_and_policy_isolation() {
        use crate::crypto::{encode_split_legs_b64, CompactSplitLeg, MAX_SEALED_PAYLOAD_BYTES};
        let appd = RoflAppdClient::local_dev_mock("multi-split-8");
        let keys = appd.derive_enclave_keys().await.unwrap();

        let (mut p, job_id) = sample_payload();
        p.tranche_usdc = 500_000_000;
        p.eip3009_auth.value = 500_000_000;
        p.track_b_exit = Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", "aa".repeat(32)),
            exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
            max_slippage_bps: 300,
            not_before: p.target_dwell_unix,
            auction_duration: 300,
            max_keeper_tip_usdc: 100_000,
            gas_drop_sol: 0,
            salt: format!("0x{}", "cc".repeat(32)),
        });

        let mut extra = Vec::new();
        for i in 1..8usize {
            let mut dest = [0u8; 32];
            dest[0] = (i as u8) + 1;
            dest[31] = 0x55;
            let mut eoa = [0u8; 20];
            eoa[0] = 0x90;
            eoa[19] = i as u8;
            extra.push(CompactSplitLeg {
                dest_solana_wallet: dest,
                tranche_usdc: 500_000_000 + (i as u128) * 100_000_000,
                min_out_lamports: 1_000_000,
                not_before: p.target_dwell_unix + (i as u64) * 900,
                exit_jitter_secs: 180 + (i as u64) * 30,
                exit_eoa: eoa,
                random_change: 100_000 + i as u128,
                eip3009_r: [0x11; 32],
                eip3009_s: [0x22; 32],
                eip3009_v: 27,
                exit_intent_sig: [0x33; 65],
            });
        }
        p.split_seed_hex = Some(format!("0x{}", "5a".repeat(32)));
        p.split_legs_b64 = Some(encode_split_legs_b64(&extra).unwrap());

        // 1. Validate 8-wallet sealed payload fits strictly within NeatJobQueue.MAX_PAYLOAD_BYTES (4096)
        let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id, &p).unwrap();
        assert!(
            sealed.len() <= MAX_SEALED_PAYLOAD_BYTES,
            "8-wallet sealed payload {} exceeded 4096 bytes",
            sealed.len()
        );
        let opened = open_job_payload(&keys.x25519_secret(), &job_id, &sealed).unwrap();
        validate_enclave_job_policy(&opened, EnclavePolicy::default()).unwrap();
        let resolved = opened.resolve_exit_legs().unwrap();
        assert_eq!(resolved.len(), 8);

        // 1b. Verify auth_nonce & intent_salt depend on secret split_seed (never derivable from job_id alone)
        let seed_a = [0x5au8; 32];
        let seed_b = [0xa5u8; 32];
        let n_a = crate::crypto::derive_split_leg_auth_nonce(&seed_a, &p.job_id, 1).unwrap();
        let n_b = crate::crypto::derive_split_leg_auth_nonce(&seed_b, &p.job_id, 1).unwrap();
        let s_a = crate::crypto::derive_split_leg_intent_salt(&seed_a, &p.job_id, 1).unwrap();
        let s_b = crate::crypto::derive_split_leg_intent_salt(&seed_b, &p.job_id, 1).unwrap();
        assert_eq!(resolved[1].auth_nonce, n_a);
        assert_eq!(resolved[1].intent_salt, s_a);
        assert_ne!(n_a, n_b, "auth_nonce must change when split_seed changes");
        assert_ne!(s_a, s_b, "intent_salt must change when split_seed changes");
        assert_ne!(n_a, s_a, "auth_nonce and intent_salt must be domain-separated");
        let legacy_nonce = neat_coprover::merkle::keccak256(
            format!("neat-v2-auth:{}:1", p.job_id.to_lowercase()).as_bytes(),
        );
        let legacy_salt = neat_coprover::merkle::keccak256(
            format!("neat-v2-salt:{}:1", p.job_id.to_lowercase()).as_bytes(),
        );
        assert_ne!(n_a, legacy_nonce);
        assert_ne!(s_a, legacy_salt);

        // 2. Reject duplicate exit_eoa across legs (Lean Theorem 17)
        let mut dup_extra = extra.clone();
        dup_extra[1].exit_eoa = dup_extra[0].exit_eoa;
        let mut bad_dup = p.clone();
        bad_dup.split_legs_b64 = Some(encode_split_legs_b64(&dup_extra).unwrap());
        assert_eq!(
            validate_enclave_job_policy(&bad_dup, EnclavePolicy::default()),
            Err("duplicate_split_exit_eoa")
        );

        // 3. Reject non-monotone schedule (Lean Theorem 15)
        let mut bad_sched_extra = extra.clone();
        bad_sched_extra[1].not_before = bad_sched_extra[0].not_before - 1;
        let mut bad_sched = p.clone();
        bad_sched.split_legs_b64 = Some(encode_split_legs_b64(&bad_sched_extra).unwrap());
        assert_eq!(
            validate_enclave_job_policy(&bad_sched, EnclavePolicy::default()),
            Err("split_schedule_not_monotone_or_below_dwell")
        );
    }

    #[tokio::test]
    async fn test_chained_3_wallet_split_groth16_proving_and_ppoi_fail_closed() {
        use crate::crypto::{encode_split_legs_b64, CompactSplitLeg};
        use crate::queue::PendingQueueJob;
        use crate::worker::{
            compute_total_gross_for_legs, process_sealed_job_leg, RoflJobOutcome, RoflProverEngine,
        };
        use ark_bn254::Fr as Bn254Fr;
        use neat_coprover::bjj::{BabyJubFr, BjjPoint};
        use neat_coprover::config::{parse_evm_address, ARBITRUM_NATIVE_USDC_HEX};
        use neat_coprover::merkle::{evm_address_to_fr, PoseidonMerkleTree, ShieldRecord};
        use neat_coprover::mpc::ExitMode;
        use neat_coprover::poseidon::{poseidon2, poseidon3};
        use neat_coprover::ppoi::PpoiCleanSetSnapshot;
        use std::collections::HashSet;

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let wasm_path = repo_root.join("spikes/co-railgun/artifacts/01x02.wasm");
        let zkey_path = repo_root.join("spikes/co-railgun/artifacts/01x02.zkey");
        if !wasm_path.exists() || !zkey_path.exists() {
            return;
        }

        let engine = RoflProverEngine::load(&wasm_path, &zkey_path).unwrap();
        let appd = RoflAppdClient::local_dev_mock("chained-3-split");
        let keys = appd.derive_enclave_keys().await.unwrap();
        let logger = AuditLogger::capturing();

        let sk = BabyJubFr::from(123456789u64);
        let pub_key = BjjPoint::base8().mul_bjj_scalar(sk);
        let null_key = Bn254Fr::from(987654321u64);
        let mpk = poseidon3(pub_key.x, pub_key.y, null_key);
        let rand_in = Bn254Fr::from(11111u64);
        let npk = poseidon2(mpk, rand_in);
        let token_addr = parse_evm_address(ARBITRUM_NATIVE_USDC_HEX).unwrap();
        let token_fr = evm_address_to_fr(&token_addr);

        let (mut payload, job_id) = sample_payload();
        // Randomized 3-wallet split of $1000: $370 + $415 + $215 = $1000
        let leg_amounts: [u128; 3] = [370_000_000, 415_000_000, 215_000_000];
        payload.tranche_usdc = leg_amounts[0];
        payload.eip3009_auth.value = leg_amounts[0];
        payload.spending_key_scalar_dec = sk.to_string();
        payload.public_key_x_dec = pub_key.x.to_string();
        payload.public_key_y_dec = pub_key.y.to_string();
        payload.nullifying_key_dec = null_key.to_string();
        payload.npk_dec = npk.to_string();
        payload.random_in_dec = rand_in.to_string();
        payload.random_change_dec = "22222".to_string();
        payload.track_b_exit = Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", "a1".repeat(32)),
            exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
            max_slippage_bps: 300,
            not_before: payload.target_dwell_unix,
            auction_duration: 300,
            max_keeper_tip_usdc: 100_000,
            gas_drop_sol: 0,
            salt: format!("0x{}", "cc".repeat(32)),
        });

        let extra = vec![
            CompactSplitLeg {
                dest_solana_wallet: [0xb2; 32],
                tranche_usdc: leg_amounts[1],
                min_out_lamports: 1_000_000,
                not_before: payload.target_dwell_unix + 1200,
                exit_jitter_secs: 240,
                exit_eoa: [0x41; 20],
                random_change: 33333,
                eip3009_r: [0x11; 32],
                eip3009_s: [0x22; 32],
                eip3009_v: 27,
                exit_intent_sig: [0x33; 65],
            },
            CompactSplitLeg {
                dest_solana_wallet: [0xc3; 32],
                tranche_usdc: leg_amounts[2],
                min_out_lamports: 1_000_000,
                not_before: payload.target_dwell_unix + 2700,
                exit_jitter_secs: 300,
                exit_eoa: [0x42; 20],
                random_change: 44444,
                eip3009_r: [0x11; 32],
                eip3009_s: [0x22; 32],
                eip3009_v: 27,
                exit_intent_sig: [0x33; 65],
            },
        ];
        payload.split_seed_hex = Some(format!("0x{}", "6b".repeat(32)));
        payload.split_legs_b64 = Some(encode_split_legs_b64(&extra).unwrap());

        let all_legs = payload.resolve_exit_legs().unwrap();
        let total_gross = compute_total_gross_for_legs(&all_legs, 25).unwrap();
        let initial_shield_val = total_gross + 5_000_000; // +$5 private leftover buffer

        let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id, &payload).unwrap();
        let pending = PendingQueueJob {
            job_id,
            not_before: payload.target_dwell_unix,
            encrypted_payload: sealed,
        };

        let mut tree = PoseidonMerkleTree::new(2);
        let shield_commit = poseidon3(npk, token_fr, Bn254Fr::from(initial_shield_val));
        tree.insert_leaf(0, shield_commit);
        tree.shields.push(ShieldRecord {
            block_number: 1,
            tx_hash: "0x01".to_string(),
            tree_number: 2,
            leaf_index: 0,
            npk,
            token_address: token_addr,
            value: initial_shield_val,
            commitment_hash: shield_commit,
        });

        let clean_ppoi = PpoiCleanSetSnapshot {
            chain_id: CHAIN_ID_ARBITRUM,
            tree_number: 2,
            clean_set_root_hex: "0x01".to_string(),
            providers: vec!["ChainalysisOFAC".to_string()],
            fetched_at_unix: payload.target_dwell_unix + 5000,
            clean_leaf_indices: HashSet::from([0]),
            flagged_leaf_indices: HashSet::new(),
        };

        // Leg 1 before Leg 0's change commitment is in tree must return WaitingForChangeCommit
        let early_leg1 = process_sealed_job_leg(
            &pending,
            1,
            &keys,
            &engine,
            &tree,
            &clean_ppoi,
            25,
            0,
            None,
            "https://arb1.arbitrum.io/rpc",
            "https://rpc.flashbots.net/fast",
            EnclavePolicy::default(),
            0,
            payload.target_dwell_unix + 5000,
            7200,
            &logger,
        )
        .unwrap();
        assert!(matches!(early_leg1, RoflJobOutcome::WaitingForChangeCommit));

        // Prove all 3 chained legs sequentially, inserting each leg's commitment_out_0 into the Merkle tree!
        for (idx, expected_net) in leg_amounts.iter().enumerate() {
            let out = process_sealed_job_leg(
                &pending,
                idx,
                &keys,
                &engine,
                &tree,
                &clean_ppoi,
                25,
                0,
                None,
                "https://arb1.arbitrum.io/rpc",
                "https://rpc.flashbots.net/fast",
                EnclavePolicy::default(),
                0,
                payload.target_dwell_unix + 5000,
                7200,
                &logger,
            )
            .unwrap();
            let RoflJobOutcome::Proved(proved) = out else {
                panic!("leg {idx} expected Proved, got {out:?}");
            };
            assert_eq!(proved.exit_mode, ExitMode::CleanModeB);
            assert_eq!(proved.task.net_unshield_usdc, *expected_net);
            assert_eq!(proved.task.unshield_recipient, all_legs[idx].exit_eoa);
            assert!(proved.exit_router_calldata.is_some());
            // Anchor private change UTXO into tree for next chained leg!
            tree.insert_leaf((idx as u32) + 1, proved.task.commitment_out_0);
        }

        // Flagged PPOI on initial shield MUST hard-abort to origin on Leg 0 with ZERO router calldata (Lean Theorem 16)
        let flagged_ppoi = PpoiCleanSetSnapshot {
            chain_id: CHAIN_ID_ARBITRUM,
            tree_number: 2,
            clean_set_root_hex: "0x01".to_string(),
            providers: vec!["ChainalysisOFAC".to_string()],
            fetched_at_unix: payload.target_dwell_unix + 5000,
            clean_leaf_indices: HashSet::new(),
            flagged_leaf_indices: HashSet::from([0]),
        };
        let aborted = process_sealed_job_leg(
            &pending,
            0,
            &keys,
            &engine,
            &tree,
            &flagged_ppoi,
            25,
            0,
            None,
            "https://arb1.arbitrum.io/rpc",
            "https://rpc.flashbots.net/fast",
            EnclavePolicy::default(),
            0,
            payload.target_dwell_unix + 5000,
            7200,
            &logger,
        )
        .unwrap();
        let RoflJobOutcome::Proved(ab) = aborted else {
            panic!("expected hard abort Proved");
        };
        assert_eq!(ab.exit_mode, ExitMode::AbortedUnshieldToOrigin);
        assert!(ab.exit_router_calldata.is_none());
        assert_eq!(ab.task.gross_unshield_usdc, initial_shield_val);
    }

    #[tokio::test]
    async fn test_100_wallet_compact_seeded_split_fits_16kb_and_signs_valid_intents() {
        use crate::crypto::{
            encode_compact_seeded_legs_b64, CompactSeededLeg, MAX_SEALED_PAYLOAD_BYTES,
            MAX_SPLIT_LEGS,
        };
        use crate::router::{
            hash_exit_intent, hash_exit_params, hash_usdc_transfer_with_authorization,
            TrackBExitParams,
        };
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

        let appd = RoflAppdClient::local_dev_mock("multi-split-100");
        let keys = appd.derive_enclave_keys().await.unwrap();

        let (mut p, job_id) = sample_payload();
        p.tranche_usdc = 50_000_000;
        p.eip3009_auth.value = 50_000_000;
        p.track_b_exit = Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", "aa".repeat(32)),
            exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
            max_slippage_bps: 300,
            not_before: p.target_dwell_unix,
            auction_duration: 300,
            max_keeper_tip_usdc: 100_000,
            gas_drop_sol: 0,
            salt: format!("0x{}", "cc".repeat(32)),
        });
        p.split_seed_hex = Some(format!("0x{}", "77".repeat(32)));

        let mut compact = Vec::with_capacity(MAX_SPLIT_LEGS - 1);
        for i in 1..MAX_SPLIT_LEGS {
            let mut dest = [0u8; 32];
            dest[0] = (i as u8) + 1;
            dest[15] = (i as u8).wrapping_mul(13);
            dest[31] = 0x55;
            compact.push(CompactSeededLeg {
                dest_solana_wallet: dest,
                tranche_usdc: 25_000_000 + (i as u128) * 1_000_000,
                delta_delay_secs: 60 + (i as u16) * 5,
                exit_jitter_secs: 180 + ((i as u16) % 600),
            });
        }
        p.compact_legs_b64 = Some(encode_compact_seeded_legs_b64(&compact).unwrap());

        // 1. Validate 100-wallet sealed payload fits strictly under 16,384 bytes (Lean Theorem 18)
        let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id, &p).unwrap();
        assert!(
            sealed.len() <= MAX_SEALED_PAYLOAD_BYTES,
            "100-wallet sealed payload {} exceeded 16384 bytes",
            sealed.len()
        );
        assert!(
            sealed.len() < 8_500,
            "expected compact 100-wallet payload < 8.5 KB, got {}",
            sealed.len()
        );

        let opened = open_job_payload(&keys.x25519_secret(), &job_id, &sealed).unwrap();
        validate_enclave_job_policy(&opened, EnclavePolicy::default()).unwrap();
        let resolved = opened.resolve_exit_legs().unwrap();
        assert_eq!(resolved.len(), 100);

        // 2. Cryptographically verify ecrecover on derived leg 99 for BOTH EIP-3009 and EIP-712 ExitIntent!
        let leg99 = &resolved[99];
        let token_addr = neat_coprover::config::parse_evm_address(&opened.token).unwrap();
        let router_addr =
            neat_coprover::config::parse_evm_address(&opened.exit_params.exit_router_contract)
                .unwrap();
        let auth_digest = hash_usdc_transfer_with_authorization(
            opened.chain_id,
            token_addr,
            leg99.exit_eoa,
            router_addr,
            leg99.tranche_usdc,
            leg99.auth_valid_after,
            leg99.auth_valid_before,
            leg99.auth_nonce,
        );
        let mut auth_rs = [0u8; 64];
        auth_rs[0..32].copy_from_slice(&leg99.auth_r);
        auth_rs[32..64].copy_from_slice(&leg99.auth_s);
        let auth_sig = Signature::from_slice(&auth_rs).unwrap();
        let auth_vk = VerifyingKey::recover_from_prehash(
            &auth_digest,
            &auth_sig,
            RecoveryId::try_from(leg99.auth_v - 27).unwrap(),
        )
        .unwrap();
        let auth_uncomp = auth_vk.to_encoded_point(false);
        let auth_hash = neat_coprover::merkle::keccak256(&auth_uncomp.as_bytes()[1..65]);
        assert_eq!(&auth_hash[12..32], &leg99.exit_eoa);

        let tb_params = TrackBExitParams {
            dest_solana_wallet: leg99.dest_solana_wallet,
            exit_recovery_eoa: leg99.exit_recovery_eoa,
            max_slippage_bps: 300,
            not_before: leg99.router_not_before,
            auction_duration: 300,
            max_keeper_tip_usdc: 100_000,
            gas_drop_sol: 0,
            salt: leg99.intent_salt,
        };
        assert_ne!(
            leg99.exit_recovery_eoa,
            neat_coprover::config::parse_evm_address(
                &opened.track_b_exit.as_ref().unwrap().exit_recovery_eoa,
            )
            .unwrap(),
            "v2.5.0: compact split legs must derive unique per-leg exit_recovery_eoa"
        );
        let intent_digest = hash_exit_intent(
            opened.chain_id,
            router_addr,
            leg99.exit_eoa,
            leg99.tranche_usdc,
            hash_exit_params(&tb_params),
        );
        let intent_sig = Signature::from_slice(&leg99.exit_intent_sig[0..64]).unwrap();
        let intent_vk = VerifyingKey::recover_from_prehash(
            &intent_digest,
            &intent_sig,
            RecoveryId::try_from(leg99.exit_intent_sig[64] - 27).unwrap(),
        )
        .unwrap();
        let intent_uncomp = intent_vk.to_encoded_point(false);
        let intent_hash = neat_coprover::merkle::keccak256(&intent_uncomp.as_bytes()[1..65]);
        assert_eq!(&intent_hash[12..32], &leg99.exit_eoa);
    }

    #[test]
    fn test_sapphire_16kb_gas_limits_within_15m_block_cap() {
        use crate::queue::{
            compute_sapphire_submit_gas_limit, SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT,
        };
        const SAPPHIRE_MAINNET_BLOCK_GAS_LIMIT: u64 = 15_000_000;

        assert_eq!(SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT, 12_000_000);
        const {
            assert!(SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT < SAPPHIRE_MAINNET_BLOCK_GAS_LIMIT);
        }

        assert_eq!(compute_sapphire_submit_gas_limit(2_500), 3_000_000);
        assert_eq!(compute_sapphire_submit_gas_limit(3_500), 3_000_000);
        assert_eq!(compute_sapphire_submit_gas_limit(8_000), 10_000_000);
        assert_eq!(compute_sapphire_submit_gas_limit(16_384), 13_500_000);
        assert!(compute_sapphire_submit_gas_limit(16_384) < SAPPHIRE_MAINNET_BLOCK_GAS_LIMIT);
    }

    #[tokio::test]
    async fn test_v24_true_any_amount_proportional_scaling_slippage_and_1to1_auto_stagger() {
        use crate::policy::{
            min_split_leg_usdc_for_chain, MIN_SPLIT_LEG_ARB_USDC, MIN_SPLIT_LEG_ETH_USDC,
        };
        use crate::queue::PendingQueueJob;
        use crate::router::{
            hash_exit_intent, hash_exit_params, hash_usdc_transfer_with_authorization,
            TrackBExitParams,
        };
        use crate::worker::{process_sealed_job_leg, RoflJobOutcome, RoflProverEngine};
        use ark_bn254::Fr as Bn254Fr;
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        use neat_coprover::bjj::{BabyJubFr, BjjPoint};
        use neat_coprover::config::{
            parse_evm_address, ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ETHEREUM,
            ETHEREUM_NATIVE_USDC_HEX,
        };
        use neat_coprover::merkle::{evm_address_to_fr, PoseidonMerkleTree, ShieldRecord};
        use neat_coprover::mpc::ExitMode;
        use neat_coprover::poseidon::{poseidon2, poseidon3};
        use neat_coprover::ppoi::PpoiCleanSetSnapshot;
        use std::collections::HashSet;

        let appd = RoflAppdClient::local_dev_mock("v24-any-amount");
        let keys = appd.derive_enclave_keys().await.unwrap();
        let logger = AuditLogger::capturing();

        // 1. Odd arbitrary $23.47 Arbitrum 1->1 job with -3% SOL/USD slippage (actual shielded = $22.7659)
        let (mut p_arb, job_id_arb) = sample_payload();
        p_arb.chain_id = CHAIN_ID_ARBITRUM;
        p_arb.token = ARBITRUM_NATIVE_USDC_HEX.to_string();
        p_arb.tranche_usdc = 23_470_000;
        p_arb.eip3009_auth.value = 23_470_000;
        p_arb.split_seed_hex = Some(format!("0x{}", "42".repeat(32)));
        p_arb.track_b_exit = Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", "ab".repeat(32)),
            exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
            max_slippage_bps: 300,
            not_before: p_arb.target_dwell_unix,
            auction_duration: 300,
            max_keeper_tip_usdc: 100_000,
            gas_drop_sol: 0,
            salt: format!("0x{}", "cc".repeat(32)),
        });
        validate_enclave_job_policy(&p_arb, EnclavePolicy::default()).unwrap();

        // Ingress watcher accepts odd $22.77 arrival even though quoted tranche was $23.47 (-3% SOL move!)
        let factory = [0x55u8; 20];
        let init_hash = [0xAAu8; 32];
        let npk_b = [0x12u8; 32];
        let abi_p = ShieldParamsAbi {
            npk: npk_b,
            encrypted_bundle: [[0x01u8; 32], [0x02u8; 32], [0x03u8; 32]],
            shield_key: [0x04u8; 32],
            recovery_addr: parse_evm_address(&p_arb.unshield_to_origin_addr).unwrap(),
            refund_after: p_arb.created_at_unix + 86_400,
            max_keeper_tip_usdc: 100_000,
        };
        let pred = predict_shield_forwarder_address(factory, init_hash, &abi_p);
        p_arb.shield_forwarder = Some(ShieldForwarderJob {
            factory_addr: format!("0x{}", hex::encode(factory)),
            predicted_forwarder: format!("0x{}", hex::encode(pred)),
            npk: format!("0x{}", hex::encode(npk_b)),
            encrypted_bundle: [
                format!("0x{}", hex::encode([0x01u8; 32])),
                format!("0x{}", hex::encode([0x02u8; 32])),
                format!("0x{}", hex::encode([0x03u8; 32])),
            ],
            shield_key: format!("0x{}", hex::encode([0x04u8; 32])),
            recovery_addr: p_arb.unshield_to_origin_addr.clone(),
            refund_after: abi_p.refund_after,
            max_keeper_tip_usdc: 100_000,
        });
        let dipped_arrival = 22_770_000u128; // -3% below quoted $23.47
        let watch = evaluate_ingress_shield_watcher(
            &job_id_arb,
            &p_arb,
            &keys,
            dipped_arrival,
            Some(p_arb.created_at_unix + 10),
            25,
            25,
            None,
            Some(init_hash),
            0,
            p_arb.created_at_unix + 10,
            &logger,
        )
        .unwrap();
        let actual_shielded_arb = match watch {
            IngressWatchOutcome::ReadyDeployAndShield {
                expected_shielded_usdc,
                ..
            } => expected_shielded_usdc,
            other => panic!("expected ReadyDeployAndShield for slipped any-amount deposit, got {other:?}"),
        };

        // Resolve 1->1 auto-staggered legs proportionally from actual_shielded_arb
        let arb_legs = p_arb
            .resolve_exit_legs_for_shield(actual_shielded_arb, 25)
            .unwrap();
        let arb_legs_replica2 = p_arb
            .resolve_exit_legs_for_shield(actual_shielded_arb, 25)
            .unwrap();
        assert_eq!(arb_legs, arb_legs_replica2, "replica-0 and replica-2 must agree bit-for-bit");
        assert!(
            (2..=3).contains(&arb_legs.len()),
            "Arbitrum >= $20 1->1 must auto-stagger into 2..=3 legs, got {}",
            arb_legs.len()
        );
        let arb_gross_sum: u128 = arb_legs
            .iter()
            .map(|l| l.gross_unshield_usdc.unwrap())
            .sum();
        let (expected_arb_quantized, expected_arb_change) =
            crate::policy::quantize_total_gross_usdc(actual_shielded_arb);
        assert_eq!(
            arb_gross_sum, expected_arb_quantized,
            "v2.5.0 quantized gross sum must match $2 total step"
        );
        assert_eq!(
            arb_gross_sum + expected_arb_change,
            actual_shielded_arb,
            "gross + private 0zk change must conserve actual shielded note exactly"
        );
        assert!(expected_arb_change < crate::policy::QUANTIZE_TOTAL_STEP_LOW_USDC);
        let mut seen_eoas = HashSet::new();
        let mut seen_recoveries = HashSet::new();
        for (i, leg) in arb_legs.iter().enumerate() {
            let g = leg.gross_unshield_usdc.unwrap();
            assert_eq!(g % 1_000_000, 0, "Arbitrum leg gross must be exact whole dollar");
            assert!(leg.tranche_usdc >= MIN_SPLIT_LEG_ARB_USDC);
            assert!(g < actual_shielded_arb);
            assert!(seen_eoas.insert(leg.exit_eoa), "distinct exitEOA per leg");
            assert!(
                seen_recoveries.insert(leg.exit_recovery_eoa),
                "v2.5.0: distinct exit_recovery_eoa (Mayan trader) per leg"
            );
            assert_ne!(leg.exit_eoa, leg.exit_recovery_eoa);
            if i > 0 {
                assert!(leg.not_before >= arb_legs[i - 1].not_before + 300);
            }
        }

        // 2. Odd arbitrary $2,377.42 Ethereum L1 1->1 job (+4% SOL rally -> $2,472.51 shielded)
        let (mut p_eth, _) = sample_payload();
        p_eth.chain_id = CHAIN_ID_ETHEREUM;
        p_eth.token = ETHEREUM_NATIVE_USDC_HEX.to_string();
        p_eth.tranche_usdc = 2_377_420_000;
        p_eth.eip3009_auth.value = 2_377_420_000;
        p_eth.split_seed_hex = Some(format!("0x{}", "99".repeat(32)));
        p_eth.track_b_exit = Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", "cd".repeat(32)),
            exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
            max_slippage_bps: 300,
            not_before: p_eth.target_dwell_unix,
            auction_duration: 300,
            max_keeper_tip_usdc: 750_000,
            gas_drop_sol: 0,
            salt: format!("0x{}", "dd".repeat(32)),
        });
        let actual_shielded_eth = 2_472_516_803u128; // odd micro-USDC after +4% SOL move
        let eth_legs = p_eth
            .resolve_exit_legs_for_shield(actual_shielded_eth, 25)
            .unwrap();
        assert!((2..=3).contains(&eth_legs.len()));
        let (expected_eth_quantized, expected_eth_change) =
            crate::policy::quantize_total_gross_usdc(actual_shielded_eth);
        assert_eq!(expected_eth_quantized, 2_470_000_000);
        assert_eq!(expected_eth_change, 2_516_803);
        assert_eq!(
            eth_legs.iter().map(|l| l.gross_unshield_usdc.unwrap()).sum::<u128>(),
            expected_eth_quantized
        );
        let eth_token = parse_evm_address(ETHEREUM_NATIVE_USDC_HEX).unwrap();
        let eth_router = parse_evm_address(&p_eth.exit_params.exit_router_contract).unwrap();
        let mut seen_eth_recoveries = HashSet::new();
        for leg in &eth_legs {
            assert_eq!(leg.gross_unshield_usdc.unwrap() % 1_000_000, 0);
            assert!(seen_eth_recoveries.insert(leg.exit_recovery_eoa));
            assert!(leg.tranche_usdc >= MIN_SPLIT_LEG_ETH_USDC);
            assert!(leg.tranche_usdc >= min_split_leg_usdc_for_chain(CHAIN_ID_ETHEREUM));
            // Verify EIP-3009 and EIP-712 ExitIntent ecrecover for quantized runtime amounts + per-leg recovery EOA!
            let ad = hash_usdc_transfer_with_authorization(
                CHAIN_ID_ETHEREUM,
                eth_token,
                leg.exit_eoa,
                eth_router,
                leg.tranche_usdc,
                leg.auth_valid_after,
                leg.auth_valid_before,
                leg.auth_nonce,
            );
            let mut rs = [0u8; 64];
            rs[0..32].copy_from_slice(&leg.auth_r);
            rs[32..64].copy_from_slice(&leg.auth_s);
            let avk = VerifyingKey::recover_from_prehash(
                &ad,
                &Signature::from_slice(&rs).unwrap(),
                RecoveryId::try_from(leg.auth_v - 27).unwrap(),
            )
            .unwrap();
            let ah = neat_coprover::merkle::keccak256(&avk.to_encoded_point(false).as_bytes()[1..65]);
            assert_eq!(&ah[12..32], &leg.exit_eoa);

            let tb_p = TrackBExitParams {
                dest_solana_wallet: leg.dest_solana_wallet,
                exit_recovery_eoa: leg.exit_recovery_eoa,
                max_slippage_bps: 300,
                not_before: leg.router_not_before,
                auction_duration: 300,
                max_keeper_tip_usdc: 750_000,
                gas_drop_sol: 0,
                salt: leg.intent_salt,
            };
            let id = hash_exit_intent(
                CHAIN_ID_ETHEREUM,
                eth_router,
                leg.exit_eoa,
                leg.tranche_usdc,
                hash_exit_params(&tb_p),
            );
            let ivk = VerifyingKey::recover_from_prehash(
                &id,
                &Signature::from_slice(&leg.exit_intent_sig[0..64]).unwrap(),
                RecoveryId::try_from(leg.exit_intent_sig[64] - 27).unwrap(),
            )
            .unwrap();
            let ih = neat_coprover::merkle::keccak256(&ivk.to_encoded_point(false).as_bytes()[1..65]);
            assert_eq!(&ih[12..32], &leg.exit_eoa);
        }

        // 3. Full Groth16 chained proving of odd $23.47 Arbitrum 1->1 auto-staggered split -> 0 dust!
        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        let wasm_path = repo_root.join("spikes/co-railgun/artifacts/01x02.wasm");
        let zkey_path = repo_root.join("spikes/co-railgun/artifacts/01x02.zkey");
        if !wasm_path.exists() || !zkey_path.exists() {
            return;
        }
        let engine = RoflProverEngine::load(&wasm_path, &zkey_path).unwrap();
        let sk = BabyJubFr::from(555666777u64);
        let pub_key = BjjPoint::base8().mul_bjj_scalar(sk);
        let null_key = Bn254Fr::from(888999111u64);
        let mpk = poseidon3(pub_key.x, pub_key.y, null_key);
        let rand_in = Bn254Fr::from(31415u64);
        let npk = poseidon2(mpk, rand_in);
        let token_addr = parse_evm_address(ARBITRUM_NATIVE_USDC_HEX).unwrap();
        let token_fr = evm_address_to_fr(&token_addr);

        p_arb.spending_key_scalar_dec = sk.to_string();
        p_arb.public_key_x_dec = pub_key.x.to_string();
        p_arb.public_key_y_dec = pub_key.y.to_string();
        p_arb.nullifying_key_dec = null_key.to_string();
        p_arb.npk_dec = npk.to_string();
        p_arb.random_in_dec = rand_in.to_string();
        p_arb.shield_forwarder = None;

        let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id_arb, &p_arb).unwrap();
        let pending = PendingQueueJob {
            job_id: job_id_arb,
            not_before: p_arb.target_dwell_unix,
            encrypted_payload: sealed,
        };
        let mut tree = PoseidonMerkleTree::new(2);
        let shield_commit = poseidon3(npk, token_fr, Bn254Fr::from(actual_shielded_arb));
        tree.insert_leaf(0, shield_commit);
        tree.shields.push(ShieldRecord {
            block_number: 1,
            tx_hash: "0x02".to_string(),
            tree_number: 2,
            leaf_index: 0,
            npk,
            token_address: token_addr,
            value: actual_shielded_arb,
            commitment_hash: shield_commit,
        });
        let clean_ppoi = PpoiCleanSetSnapshot {
            chain_id: CHAIN_ID_ARBITRUM,
            tree_number: 2,
            clean_set_root_hex: "0x01".to_string(),
            providers: vec!["ChainalysisOFAC".to_string()],
            fetched_at_unix: p_arb.target_dwell_unix + 5000,
            clean_leaf_indices: HashSet::from([0]),
            flagged_leaf_indices: HashSet::new(),
        };

        let mut total_gross_proved = 0u128;
        let mut last_commitment_out_0 = Bn254Fr::from(0u64);
        for idx in 0..arb_legs.len() {
            let out = process_sealed_job_leg(
                &pending,
                idx,
                &keys,
                &engine,
                &tree,
                &clean_ppoi,
                25,
                0,
                None,
                "https://arb1.arbitrum.io/rpc",
                "https://rpc.flashbots.net/fast",
                EnclavePolicy::default(),
                0,
                p_arb.target_dwell_unix + 10_000,
                7200,
                &logger,
            )
            .unwrap();
            let RoflJobOutcome::Proved(proved) = out else {
                panic!("leg {idx} expected Proved, got {out:?}");
            };
            assert_eq!(proved.exit_mode, ExitMode::CleanModeB);
            assert_eq!(proved.total_legs, arb_legs.len());
            assert_eq!(proved.resolved_leg.exit_eoa, arb_legs[idx].exit_eoa);
            assert_eq!(
                proved.resolved_leg.exit_recovery_eoa,
                arb_legs[idx].exit_recovery_eoa
            );
            assert!(proved.exit_router_calldata.is_some());
            total_gross_proved += proved.task.gross_unshield_usdc;
            last_commitment_out_0 = proved.task.commitment_out_0;
            tree.insert_leaf((idx as u32) + 1, proved.task.commitment_out_0);
        }
        assert_eq!(
            total_gross_proved, expected_arb_quantized,
            "v2.5.0: quantized whole-dollar unshields sum to exact step multiple"
        );
        // Verify final Output [0] privately conserves exact sub-step private_change inside user's 0zk note!
        use std::str::FromStr;
        let final_rand =
            Bn254Fr::from_str(&arb_legs.last().unwrap().random_change_dec).unwrap();
        let expected_final_change_commit = poseidon3(
            poseidon2(mpk, final_rand),
            token_fr,
            Bn254Fr::from(expected_arb_change),
        );
        assert_eq!(
            last_commitment_out_0, expected_final_change_commit,
            "v2.5.0: final leg Output [0] must commit exact private 0zk change UTXO"
        );
    }

    #[test]
    fn test_v25_quantized_whole_dollar_k30_collision_and_unique_recovery_eoa() {
        use crate::crypto::derive_split_leg_exit_recovery_signing_key;
        use crate::policy::{
            quantize_steps_usdc, quantize_total_gross_usdc, QUANTIZE_LEG_STEP_HIGH_USDC,
            QUANTIZE_LEG_STEP_LOW_USDC, QUANTIZE_LEG_STEP_MID_USDC, QUANTIZE_TOTAL_STEP_HIGH_USDC,
            QUANTIZE_TOTAL_STEP_LOW_USDC, QUANTIZE_TOTAL_STEP_MID_USDC,
        };
        use neat_coprover::config::{CHAIN_ID_ETHEREUM, ETHEREUM_NATIVE_USDC_HEX};
        use std::collections::HashSet;

        // 1. Verify 3-tier quantization schedule boundaries
        assert_eq!(
            quantize_steps_usdc(98_741_312),
            (QUANTIZE_TOTAL_STEP_LOW_USDC, QUANTIZE_LEG_STEP_LOW_USDC)
        );
        assert_eq!(
            quantize_steps_usdc(500_000_000),
            (QUANTIZE_TOTAL_STEP_MID_USDC, QUANTIZE_LEG_STEP_MID_USDC)
        );
        assert_eq!(
            quantize_steps_usdc(2_500_000_000),
            (QUANTIZE_TOTAL_STEP_HIGH_USDC, QUANTIZE_LEG_STEP_HIGH_USDC)
        );
        assert_eq!(quantize_total_gross_usdc(2_973_412_889), (2_950_000_000, 23_412_889));

        // 2. Simulate all 30 concurrent $100 Arbitrum shields across 98.588258..98.986142 USDC:
        //    EVERY single transfer MUST collide onto identical $98.000000 gross (k = 30),
        //    every leg MUST be an exact $1.000000 multiple, and every leg MUST have a strictly
        //    unique exitEOA AND strictly unique exit_recovery_eoa (zero shared Mayan trader!).
        let mut all_exit_eoas = HashSet::new();
        let mut all_recovery_eoas = HashSet::new();
        let mut unique_gross_totals = HashSet::new();
        for i in 0..30u8 {
            let (mut p, _) = sample_payload();
            p.job_id = format!("0x{:02x}{}", i + 1, "aa".repeat(31));
            p.split_seed_hex = Some(format!("0x{:02x}{}", i + 10, "55".repeat(31)));
            p.track_b_exit = Some(crate::crypto::TrackBExitJob {
                dest_solana_wallet: format!("0x{:02x}{}", i + 1, "bb".repeat(31)),
                exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
                max_slippage_bps: 300,
                not_before: p.target_dwell_unix,
                auction_duration: 300,
                max_keeper_tip_usdc: 100_000,
                gas_drop_sol: 0,
                salt: format!("0x{}", "cc".repeat(32)),
            });
            let shielded = 98_588_258u128 + (i as u128) * 13_720u128; // spans 98.588258..98.986138
            let legs = p.resolve_exit_legs_for_shield(shielded, 25).unwrap();
            assert!((2..=3).contains(&legs.len()));
            let total_gross: u128 = legs.iter().map(|l| l.gross_unshield_usdc.unwrap()).sum();
            unique_gross_totals.insert(total_gross);
            assert_eq!(total_gross, 98_000_000, "all 30 shields must collide on $98.000000 gross");
            for leg in &legs {
                let g = leg.gross_unshield_usdc.unwrap();
                assert_eq!(g % 1_000_000, 0, "every leg must be an exact whole dollar");
                assert_eq!(leg.tranche_usdc + (g * 25) / 10_000, g);
                assert!(all_exit_eoas.insert(leg.exit_eoa), "global exitEOA uniqueness");
                assert!(
                    all_recovery_eoas.insert(leg.exit_recovery_eoa),
                    "global Mayan trader (exit_recovery_eoa) uniqueness"
                );
                assert_ne!(leg.exit_eoa, leg.exit_recovery_eoa);
            }
        }
        assert_eq!(unique_gross_totals.len(), 1, "k=30 total gross collision achieved");

        // 3. Verify high-band ($3,000 Ethereum L1) uses exact $5 per-leg multiples summing to $25 step
        let (mut p_hi, _) = sample_payload();
        p_hi.chain_id = CHAIN_ID_ETHEREUM;
        p_hi.token = ETHEREUM_NATIVE_USDC_HEX.to_string();
        p_hi.split_seed_hex = Some(format!("0x{}", "77".repeat(32)));
        p_hi.track_b_exit = Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", "ab".repeat(32)),
            exit_recovery_eoa: format!("0x{}", "ee".repeat(20)),
            max_slippage_bps: 300,
            not_before: p_hi.target_dwell_unix,
            auction_duration: 300,
            max_keeper_tip_usdc: 750_000,
            gas_drop_sol: 0,
            salt: format!("0x{}", "dd".repeat(32)),
        });
        let hi_legs = p_hi
            .resolve_exit_legs_for_shield(2_973_412_889, 25)
            .unwrap();
        assert_eq!(
            hi_legs.iter().map(|l| l.gross_unshield_usdc.unwrap()).sum::<u128>(),
            2_950_000_000
        );
        for leg in &hi_legs {
            assert_eq!(leg.gross_unshield_usdc.unwrap() % 5_000_000, 0);
        }

        // 4. Deterministic HKDF vector for cross-language TS <-> Rust parity
        let seed = [0x11u8; 32];
        let job_id_hex = format!("0x{}", "22".repeat(32));
        let (_, rec0) = derive_split_leg_exit_recovery_signing_key(&seed, &job_id_hex, 0).unwrap();
        let (_, rec1) = derive_split_leg_exit_recovery_signing_key(&seed, &job_id_hex, 1).unwrap();
        assert_ne!(rec0, rec1);
        assert_eq!(
            format!("0x{}", hex::encode(rec0)),
            "0x5ddd2d74f644dfcb8bad925102dbecdcfc994640",
            "Rust leg-0 exit_recovery_eoa HKDF must match TypeScript keys.ts bit-for-bit"
        );
        assert_eq!(
            format!("0x{}", hex::encode(rec1)),
            "0xdfdbd4efeb7848bb7c6674a6422035efef171ac2",
            "Rust leg-1 exit_recovery_eoa HKDF must match TypeScript keys.ts bit-for-bit"
        );
    }

    #[test]
    fn test_origin_recovery_hkdf_and_compliance_refund_to_solana_origin_never_wallet_b() {
        use crate::crypto::derive_origin_recovery_signing_key;
        use crate::router::{
            build_compliance_refund_to_origin_solana_calldata, ARBITRUM_NEAT_EXIT_ROUTER_HEX,
        };
        use crate::solana_screen::decode_solana_address_bytes32;

        // Deterministic HKDF vector matching `apps/web/src/v2/keys.ts` bit-for-bit
        let seed_hex = format!("0x{}", "11".repeat(32));
        let (origin_sk, origin_eoa) = derive_origin_recovery_signing_key(&seed_hex).unwrap();
        let (_, origin_eoa_2) = derive_origin_recovery_signing_key(&seed_hex).unwrap();
        assert_eq!(origin_eoa, origin_eoa_2);
        assert_eq!(
            format!("0x{}", hex::encode(origin_eoa)),
            "0x264a06d038d3408c5f3c5716edc9bcdb29807d03",
            "Rust HKDF origin recovery EOA must match TypeScript keys.ts bit-for-bit"
        );

        let router_addr = parse_evm_address(ARBITRUM_NEAT_EXIT_ROUTER_HEX).unwrap();
        let usdc_addr = parse_evm_address("0xaf88d065e77c8cC2239327C5EDb3A432268e5831").unwrap();
        let normal_exit_eoa = [0xAAu8; 20];
        let job_id = [0x55u8; 32];
        let actual_sender_sol =
            decode_solana_address_bytes32("Htp9MGP8Tig923ZFY7Qf2zzbMUmYneFRAhSp7vSg4wxV").unwrap();
        let wallet_b_sol =
            decode_solana_address_bytes32("2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg").unwrap();

        // 1. Valid compliance refund back to actual_sender_sol succeeds and embeds exact origin Solana bytes32
        let cd = build_compliance_refund_to_origin_solana_calldata(
            CHAIN_ID_ARBITRUM,
            usdc_addr,
            router_addr,
            &job_id,
            &origin_sk,
            origin_eoa,
            normal_exit_eoa,
            24_586_370,
            100_000,
            actual_sender_sol,
            &[wallet_b_sol],
            1_800_000_000,
        )
        .expect("compliance refund to actual Solana sender must succeed");
        // executeWithAuth calldata layout: 4B selector + 32B exitEOA + 32B usdcAmount + 32B destSolanaWallet
        assert_eq!(&cd[4 + 12..4 + 32], &origin_eoa);
        assert_eq!(&cd[4 + 64..4 + 96], &actual_sender_sol);

        // 2. HARD GUARD: refund destination colliding with ANY Wallet B MUST be rejected!
        let err_wb = build_compliance_refund_to_origin_solana_calldata(
            CHAIN_ID_ARBITRUM,
            usdc_addr,
            router_addr,
            &job_id,
            &origin_sk,
            origin_eoa,
            normal_exit_eoa,
            24_586_370,
            100_000,
            wallet_b_sol,
            &[wallet_b_sol],
            1_800_000_000,
        )
        .unwrap_err();
        assert_eq!(err_wb, "refund_dest_collides_wallet_b");

        // 3. Mismatched origin recovery EOA MUST be rejected!
        let err_mismatch = build_compliance_refund_to_origin_solana_calldata(
            CHAIN_ID_ARBITRUM,
            usdc_addr,
            router_addr,
            &job_id,
            &origin_sk,
            [0xBBu8; 20],
            normal_exit_eoa,
            24_586_370,
            100_000,
            actual_sender_sol,
            &[wallet_b_sol],
            1_800_000_000,
        )
        .unwrap_err();
        assert_eq!(err_mismatch, "origin_recovery_key_mismatch");
    }
}
