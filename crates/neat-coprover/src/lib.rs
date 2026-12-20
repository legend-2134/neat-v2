//! `neat-coprover` v1 — Neat v2 3-party Rep3 mTLS co-prover daemon library.
//!
//! Architecture & invariants frozen in `docs/NEAT_V2_ARCHITECTURE.md`:
//! - Native USDC rail (Arbitrum `42161` / Ethereum `1`)
//! - Unmodified Railgun `V2_PoseidonMerkle` (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`) & `01x02.zkey`
//! - Hard-coded mandatory PPOI clean-set MPC compliance gate (auto-aborting flagged deposits to `unshieldToOrigin`)
//! - Mode B default stealth exit (`adaptContract = address(0)` -> `exitEOA` -> `120–900s` jitter -> `NeatExitRouter.executeWithAuth`)
//! - Track A `co-circom v0.10.0` `-O0` + static 10,184-wire projection + `co-groth16`

pub mod api;
pub mod bjj;
pub mod config;
pub mod dry_run_fork;
pub mod merkle;
pub mod mpc;
pub mod poseidon;
pub mod ppoi;
pub mod prover;
pub mod store;
pub mod submitter;
pub mod types;

#[cfg(test)]
mod tests {
    use crate::api::{build_router, ApiState};
    use crate::bjj::{bjj_to_bn254, bn254_mod_l, verify_eddsa_equation, BabyJubFr, BjjPoint};
    use crate::config::{
        parse_evm_address, select_default_usdc_chain, SupportedChain, ARBITRUM_NATIVE_USDC_HEX,
        CHAIN_ID_ARBITRUM, ETHEREUM_NATIVE_USDC_HEX, MIN_DWELL_SECS, NEAT_V2_MAYAN_REFERRER_HEX,
    };
    use crate::dry_run_fork::{run_dry_run_fork, DryRunForkOpts};
    use crate::merkle::{BoundParams, CommitmentCiphertext, PoseidonMerkleTree, UnshieldType};
    use crate::mpc::ExitMode;
    use crate::poseidon::{poseidon2, poseidon3, poseidon5};
    use crate::ppoi::{evaluate_ppoi_gate, PpoiGateDecision};
    use crate::prover::{
        compute_gross_for_net_tranche, load_01x02_projection_table, project_o0_witness_bytes,
        verify_railgun_unshield_fee, EMBEDDED_01X02_VKEY_JSON, RAILGUN_01X02_PRIVATE_WIRES,
    };
    use crate::store::JobStore;
    use crate::submitter::encode_neat_exit_router_execute_with_auth;
    use crate::types::{
        primary_submitter_for_job_id, split_secret, Eip3009Authorization, ExitParams,
        JobSecretShares, JobStatus, SubmitJobRequest,
    };
    use ark_bn254::Fr as Bn254Fr;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;
    use std::str::FromStr;
    use tower::ServiceExt;

    #[test]
    fn test_dynamic_usdc_chain_routing() {
        // < $500 and L1 >= 0.5 gwei -> Arbitrum
        assert_eq!(
            select_default_usdc_chain(100_000_000, 1_000_000_000),
            SupportedChain::Arbitrum
        );
        // >= $500 regardless of L1 gas -> Ethereum
        assert_eq!(
            select_default_usdc_chain(500_000_000, 50_000_000_000),
            SupportedChain::Ethereum
        );
        // < $500 when L1 < 0.5 gwei -> Ethereum
        assert_eq!(
            select_default_usdc_chain(100_000_000, 499_999_999),
            SupportedChain::Ethereum
        );
    }

    #[test]
    fn test_hash_bound_params_matches_live_arbitrum_contract() {
        // Exact BoundParams verified against Arbitrum One RailgunSmartWallet.hashBoundParams()
        // at Block 535,169,917 in Stage 3 of spikes/co-railgun!
        let bp = BoundParams {
            tree_number: 2,
            min_gas_price: 100_000_000,
            unshield: UnshieldType::Normal,
            chain_id: 42161,
            adapt_contract: parse_evm_address("0x5aD95C537b002770a39dea342c4bb2b68B1497aA").unwrap(),
            adapt_params: [0u8; 32],
            commitment_ciphertext: vec![CommitmentCiphertext::default()],
        };
        let got = bp.hash_bound_params().to_string();
        assert_eq!(
            got,
            "2493869467803363089334564873925656896444540798458558009047226862173638399464",
            "Solidity hashBoundParams MUST match live Arbitrum RailgunSmartWallet bit-for-bit"
        );
    }

    #[test]
    fn test_poseidon_and_eddsa_match_railgun_vectors() {
        // Exact inputs from circuits-v2/test/vectors.json 01x02
        let merkle_root = Bn254Fr::from_str(
            "6651503891008261868318637545520517015441423030408583353730529205210575769897",
        )
        .unwrap();
        let bp_hash = Bn254Fr::from_str(
            "21322634658204850585344103248397298882009677563030262607537238283859460601368",
        )
        .unwrap();
        let nullifier = Bn254Fr::from_str(
            "11485370912550667629147418652010973429416469356401563507077544465653018582229",
        )
        .unwrap();
        let c0 = Bn254Fr::from_str(
            "7914210903468362502613774999962023890089456090442969275169499667680376966865",
        )
        .unwrap();
        let c1 = Bn254Fr::from_str(
            "20557169230714554726058550132920598772096703729391043790623951134109633978277",
        )
        .unwrap();
        let sighash = poseidon5([merkle_root, bp_hash, nullifier, c0, c1]);
        assert_eq!(
            sighash.to_string(),
            "10043753761360422292768242013683914553896086151543448191803188584841876135316"
        );

        let pub_key = BjjPoint {
            x: Bn254Fr::from_str(
                "17403090114984634995691076088606286689905312870166298587771402004938333701956",
            )
            .unwrap(),
            y: Bn254Fr::from_str(
                "11686443728124206965533675395218715181279824020209406379329530395240161730269",
            )
            .unwrap(),
        };
        let sk_sub = BabyJubFr::from_str(
            "1392105649562617970788959240411803399172666446092558892857087959419121593895",
        )
        .unwrap();
        let r = BabyJubFr::from(123456789u64);
        let r8 = BjjPoint::base8().mul_bjj_scalar(r);
        let h = poseidon5([r8.x, r8.y, pub_key.x, pub_key.y, sighash]);
        let s_l = r + bn254_mod_l(h) * sk_sub;
        let s_fp = bjj_to_bn254(s_l);
        assert!(verify_eddsa_equation(pub_key, r8, s_fp, h));

        // Sanity check Poseidon2/Poseidon3 deterministic non-zero outputs
        let t2 = poseidon2(Bn254Fr::from(1u64), Bn254Fr::from(2u64));
        let t3 = poseidon3(Bn254Fr::from(1u64), Bn254Fr::from(2u64), Bn254Fr::from(3u64));
        assert_ne!(t2, Bn254Fr::from(0u64));
        assert_ne!(t3, Bn254Fr::from(0u64));
    }

    #[test]
    fn test_railgun_025_unshield_fee_math_and_projection_table() {
        for net in [1_000_000u128, 100_000_000u128, 500_000_000u128, 2_500_000_000u128] {
            let gross = compute_gross_for_net_tranche(net, 25).unwrap();
            let fee = verify_railgun_unshield_fee(gross, net, 25).unwrap();
            assert_eq!(gross - fee, net);
        }

        // Verify embedded static 10,184-wire projection table + embedded 01x02 vkey
        let proj = load_01x02_projection_table();
        assert_eq!(proj.len(), RAILGUN_01X02_PRIVATE_WIRES);
        let vk: serde_json::Value = serde_json::from_str(EMBEDDED_01X02_VKEY_JSON).unwrap();
        assert_eq!(vk["nPublic"].as_u64(), Some(5));

        // Test binary SharedWitness projection roundtrip on synthetic -O0 buffer
        let max_src = *proj.iter().max().unwrap() as usize;
        let o0_len = max_src + 5;
        let mut fake_o0 = Vec::new();
        let pub_bytes = (8 + 6 * 32) as u64;
        fake_o0.extend_from_slice(&pub_bytes.to_le_bytes());
        fake_o0.extend_from_slice(&6u64.to_le_bytes());
        fake_o0.extend(std::iter::repeat_n(0xAAu8, 6 * 32));
        fake_o0.extend_from_slice(&0u32.to_le_bytes());
        fake_o0.extend_from_slice(&((8 + o0_len * 64) as u64).to_le_bytes());
        fake_o0.extend_from_slice(&(o0_len as u64).to_le_bytes());
        for i in 0..o0_len {
            let mut slot = [0u8; 64];
            slot[0..4].copy_from_slice(&(i as u32).to_le_bytes());
            fake_o0.extend_from_slice(&slot);
        }
        let projected = project_o0_witness_bytes(&fake_o0).unwrap();
        let expected_len = 8 + pub_bytes as usize + 20 + RAILGUN_01X02_PRIVATE_WIRES * 64;
        assert_eq!(projected.len(), expected_len);
    }

    #[test]
    fn test_ppoi_gate_policy_and_submitter_rotation() {
        assert_eq!(
            evaluate_ppoi_gate(true, false, 5000, 4000, 600),
            PpoiGateDecision::CleanProceedExit
        );
        // Flagged ALWAYS aborts even if clean bit were set or within grace window!
        assert_eq!(
            evaluate_ppoi_gate(true, true, 4001, 4000, 600),
            PpoiGateDecision::HardAbortUnshieldToOrigin
        );
        // Missing from clean-set within grace window -> wait
        assert_eq!(
            evaluate_ppoi_gate(false, false, 4599, 4000, 600),
            PpoiGateDecision::PendingWithinGraceWindow
        );
        // Missing from clean-set past grace window -> hard abort to origin
        assert_eq!(
            evaluate_ppoi_gate(false, false, 4600, 4000, 600),
            PpoiGateDecision::HardAbortUnshieldToOrigin
        );

        let mut id0 = [0u8; 32];
        id0[0] = 0;
        let mut id1 = [0u8; 32];
        id1[0] = 1;
        let mut id2 = [0u8; 32];
        id2[0] = 2;
        assert_eq!(primary_submitter_for_job_id(&id0), 0);
        assert_eq!(primary_submitter_for_job_id(&id1), 1);
        assert_eq!(primary_submitter_for_job_id(&id2), 2);
    }

    #[test]
    fn test_merkle_tree_update_and_path_consistency() {
        let mut tree = PoseidonMerkleTree::new(2);
        let leaf = Bn254Fr::from(123456789u64);
        tree.insert_leaf(41_327, leaf);
        let path = tree.merkle_path(41_327);
        let mut cur = leaf;
        let mut idx = 41_327u32;
        for sib in path {
            cur = if idx & 1 == 0 {
                poseidon2(cur, sib)
            } else {
                poseidon2(sib, cur)
            };
            idx >>= 1;
        }
        assert_eq!(cur, tree.root);
    }

    fn make_valid_request(now: u64) -> SubmitJobRequest {
        let mut rng = ChaCha20Rng::from_seed([7u8; 32]);
        let sk = split_secret(BabyJubFr::from(42u64), &mut rng)[0].to_hex();
        let f = split_secret(Bn254Fr::from(99u64), &mut rng)[0].to_hex();
        let exit_eoa = "0x2222222222222222222222222222222222222222";
        let router = "0x1111111111111111111111111111111111111111";
        SubmitJobRequest {
            job_id: format!("0x{}", "01".repeat(32)),
            chain_id: CHAIN_ID_ARBITRUM,
            token: ARBITRUM_NATIVE_USDC_HEX.to_string(),
            tree_number: 2,
            scan_window_start: 0,
            scan_window_end: 255,
            target_dwell_unix: now + MIN_DWELL_SECS + 60,
            exit_jitter_secs: 300,
            tranche_usdc: 100_000_000,
            exit_eoa: exit_eoa.to_string(),
            eip3009_auth: Eip3009Authorization {
                from: exit_eoa.to_string(),
                to: router.to_string(),
                value: 100_000_000,
                valid_after: now + MIN_DWELL_SECS,
                valid_before: now + MIN_DWELL_SECS + 7200,
                nonce: format!("0x{}", "aa".repeat(32)),
                v: 27,
                r: format!("0x{}", "11".repeat(32)),
                s: format!("0x{}", "22".repeat(32)),
            },
            exit_intent_sig: format!("0x{}", "33".repeat(65)),
            exit_params: ExitParams {
                wallet_b_solana: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg".to_string(),
                min_out_lamports: 1_000_000,
                keeper_tip_usdc: 100_000,
                deadline_unix: now + MIN_DWELL_SECS + 7200,
                mayan_referrer: NEAT_V2_MAYAN_REFERRER_HEX.to_string(),
                exit_router_contract: router.to_string(),
            },
            unshield_to_origin_addr: "0x9999999999999999999999999999999999999999".to_string(),
            shares: JobSecretShares {
                spending_key_scalar: sk,
                public_key_x: f.clone(),
                public_key_y: f.clone(),
                nullifying_key: f.clone(),
                npk: f.clone(),
                random_in: f.clone(),
                random_change: f,
            },
        }
    }

    #[tokio::test]
    async fn test_api_policy_enforcement_and_sqlite_encryption_recovery() {
        let store = JobStore::open_in_memory(&"5a".repeat(32)).unwrap();
        let app = build_router(ApiState {
            party_id: 0,
            store: store.clone(),
            allow_short_dwell: false,
        });
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. Reject short dwell (< 3600s)
        let mut bad_dwell = make_valid_request(now);
        bad_dwell.target_dwell_unix = now + 1800;
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&bad_dwell).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 2. Reject non-USDC token (Ethereum USDC sent to Arbitrum chain_id=42161)
        let mut bad_tok = make_valid_request(now);
        bad_tok.token = ETHEREUM_NATIVE_USDC_HEX.to_string();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&bad_tok).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 3. Reject non-zero Mayan referrer
        let mut bad_ref = make_valid_request(now);
        bad_ref.exit_params.mayan_referrer = "0xc75184932f8e1F9810F723Cd642b6b472eF33E23".to_string();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&bad_ref).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 4. Accept valid job -> encrypted in SQLite -> survives Proving crash recovery
        let good = make_valid_request(now);
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/jobs")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&good).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        // GET /v1/jobs/:id returns public status view (never leaks shares!)
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/jobs/{}", good.job_id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(!text.contains("spending_key"));

        // Crash recovery test: Proving -> recover_interrupted_jobs -> Dwelling
        store
            .update_status(&good.job_id, JobStatus::Proving, None, None, None, None, now)
            .unwrap();
        assert_eq!(store.recover_interrupted_jobs(now + 10).unwrap(), 1);
        assert_eq!(
            store.get_job(&good.job_id).unwrap().unwrap().status,
            JobStatus::Dwelling
        );

        // Hard compliance invariant: NeatExitRouter forbids AbortedUnshieldToOrigin
        assert!(encode_neat_exit_router_execute_with_auth(
            ExitMode::AbortedUnshieldToOrigin,
            &good.eip3009_auth,
            &good.exit_params,
            &good.exit_intent_sig,
            b"x"
        )
        .is_err());
    }

    #[tokio::test]
    async fn test_3party_mtls_dry_run_clean_and_flagged_abort() {
        // Runs full 3-party mTLS Rep3 pipeline (HTTP /v1/jobs -> SQLite AES-GCM -> Stage 2A-1 Oblivious Scan
        // -> Hard PPOI Gate [BOTH Clean PASS & Flagged ABORT] -> Stage 2A-2 2D Tensor Merkle Witness
        // -> Stage 2B In-MPC BabyJubJub EdDSA sighash)!
        let rep = run_dry_run_fork(&DryRunForkOpts {
            fork_rpc_url: None,
            co_circom_bin: None,
            circuit_01x02: None,
            circom_link_dir: None,
            zkey_01x02: None,
        })
        .await
        .expect("3-party mTLS dry-run must pass");

        assert_eq!(rep.live_unshield_fee_bps, 25);
        assert_eq!(rep.clean_job_primary_submitter, 1);
        assert!(rep.flagged_aborted_to_origin);
        assert!(rep.flagged_router_forbidden);
        assert!(rep.clean_mpc_rounds > 100);
    }
}
