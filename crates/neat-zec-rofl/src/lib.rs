//! `neat-zec-rofl`: High-Volume Zcash Ironwood (NU8 / ZIP-326 / ZIP-320 TEX) Oasis ROFL TDX Enclave.

pub mod appd;
pub mod drivers;
pub mod http;
pub mod planner;
pub mod pq_crypto;
pub mod sapphire_crypto;
pub mod sapphire_queue;
pub mod sol_splitter;
pub mod wal;
pub mod worker;
pub mod zcash_addr;

#[cfg(test)]
mod tests {
    use crate::planner::{
        choose_exit_leg_count, plan_csprng_ironwood_exit_legs, select_ingress_rail, ZecIngressRail,
        ZecRouteMode, ZEC_ZIP317_TEX_RESERVE_ZATS_PER_LEG,
    };
    use crate::pq_crypto::{
        derive_hybrid_pq_keypair, seal_hybrid_pq, validate_zec_job_payload,
        verify_ingress_attestation, PqEnvelopeContext, ZecJobPayload,
        CONSTANT_PADDED_JOB_PLAINTEXT_BYTES,
    };
    use crate::sapphire_queue::{XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED};
    use crate::sol_splitter::EnclaveSolIngressSeed;
    use crate::worker::{
        advance_zec_job_step, CoarseFinalizeBatcher, SolanaIngressDeposit, ZecExecutionPort,
        ZecJobCursor, ZecSapphireQueuePort, ZecStepContext, ZecStepOutcome,
    };
    use crate::zcash_addr::{
        parse_mainnet_zcash_address, t1_to_tex1, validate_shielded_ironwood_u1, ZcashAddressKind,
    };

    const REAL_CANARY_IRONWOOD_U1: &str = "u1hufxnqzxsk5zm3rmwtzv86djnaruknxvgpkrv6qfe0u9ycya0mls0qfrjhzq9mvxcjfe3mc87w9v48g0ckezzl4qm4d3nwn9hswhn57z";
    const REAL_CANARY_1CLICK_T1: &str = "t1QrEjVtSdZHncmcEwP2JXxHr4o8WXb7VaJ";
    const REAL_CANARY_1CLICK_TEX1: &str = "tex1fjrtf68jmtgekkxj60kpgtg5pwnw9dpt62kjkp";
    const REAL_SOL_DEST: &str = "95AJgLVTrJEWRTW8XeuRTj4v6EyCy4F3NEfWoeBH4QQ5";

    #[test]
    fn test_zcash_address_validation_real_mainnet_vectors() {
        // Real NU8 shielded-only Ironwood u1 from live canary!
        let parsed_u1 = parse_mainnet_zcash_address(REAL_CANARY_IRONWOOD_U1).unwrap();
        assert_eq!(
            parsed_u1,
            ZcashAddressKind::Unified {
                has_ironwood: true,
                has_sapling: false,
                has_transparent: false,
                receiver_types: vec![0x03],
            }
        );
        validate_shielded_ironwood_u1(REAL_CANARY_IRONWOOD_U1).unwrap();

        // Real 1Click Mainnet t1 -> ZIP-320 tex1 bit-for-bit match!
        let tex = t1_to_tex1(REAL_CANARY_1CLICK_T1).unwrap();
        assert_eq!(tex, REAL_CANARY_1CLICK_TEX1);
        assert!(matches!(
            parse_mainnet_zcash_address(&tex).unwrap(),
            ZcashAddressKind::Tex(_)
        ));

        // Legacy Sapling zs1 MUST be rejected post-NU8!
        assert_eq!(
            parse_mainnet_zcash_address("zs1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9sly"),
            Err("zcash_sapling_sealed_post_nu8")
        );
        // Transparent t1 MUST be rejected as a shielded-only Mode A destination!
        assert!(validate_shielded_ironwood_u1(REAL_CANARY_1CLICK_T1).is_err());
    }

    #[test]
    fn test_csprng_split_planner_conservation_and_whale_cap() {
        // $100k (~105 ZEC = 10_500_000_000 zats) -> 3 legs
        assert_eq!(choose_exit_leg_count(10_500_000_000, 100_000.0, None), 3);
        // $500k (~525 ZEC) -> 6 legs (keeps every leg <= $95k!)
        assert_eq!(choose_exit_leg_count(52_500_000_000, 500_000.0, None), 6);
        // $10 (~949_537 zats) -> 1 leg
        assert_eq!(choose_exit_leg_count(949_537, 10.0, None), 1);

        let spendable = 10_500_000_000u64;
        let legs = plan_csprng_ironwood_exit_legs(spendable, 100_000.0, 1_800_000_000, 180, 600, None).unwrap();
        assert_eq!(legs.len(), 3);
        let sum_zats: u64 = legs.iter().map(|l| l.amount_zats).sum();
        // Quantized to exact 0.05 ZEC (5_000_000 zats) total grid & 0.01 ZEC (1_000_000 zats) leg step!
        assert_eq!(sum_zats % 5_000_000, 0);
        assert!(sum_zats <= spendable - (legs.len() as u64) * ZEC_ZIP317_TEX_RESERVE_ZATS_PER_LEG);
        for leg in &legs {
            assert_eq!(leg.amount_zats % 1_000_000, 0);
            assert!(!leg.is_final_drain); // NEVER drain unquantized 8-decimal residual!
        }
        // Two users with slightly different Jupiter fills (~$100 swap) MUST exit the EXACT SAME quantized total!
        let u1_legs = plan_csprng_ironwood_exit_legs(10_214_388, 98.0, 1_800_000_100, 0, 1800, None).unwrap();
        let u2_legs = plan_csprng_ironwood_exit_legs(10_298_120, 98.0, 1_800_000_900, 0, 1800, None).unwrap();
        assert_eq!(u1_legs.len(), 3);
        assert_eq!(u2_legs.len(), 3);
        let u1_sum: u64 = u1_legs.iter().map(|l| l.amount_zats).sum();
        let u2_sum: u64 = u2_legs.iter().map(|l| l.amount_zats).sum();
        assert_eq!(u1_sum, u2_sum); // Both exit exact 0.10000000 ZEC across 3 quantized legs!
        // Shared 30-min UTC epoch base (next boundary after 1_800_000_000 is 1_800_001_800)
        assert!(legs[0].not_before_unix >= 1_800_001_800);
        assert!(legs[1].not_before_unix > legs[0].not_before_unix);
        assert!(legs[2].not_before_unix > legs[1].not_before_unix);

        assert_eq!(select_ingress_rail(Some(12)), ZecIngressRail::HybridJupiterOmni);
        assert_eq!(select_ingress_rail(Some(85)), ZecIngressRail::DirectOneClickRfq);
    }

    #[test]
    fn test_hybrid_pq_seal_open_and_ingress_attestation() {
        let kp = derive_hybrid_pq_keypair(&[0x42u8; 32]).unwrap();
        let rec_kp = derive_hybrid_pq_keypair(&[0x99u8; 32]).unwrap();
        let job_id = [0x11u8; 32];

        let payload = ZecJobPayload {
            version: 1,
            job_id_hex: format!("0x{}", hex::encode(job_id)),
            mode: ZecRouteMode::SolToZec,
            dest_zec_u1_address: Some(REAL_CANARY_IRONWOOD_U1.to_string()),
            dest_sol_address: None,
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 900_000,
            min_sol_out_lamports: 0,
            max_exit_legs: None,
            quote_expires_unix: 0,
        };
        validate_zec_job_payload(&job_id, &payload).unwrap();

        let raw = serde_json::to_vec(&payload).unwrap();
        let sealed = seal_hybrid_pq(
            &kp.public_key,
            &job_id,
            &raw,
            CONSTANT_PADDED_JOB_PLAINTEXT_BYTES,
            PqEnvelopeContext::Job,
        )
        .unwrap();
        let opened = kp.open_hybrid_pq(&job_id, &sealed, PqEnvelopeContext::Job).unwrap();
        assert_eq!(opened, raw);
        // Cross-context replay (Job -> Wal) MUST fail!
        assert!(kp.open_hybrid_pq(&job_id, &sealed, PqEnvelopeContext::Wal).is_err());

        // Ed25519 ingress attestation
        let sol_seed = EnclaveSolIngressSeed::from_bytes([0x55u8; 32]);
        let sol_key = sol_seed.derive_job_key(&job_id).unwrap();
        let sig = kp.sign_ingress_attestation(&job_id, &sol_key.pubkey_bytes);
        verify_ingress_attestation(&kp.attest_ed25519_pubkey, &job_id, &sol_key.pubkey_bytes, &sig).unwrap();
    }

    struct MockSapphire {
        checkpoints: Vec<([u8; 32], Vec<u8>)>,
        epoch: u64,
    }
    impl ZecSapphireQueuePort for MockSapphire {
        fn claim_lease(&mut self, _id: &[u8; 32], exp: u64, _dur: u64) -> Result<u64, &'static str> {
            self.epoch = exp + 1;
            Ok(self.epoch)
        }
        fn renew_lease(&mut self, _id: &[u8; 32], _ep: u64, _dur: u64) -> Result<(), &'static str> {
            Ok(())
        }
        fn checkpoint_transcript(&mut self, _id: &[u8; 32], _ep: u64, h: &[u8; 32], ct: &[u8]) -> Result<(), &'static str> {
            self.checkpoints.push((*h, ct.to_vec()));
            Ok(())
        }
    }

    struct MockExec {
        compliance_ok: bool,
        refunded: bool,
        wiped: bool,
        spendable: u64,
        settled_legs: usize,
    }
    impl ZecExecutionPort for MockExec {
        fn inspect_solana_deposit(&mut self, _id: &[u8; 32]) -> Result<Option<SolanaIngressDeposit>, &'static str> {
            Ok(Some(SolanaIngressDeposit {
                lamports: 100_000_000_000, // 100 SOL (~$6,000 -> 3 legs!)
                origin_solana_addr: REAL_SOL_DEST.to_string(),
                compliance_passed: self.compliance_ok,
            }))
        }
        fn refund_solana_to_origin(&mut self, _id: &[u8; 32], _o: &str, _l: u64) -> Result<String, &'static str> {
            self.refunded = true;
            Ok("refund_sig_ok".to_string())
        }
        fn ensure_per_job_ironwood_wallet(&mut self, _id: &[u8; 32], _created_at: u64) -> Result<(String, u64, String), &'static str> {
            Ok(("abandon ".repeat(24).trim().to_string(), 3_731_465, REAL_CANARY_IRONWOOD_U1.to_string()))
        }
        fn derive_diversified_refund_u1(&mut self, _id: &[u8; 32], leg: u8, ingress_u1: &str) -> Result<String, &'static str> {
            let div = format!("u1diversifiedrefundleg{leg}xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
            assert_ne!(div, ingress_u1);
            Ok(div)
        }
        fn execute_sol_ingress_to_ironwood(&mut self, _id: &[u8; 32], _l: u64, _u1: &str, _min: u64) -> Result<(String, ZecIngressRail, String), &'static str> {
            Ok(("split_sig".to_string(), ZecIngressRail::HybridJupiterOmni, "1click_in_dep".to_string()))
        }
        fn check_oneclick_ingress_complete(&mut self, _d: &str) -> Result<bool, &'static str> {
            Ok(true)
        }
        fn sync_per_job_ironwood_balance(&mut self, _id: &[u8; 32]) -> Result<(u64, u64, f64), &'static str> {
            Ok((self.spendable, self.spendable, 950.0))
        }
        fn derive_exit_eoa_address(&self, _id: &[u8; 32], leg: u8) -> Result<String, &'static str> {
            Ok(format!("ExitEoaLeg{leg}"))
        }
        fn request_oneclick_egress_leg(&mut self, _z: u64, _eoa: &str, refund_u1: &str) -> Result<(String, String), &'static str> {
            // Regression assertion for P0-1: egress `refundTo` MUST NEVER reuse ingress `per_job_u1_addr`!
            assert_ne!(refund_u1, REAL_CANARY_IRONWOOD_U1);
            Ok((REAL_CANARY_1CLICK_T1.to_string(), REAL_CANARY_1CLICK_TEX1.to_string()))
        }
        fn broadcast_ironwood_tex_exit(&mut self, _id: &[u8; 32], _tex: &str, _z: u64, _drain: bool) -> Result<(String, String), &'static str> {
            Ok(("hop1_tx".to_string(), "hop2_tx".to_string()))
        }
        fn settle_solana_exit_leg_if_arrived(&mut self, _id: &[u8; 32], _leg: u8, _t1: &str, _dest: &str) -> Result<Option<(u64, String)>, &'static str> {
            self.settled_legs += 1;
            Ok(Some((200_000_000, format!("sol_out_{}", self.settled_legs))))
        }
        fn wipe_per_job_ironwood_wallet(&mut self, _id: &[u8; 32]) {
            self.wiped = true;
        }
    }

    #[test]
    fn test_mode_b_full_fsm_wal_recovery_and_compliance_abort() {
        let kp = derive_hybrid_pq_keypair(&[0x77u8; 32]).unwrap();
        let rec_kp = derive_hybrid_pq_keypair(&[0x88u8; 32]).unwrap();
        let job_id = [0x22u8; 32];
        let payload = ZecJobPayload {
            version: 1,
            job_id_hex: format!("0x{}", hex::encode(job_id)),
            mode: ZecRouteMode::SolZecSol,
            dest_zec_u1_address: None,
            dest_sol_address: Some(REAL_SOL_DEST.to_string()),
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 0,
            min_sol_out_lamports: 0,
            max_exit_legs: Some(3),
            quote_expires_unix: 0,
        };
        let sealed = seal_hybrid_pq(
            &kp.public_key,
            &job_id,
            &serde_json::to_vec(&payload).unwrap(),
            CONSTANT_PADDED_JOB_PLAINTEXT_BYTES,
            PqEnvelopeContext::Job,
        )
        .unwrap();

        // 1. Fail-closed compliance abort refunds to origin without ever checkpointing/shielding!
        let mut sap_abort = MockSapphire { checkpoints: vec![], epoch: 0 };
        let mut exec_abort = MockExec { compliance_ok: false, refunded: false, wiped: false, spendable: 0, settled_legs: 0 };
        let mut fin_abort = CoarseFinalizeBatcher::default();
        let ctx0 = ZecStepContext::default_with(&kp, 1_800_000_000);
        let out_abort = advance_zec_job_step(&ctx0, job_id, 0, &sealed, &ZecJobCursor::AwaitingDeposit, &mut sap_abort, &mut exec_abort, &mut fin_abort).unwrap();
        assert_eq!(out_abort, ZecStepOutcome::ReadyToFinalize { lease_epoch: 1, final_status: XMR_STATUS_ABORTED_TO_ORIGIN });
        assert!(exec_abort.refunded);
        assert!(sap_abort.checkpoints.is_empty());

        // 2. Full Mode B 3-leg Ironwood round-trip + self-custodial PQ WAL decryption!
        let mut sap = MockSapphire { checkpoints: vec![], epoch: 0 };
        let mut exec = MockExec { compliance_ok: true, refunded: false, wiped: false, spendable: 630_000_000, settled_legs: 0 };
        let mut fin = CoarseFinalizeBatcher::default();
        let mut cur = ZecJobCursor::AwaitingDeposit;
        let mut now = 1_800_000_000u64;
        for _ in 0..25 {
            let ctx = ZecStepContext {
                pq_keypair: &kp,
                now_unix: now,
                job_created_at: 1_800_000_000,
                lease_duration_secs: 1800,
                dwell_min_secs: 10,
                dwell_max_secs: 20,
            };
            match advance_zec_job_step(&ctx, job_id, sap.epoch, &sealed, &cur, &mut sap, &mut exec, &mut fin).unwrap() {
                ZecStepOutcome::Progressed { next_cursor } => cur = next_cursor,
                ZecStepOutcome::WaitingForExitLegDwellOrBridge { .. } => now += 1000,
                ZecStepOutcome::ReadyToFinalize { final_status, .. } => {
                    assert_eq!(final_status, XMR_STATUS_COMPLETED);
                    break;
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(exec.settled_legs, 3);
        assert!(exec.wiped);
        // Verify user can self-custodially decrypt their per-job Ironwood recovery seed from WAL!
        assert_eq!(sap.checkpoints.len(), 1);
        let wal_plain = rec_kp.open_hybrid_pq(&job_id, &sap.checkpoints[0].1, PqEnvelopeContext::Wal).unwrap();
        let wal_json: serde_json::Value = serde_json::from_slice(&wal_plain).unwrap();
        assert_eq!(wal_json["per_job_u1_address"], REAL_CANARY_IRONWOOD_U1);
        assert_eq!(wal_json["wallet_birthday"], 3_731_465);
        assert!(!wal_json["per_job_zec_mnemonic"].as_str().unwrap().is_empty());
    }

    #[test]
    fn test_spl_ata_derivation_matches_real_mainnet_omni_zec_ata() {
        let owner: [u8; 32] = bs58::decode(REAL_SOL_DEST).into_vec().unwrap().try_into().unwrap();
        let mint: [u8; 32] = bs58::decode(crate::planner::OMNI_ZEC_SOL_MINT)
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();
        let ata = crate::drivers::derive_spl_ata(&owner, &mint).unwrap();
        // Exact live mainnet ATA verified on Solana RPC during our Zcash Ironwood Canary!
        assert_eq!(
            bs58::encode(ata).into_string(),
            "5euUBiX5fNQqUTihBPF4pbixqUu9ZQb1TVS39kg6CcwQ"
        );
    }

    #[test]
    fn test_sealed_cursor_store_roundtrip_and_coarse_batcher() {
        let dir = std::env::temp_dir().join(format!("neat_zec_test_{}", std::process::id()));
        let store = crate::worker::SealedZecCursorStore::open(&dir, [0xAB; 32]).unwrap();
        let mut map = std::collections::HashMap::new();
        let jid = [0x33u8; 32];
        map.insert(
            jid,
            ZecJobCursor::PendingFinalize {
                lease_epoch: 2,
                final_status: XMR_STATUS_COMPLETED,
                completed_epoch: 100,
            },
        );
        store.save(&map).unwrap();
        let loaded = store.load();
        assert_eq!(loaded, map);
        let _ = std::fs::remove_dir_all(&dir);

        let mut batcher = CoarseFinalizeBatcher::default();
        batcher.push_with_epoch(jid, 2, XMR_STATUS_COMPLETED, 100);
        assert!(batcher.ready_batch(100 * 900 + 899).is_empty());
        assert_eq!(batcher.ready_batch(101 * 900).len(), 1);
    }

    #[test]
    fn test_deterministic_job_zec_mnemonic_and_ofac_floor() {
        let master = [0x99u8; 32];
        let j1 = [0x11u8; 32];
        let j2 = [0x22u8; 32];
        let m1a = crate::drivers::derive_deterministic_job_zec_mnemonic(&master, &j1).unwrap();
        let m1b = crate::drivers::derive_deterministic_job_zec_mnemonic(&master, &j1).unwrap();
        let m2 = crate::drivers::derive_deterministic_job_zec_mnemonic(&master, &j2).unwrap();
        assert_eq!(m1a.as_str(), m1b.as_str());
        assert_ne!(m1a.as_str(), m2.as_str());
        assert_eq!(m1a.split_whitespace().count(), 24);

        let (seed, bday) = crate::drivers::parse_zingo_recovery_info(
            "Wallet backup info:\n{\n    seed phrase: alpha beta gamma\n    birthday: 3731465\n    no_of_accounts: 1\n}\n",
        );
        assert_eq!(seed, "alpha beta gamma");
        assert_eq!(bday, 3_731_465);

        // OFAC SDN floor MUST fail closed offline (no network hit needed for seed list!)
        assert_eq!(
            crate::drivers::screen_solana_origin_clean("42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi").unwrap(),
            false
        );
    }

    #[test]
    #[ignore]
    fn test_live_zingo_deterministic_wallet_and_replica_recovery() {
        let zingo_bin = std::path::PathBuf::from(
            "/home/qwen/xmr-sol-ptlc/spikes/zcash-shielded-bridge/zingolib/target/release/zingolib-cli",
        );
        assert!(zingo_bin.exists(), "zingolib-cli release binary missing");
        let dir1 = std::env::temp_dir().join(format!("neat_zec_live_r1_{}", std::process::id()));
        let dir2 = std::env::temp_dir().join(format!("neat_zec_live_r2_{}", std::process::id()));
        let make_drv = |root: std::path::PathBuf| crate::drivers::LiveZecExecutionDriver {
            solana_rpc_urls: vec!["https://solana-rpc.publicnode.com".to_string()],
            zingo_cli_bin: zingo_bin.clone(),
            zcash_indexer_urls: vec!["https://zec.rocks:443".to_string()],
            wallets_root_dir: root,
            ingress_sol_seed: EnclaveSolIngressSeed::from_bytes([0x11; 32]),
            exit_sol_seed: zeroize::Zeroizing::new([0x22; 32]),
            exit_gas_sponsor_sk: zeroize::Zeroizing::new([0x33; 32]),
            zec_master_seed: zeroize::Zeroizing::new([0x44; 32]),
            oneclick_api_base: "https://1click.chaindefuser.com".to_string(),
            jupiter_api_base: "https://lite-api.jup.ag".to_string(),
        };
        let job_id = [0xAB; 32];
        let mut drv1 = make_drv(dir1.clone());
        let mut drv2 = make_drv(dir2.clone());

        let now_u = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (m1, b1, u1_a) = drv1.ensure_per_job_ironwood_wallet(&job_id, now_u).unwrap();
        let (m2, b2, u1_b) = drv2.ensure_per_job_ironwood_wallet(&job_id, now_u).unwrap();

        // Replica 1 & Replica 2 MUST deterministically derive the EXACT SAME shielded-only Ironwood u1 & mnemonic!
        assert_eq!(m1, m2);
        assert_eq!(u1_a, u1_b);
        assert!(b1 > 3_730_000 && b2 > 3_730_000);
        validate_shielded_ironwood_u1(&u1_a).unwrap();

        // P0-1 Live Regression Check: diversified egress refund addresses MUST differ from ingress u1 and each other!
        let div0 = drv1.derive_diversified_refund_u1(&job_id, 0, &u1_a).unwrap();
        let div1 = drv1.derive_diversified_refund_u1(&job_id, 1, &u1_a).unwrap();
        assert_ne!(div0, u1_a);
        assert_ne!(div1, u1_a);
        assert_ne!(div0, div1);
        validate_shielded_ironwood_u1(&div0).unwrap();
        validate_shielded_ironwood_u1(&div1).unwrap();

        let (conf, spend, _) = drv1.sync_per_job_ironwood_balance(&job_id).unwrap();
        assert_eq!(conf, 0);
        assert_eq!(spend, 0);

        // Live GoPlus check on clean deployer address must return true
        assert_eq!(crate::drivers::screen_solana_origin_clean(REAL_SOL_DEST).unwrap(), true);

        drv1.wipe_per_job_ironwood_wallet(&job_id);
        drv2.wipe_per_job_ironwood_wallet(&job_id);
        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
        println!("LIVE REPLICA-DETERMINISTIC IRONWOOD WALLET VERIFIED: u1={} bday={}", u1_a, b1);
    }
}
