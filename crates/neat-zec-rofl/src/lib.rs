//! `neat-zec-rofl`: High-Volume Zcash Ironwood (NU8 / ZIP-326 / ZIP-320 TEX) Oasis ROFL TDX Enclave.

pub mod appd;
pub mod drivers;
pub mod helius_ring;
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
        advance_zec_job_step, CoarseFinalizeBatcher, ExitLegSettleOutcome, SolanaIngressDeposit,
        ZecExecutionPort, ZecJobCursor, ZecSapphireQueuePort, ZecStepContext, ZecStepOutcome,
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
        // $100k (~105 ZEC = 10_500_000_000 zats) -> randomized 4..=6 legs
        let n100k = choose_exit_leg_count(10_500_000_000, 100_000.0, None);
        assert!((4..=6).contains(&n100k));
        // $500k (~525 ZEC) -> 6..=8 legs (keeps every leg <= $95k!)
        let n500k = choose_exit_leg_count(52_500_000_000, 500_000.0, None);
        assert!((6..=8).contains(&n500k));
        // $10 (~949_537 zats) -> 1 leg
        assert_eq!(choose_exit_leg_count(949_537, 10.0, None), 1);

        // Regression test for Codex u8 truncation bug at 1.28 ZEC (128_000_000 zats) & 2.56 ZEC!
        for &zats in &[128_000_000u64, 256_000_000u64, 10_500_000_000u64] {
            let legs = plan_csprng_ironwood_exit_legs(zats, (zats as f64 / 1e8) * 950.0, 1_800_000_000, 180, 600, None).unwrap();
            assert!(legs.len() >= 3, "u8 truncation bug must never collapse multi-ZEC swaps to 1 leg");
            let sum_zats: u64 = legs.iter().map(|l| l.amount_zats).sum();
            assert!(sum_zats < zats - (legs.len() as u64) * ZEC_ZIP317_TEX_RESERVE_ZATS_PER_LEG);
            // Zero `% 100_000 == 0` trailing-zero Blockchair fingerprint on ANY leg!
            for leg in &legs {
                assert_ne!(leg.amount_zats % 100_000, 0, "leg {} must not end in 00000", leg.amount_zats);
                assert!(!leg.is_final_drain);
            }
            assert!(legs[0].not_before_unix >= 1_800_001_800);
            for w in legs.windows(2) {
                assert!(w[1].not_before_unix > w[0].not_before_unix);
            }
        }

        // Verify randomized leg count produces spread across 2..=4 on $97 (0.10 ZEC) swaps
        let mut seen_counts = std::collections::HashSet::new();
        for _ in 0..40 {
            let legs = plan_csprng_ironwood_exit_legs(10_050_000, 97.0, 1_800_000_100, 0, 3600, None).unwrap();
            assert!((2..=4).contains(&legs.len()));
            seen_counts.insert(legs.len());
        }
        assert!(seen_counts.len() >= 2, "randomized leg count must vary across 2..=4");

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
            exit_to_helius_ring: false,
            helius_ring_owner_hash_hex: None,
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 900_000,
            min_sol_out_lamports: 0,
            max_exit_legs: None,
            min_dwell_delay_secs: 0,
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
        fn request_oneclick_egress_leg(&mut self, _z: u64, dest: &str, refund_u1: &str) -> Result<(String, String), &'static str> {
            // Regression assertions:
            // 1. P0-1: egress `refundTo` MUST NEVER reuse ingress `per_job_u1_addr`!
            // 2. Direct Native SOL egress delivers straight to `dest_sol` (zero exitEOA stranding risk!).
            assert_ne!(refund_u1, REAL_CANARY_IRONWOOD_U1);
            assert_eq!(dest, REAL_SOL_DEST);
            Ok((REAL_CANARY_1CLICK_T1.to_string(), REAL_CANARY_1CLICK_T1.to_string()))
        }
        fn check_oneclick_egress_already_deposited(&mut self, _t1: &str) -> Result<Option<String>, &'static str> {
            Ok(None)
        }
        fn broadcast_ironwood_tex_exit(&mut self, _id: &[u8; 32], _tex: &str, _z: u64, _drain: bool) -> Result<(String, String), &'static str> {
            Ok(("hop1_tx".to_string(), "hop2_tx".to_string()))
        }
        fn settle_solana_exit_leg_if_arrived(
            &mut self,
            _id: &[u8; 32],
            _leg: u8,
            _t1: &str,
            _dest: &str,
            _exit_to_helius_ring: bool,
            _now_unix: u64,
            _helius_shield_not_before_unix: u64,
            _helius_pending_sig: &str,
            _helius_pending_since_unix: u64,
            _helius_attempt_count: u8,
        ) -> Result<ExitLegSettleOutcome, &'static str> {
            self.settled_legs += 1;
            Ok(ExitLegSettleOutcome::Settled {
                lamports: 200_000_000,
                sig: format!("sol_out_{}", self.settled_legs),
            })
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
            exit_to_helius_ring: false,
            helius_ring_owner_hash_hex: None,
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 0,
            min_sol_out_lamports: 0,
            max_exit_legs: Some(3),
            min_dwell_delay_secs: 0,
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

        // 2. Full Mode B multi-leg Ironwood round-trip + self-custodial PQ WAL decryption!
        //    Also verifies `WalletCheckpointed` fires `checkpoint_transcript` STRICTLY ONCE even across retries!
        let mut sap = MockSapphire { checkpoints: vec![], epoch: 0 };
        let mut exec = MockExec { compliance_ok: true, refunded: false, wiped: false, spendable: 630_000_000, settled_legs: 0 };
        let mut fin = CoarseFinalizeBatcher::default();
        let mut cur = ZecJobCursor::AwaitingDeposit;
        let mut now = 1_800_000_000u64;
        for _ in 0..40 {
            let ctx = ZecStepContext {
                pq_keypair: &kp,
                now_unix: now,
                job_created_at: 1_800_000_000,
                lease_duration_secs: 1800,
                dwell_min_secs: 10,
                dwell_max_secs: 20,
                pre_wal_jitter_range: (0, 0),
                pre_ingress_jitter_range: (0, 0),
            };
            match advance_zec_job_step(&ctx, job_id, sap.epoch, &sealed, &cur, &mut sap, &mut exec, &mut fin).unwrap() {
                ZecStepOutcome::Progressed { next_cursor } => cur = next_cursor,
                ZecStepOutcome::WaitingForIngressJitter | ZecStepOutcome::WaitingForExitLegDwellOrBridge { .. } => now += 1000,
                ZecStepOutcome::ReadyToFinalize { final_status, .. } => {
                    assert_eq!(final_status, XMR_STATUS_COMPLETED);
                    break;
                }
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert!((2..=3).contains(&exec.settled_legs));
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
    fn test_refunded_leg_waits_for_refund_confirmation_before_clamping() {
        let kp = derive_hybrid_pq_keypair(&[0x33u8; 32]).unwrap();
        let rec_kp = derive_hybrid_pq_keypair(&[0x44u8; 32]).unwrap();
        let job_id = [0x66u8; 32];
        let payload = ZecJobPayload {
            version: 1,
            job_id_hex: format!("0x{}", hex::encode(job_id)),
            mode: ZecRouteMode::SolZecSol,
            dest_zec_u1_address: None,
            dest_sol_address: Some(REAL_SOL_DEST.to_string()),
            exit_to_helius_ring: false,
            helius_ring_owner_hash_hex: None,
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 0,
            min_sol_out_lamports: 0,
            max_exit_legs: Some(1),
            min_dwell_delay_secs: 0,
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

        let mut sap = MockSapphire { checkpoints: vec![], epoch: 1 };
        let mut fin = CoarseFinalizeBatcher::default();
        let ctx = ZecStepContext::default_with(&kp, 1_800_005_000);

        // Refunded leg of 3_000_000 zats with only 600_000 zats leftover retention currently spendable:
        // MUST WAIT (not shrink to 580_000 zats!) until the refunded ~2_950_000 zats confirm!
        let cur_refunded = ZecJobCursor::IronwoodDwellingAndExiting {
            lease_epoch: 1,
            origin_solana_addr: REAL_SOL_DEST.to_string(),
            per_job_u1_addr: REAL_CANARY_IRONWOOD_U1.to_string(),
            wallet_birthday: 3_731_465,
            confirmed_ironwood_zats: 3_600_000,
            wal_state_hash: [0u8; 32],
            legs: vec![crate::worker::ExitLegExecState {
                leg_index: 0,
                amount_zats: 3_000_000,
                not_before_unix: 1_800_000_000,
                is_final_drain: false,
                exit_eoa_sol_addr: "ExitEoaLeg0".to_string(),
                refund_u1_addr: String::new(),
                oneclick_out_t1: String::new(),
                oneclick_out_tex1: String::new(),
                zec_tex_hop1_txid: String::new(),
                zec_tex_hop2_txid: String::new(),
                omni_zec_received_zats: 0,
                sol_out_sig: String::new(),
                refunded_once: true,
                refund_min_zats: 2_900_000,
                helius_shield_not_before_unix: 0,
                helius_pending_sig: String::new(),
                helius_pending_since_unix: 0,
                helius_attempt_count: 0,
                completed: false,
            }],
        };

        // Case 1: refund not confirmed yet (only 600k retention spendable) -> must WAIT without shrinking!
        let mut exec_unconfirmed = MockExec { compliance_ok: true, refunded: false, wiped: false, spendable: 600_000, settled_legs: 0 };
        let out1 = advance_zec_job_step(&ctx, job_id, 1, &sealed, &cur_refunded, &mut sap, &mut exec_unconfirmed, &mut fin).unwrap();
        assert_eq!(out1, ZecStepOutcome::WaitingForExitLegDwellOrBridge { completed_legs: 0, total_legs: 1 });

        // Case 2: refund confirmed minus 40k ZEC fee (spendable = 2_980_000) -> clamps cleanly to 2_960_000 and re-quotes!
        let mut exec_confirmed = MockExec { compliance_ok: true, refunded: false, wiped: false, spendable: 2_980_000, settled_legs: 0 };
        let out2 = advance_zec_job_step(&ctx, job_id, 1, &sealed, &cur_refunded, &mut sap, &mut exec_confirmed, &mut fin).unwrap();
        match out2 {
            ZecStepOutcome::Progressed { next_cursor: ZecJobCursor::IronwoodDwellingAndExiting { legs, .. } } => {
                assert_eq!(legs[0].amount_zats, 2_960_000);
                assert!(!legs[0].oneclick_out_t1.is_empty());
            }
            other => panic!("expected re-quoted leg after refund confirmation, got {other:?}"),
        }
    }

    #[test]
    fn test_zingo_value_transfers_display_parser_skips_expired_and_finds_real_txid() {
        let sample = format!(
            "Launching zingolib-cli\n\
{{\n\
    txid: 1111111111111111111111111111111111111111111111111111111111111111\n\
    datetime: 2026-12-30 22:00:00 UTC\n\
    status: expired\n\
    blockheight: 3732500\n\
    transaction fee: 5000\n\
    zec price: not available\n\
    kind: sent\n\
    value: 3123456\n\
    recipient_address: {t1}\n\
    pools_sent_from: orchard\n\
    pools_received: transparent\n\
    memos: \n\
    op_return_data: None\n\
}}\n\
{{\n\
    txid: 2222222222222222222222222222222222222222222222222222222222222222\n\
    datetime: 2026-12-30 22:05:00 UTC\n\
    status: transmitted\n\
    blockheight: 3732510\n\
    transaction fee: 5000\n\
    zec price: not available\n\
    kind: sent\n\
    value: 3123456\n\
    recipient_address: {t1}\n\
    pools_sent_from: orchard\n\
    pools_received: transparent\n\
    memos: \n\
    op_return_data: None\n\
}}\n",
            t1 = REAL_CANARY_1CLICK_T1
        );
        // Must skip the expired tx (`1111...`) and match the live transmitted tx (`2222...`)!
        assert_eq!(
            crate::drivers::find_zingo_outgoing_txid_to_addr(&sample, REAL_CANARY_1CLICK_T1).as_deref(),
            Some("2222222222222222222222222222222222222222222222222222222222222222")
        );
        // Non-matching address must return None
        assert_eq!(
            crate::drivers::find_zingo_outgoing_txid_to_addr(&sample, "t1NonMatchingAddress11111111111111111"),
            None
        );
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
        assert_eq!(loaded, Ok(map));
        let _ = std::fs::remove_dir_all(&dir);

        let mut batcher = CoarseFinalizeBatcher::default();
        batcher.push_with_epoch(jid, 2, XMR_STATUS_COMPLETED, 100);
        let ep_secs = crate::worker::COARSE_FINALIZE_EPOCH_SECS;
        assert!(batcher.ready_batch(100 * ep_secs + ep_secs - 1).is_empty());
        assert_eq!(batcher.ready_batch(101 * ep_secs).len(), 1);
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

    #[test]
    fn test_helius_privacy_ring_unlink_and_shield_tx_and_validation() {
        use crate::helius_ring::{
            compute_helius_owner_hash, derive_helius_user_record_pda,
            parse_and_verify_helius_user_record,
        };
        use crate::pq_crypto::{parse_helius_owner_hash_hex, BN254_SCALAR_ORDER_BE};
        use crate::sol_splitter::{
            build_signed_helius_sol_deposit_tx, build_signed_helius_sol_deposit_tx_exact,
            compute_helius_deposit_total_fee, compute_quantized_helius_deposit_lamports,
            SOLANA_BASE_TX_FEE_LAMPORTS, SOLANA_RENT_EXEMPT_MIN_LAMPORTS,
            decode_solana_pubkey, HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS, HELIUS_DEPOSIT_CU_LIMIT,
            HELIUS_IX_TAG_DEPOSIT,
        };

        // 1. Canonical BN254 owner_hash validation + in-TDX light-poseidon UserRecord verification
        let owner_pk = decode_solana_pubkey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar").unwrap();
        let (pda, bump) = derive_helius_user_record_pda(&owner_pk).unwrap();
        let mut nullifier = [0u8; 32];
        nullifier[31] = 0x2a;
        let oh = compute_helius_owner_hash(&owner_pk, &nullifier).unwrap();
        assert_eq!(
            hex::encode(oh),
            "18493586cc5013b41b063368a8cb635cad0865d671ccc5d1749c3c7bd9fe015e",
            "Rust light-poseidon owner_hash must match TS poseidon-lite & Helius Zolana bit-for-bit"
        );
        assert!(oh != [0u8; 32] && oh < BN254_SCALAR_ORDER_BE);
        assert!(compute_helius_owner_hash(&owner_pk, &[0u8; 32]).is_err());

        let mut rec_bytes = [0u8; 100];
        rec_bytes[0] = 1;
        rec_bytes[1..33].copy_from_slice(&owner_pk);
        rec_bytes[33] = bump;
        rec_bytes[34..66].copy_from_slice(&nullifier);
        rec_bytes[66] = 0x04;
        rec_bytes[99] = 1;
        let parsed = parse_and_verify_helius_user_record(&rec_bytes, &owner_pk, &pda, bump).unwrap();
        assert_eq!(parsed.owner_hash, oh);
        // Reject bad bump, bad merge scheme, or zero nullifier
        rec_bytes[33] = bump.wrapping_add(1);
        assert!(parse_and_verify_helius_user_record(&rec_bytes, &owner_pk, &pda, bump).is_err());

        assert!(parse_helius_owner_hash_hex(&format!("0x{}", hex::encode([0u8; 32]))).is_err());
        assert!(parse_helius_owner_hash_hex(&format!("0x{}", hex::encode(BN254_SCALAR_ORDER_BE))).is_err());

        // 2. Signed 3-instruction ComputeBudget + 78-byte tag-15 Helius proofless deposit tx
        let sol_seed = EnclaveSolIngressSeed::from_bytes([0x42u8; 32]);
        let exit_key = sol_seed.derive_job_key(&[0x77u8; 32]).unwrap();
        let bh = [0x99u8; 32];
        let total_fee = compute_helius_deposit_total_fee(
            HELIUS_DEPOSIT_CU_LIMIT,
            HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS,
        )
        .unwrap();
        assert_eq!(total_fee, 7_500); // 5_000 base + 2_500 priority (100k CU * 25k uL/CU)
        let (tx, net, sig_b58) = build_signed_helius_sol_deposit_tx(
            &exit_key,
            &bh,
            100_007_500,
            REAL_SOL_DEST,
            &oh,
            HELIUS_DEPOSIT_CU_LIMIT,
            HELIUS_DEFAULT_CU_PRICE_MICRO_LAMPORTS,
        )
        .unwrap();
        assert_eq!(net, 100_000_000);
        assert!(!sig_b58.is_empty());
        assert_eq!(tx[tx.len() - 78], HELIUS_IX_TAG_DEPOSIT);
        assert_eq!(tx[tx.len() - 1], 0); // memo = None

        // 2b. v4.8.0 Organic 1-instruction Helius deposit tx + bounded 0.001 SOL quantization (< 0.0019 SOL residual!)
        let q1 = compute_quantized_helius_deposit_lamports(95_820_579, SOLANA_BASE_TX_FEE_LAMPORTS).unwrap();
        assert_eq!(q1, 94_000_000); // 0.094 SOL clean round deposit, leaving 0.001815579 SOL (>= rent-exempt!)
        assert!(95_820_579 - q1 - SOLANA_BASE_TX_FEE_LAMPORTS >= SOLANA_RENT_EXEMPT_MIN_LAMPORTS);
        assert!(95_820_579 - q1 - SOLANA_BASE_TX_FEE_LAMPORTS < 2_000_000);
        let q2 = compute_quantized_helius_deposit_lamports(50_500_000, SOLANA_BASE_TX_FEE_LAMPORTS).unwrap();
        assert_eq!(q2, 49_000_000); // bounded residual < 0.0019 SOL (fixes ZEC-P1-4 21% small-leg abandonment!)
        assert!(50_500_000 - q2 - SOLANA_BASE_TX_FEE_LAMPORTS >= SOLANA_RENT_EXEMPT_MIN_LAMPORTS);
        let q3 = compute_quantized_helius_deposit_lamports(1_547_312_000, SOLANA_BASE_TX_FEE_LAMPORTS).unwrap();
        assert_eq!(q3, 1_546_000_000);
        let (org_tx, org_net, org_sig) = build_signed_helius_sol_deposit_tx_exact(
            &exit_key,
            &bh,
            95_820_579,
            q1,
            REAL_SOL_DEST,
            &oh,
            false, // 1-instruction organic Helius tx (ZERO ComputeBudget ixs!)
            0,
            0,
        )
        .unwrap();
        assert_eq!(org_net, 94_000_000);
        assert!(!org_sig.is_empty());
        assert!(org_tx.len() < tx.len()); // strictly smaller than 3-ix ComputeBudget tx
        assert_eq!(org_tx[org_tx.len() - 78], HELIUS_IX_TAG_DEPOSIT);
        // Header after 1 + 64 sig bytes: [1, 0, 2, 5 (keys)]
        assert_eq!(&org_tx[65..69], &[1, 0, 2, 5]);
        // Instruction count immediately after 5*32 keys + 32 blockhash = 69 + 192 = 261
        assert_eq!(org_tx[261], 1); // EXACTLY 1 instruction (`ring1GaL` only)!

        // 3. Payload validation allows exit_to_helius_ring ONLY on SolZecSol (v2), keeps legacy v4.4.0 compat, & rejects unknown fields
        let rec_kp = derive_hybrid_pq_keypair(&[0x55u8; 32]).unwrap();
        let job_id = [0xaa; 32];
        let ok_payload = ZecJobPayload {
            version: 2,
            job_id_hex: format!("0x{}", hex::encode(job_id)),
            mode: ZecRouteMode::SolZecSol,
            dest_zec_u1_address: None,
            dest_sol_address: Some(REAL_SOL_DEST.to_string()),
            exit_to_helius_ring: true,
            helius_ring_owner_hash_hex: None,
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 0,
            min_sol_out_lamports: 0,
            max_exit_legs: Some(2),
            min_dwell_delay_secs: 0,
            quote_expires_unix: 0,
        };
        validate_zec_job_payload(&job_id, &ok_payload).unwrap();

        // Legacy 5f798c9 payload with `helius_ring_owner_hash_hex: null` MUST deserialize cleanly (fixes Round-2 P0-1!)
        let legacy_json = format!(
            r#"{{"version":1,"job_id_hex":"0x{}","mode":"sol_zec_sol","dest_sol_address":"{}","helius_ring_owner_hash_hex":null,"user_recovery_x25519_pubkey_hex":"0x{}","user_recovery_mlkem768_pubkey_hex":"0x{}"}}"#,
            hex::encode(job_id),
            REAL_SOL_DEST,
            hex::encode(rec_kp.public_key.x25519_public_key),
            hex::encode(&rec_kp.public_key.ml_kem768_public_key),
        );
        assert!(serde_json::from_str::<ZecJobPayload>(&legacy_json).is_ok());

        // Truly unknown fields MUST still be rejected by deny_unknown_fields!
        let rogue_json = format!(
            r#"{{"version":2,"job_id_hex":"0x{}","mode":"sol_zec_sol","dest_sol_address":"{}","exit_to_helius_ring":true,"unknown_injected_field":123,"user_recovery_x25519_pubkey_hex":"0x{}","user_recovery_mlkem768_pubkey_hex":"0x{}"}}"#,
            hex::encode(job_id),
            REAL_SOL_DEST,
            hex::encode(rec_kp.public_key.x25519_public_key),
            hex::encode(&rec_kp.public_key.ml_kem768_public_key),
        );
        assert!(serde_json::from_str::<ZecJobPayload>(&rogue_json).is_err());

        let mut bad_mode = ok_payload.clone();
        bad_mode.mode = ZecRouteMode::SolToZec;
        bad_mode.dest_zec_u1_address = Some(REAL_CANARY_IRONWOOD_U1.to_string());
        assert_eq!(
            validate_zec_job_payload(&job_id, &bad_mode),
            Err("helius_ring_requires_sol_zec_sol")
        );
    }

    #[test]
    fn test_v470_nexus_metadata_hardening_padded_finalize_and_pre_shield_jitter() {
        use crate::sapphire_queue::{
            compute_sapphire_xmr_gas_limit, encode_batch_finalize, pad_and_shuffle_batch_finalize,
            FIXED_BATCH_FINALIZE_GAS_LIMIT, XMR_BATCH_FINALIZE_MAX_ITEMS,
        };

        // 1. Constant-size dummy-padded batchFinalize produces identical 964-byte calldata for n = 0, 1, 3, 8
        let mut expected_len = None;
        for real_n in [0usize, 1, 3, 8] {
            let real_items: Vec<([u8; 32], u64, u8)> = (0..real_n)
                .map(|i| ([i as u8 + 1; 32], 2u64 + i as u64, XMR_STATUS_COMPLETED))
                .collect();
            let padded = pad_and_shuffle_batch_finalize(&real_items);
            assert_eq!(padded.len(), XMR_BATCH_FINALIZE_MAX_ITEMS);
            for item in &real_items {
                assert!(padded.contains(item), "real item must survive pad+shuffle");
            }
            for &(_, _, st) in &padded {
                assert!(st == XMR_STATUS_COMPLETED || st == XMR_STATUS_ABORTED_TO_ORIGIN);
            }
            let cd = encode_batch_finalize(&padded);
            assert_eq!(cd.len(), 964);
            if let Some(prev) = expected_len {
                assert_eq!(cd.len(), prev);
            }
            expected_len = Some(cd.len());
        }
        assert_eq!(FIXED_BATCH_FINALIZE_GAS_LIMIT, 1_650_000);
        assert_eq!(compute_sapphire_xmr_gas_limit(5_200), 6_000_000);

        // 2. Legacy sealed cursor JSON (pre-v4.7.0 without jitter fields) deserializes cleanly via #[serde(default)]
        let legacy_lease_json = r#"{"LeaseClaimed":{"lease_epoch":1,"deposit_lamports":120000000,"origin_solana_addr":"11111111111111111111111111111111","deposit_unix":1800000000}}"#;
        let parsed_lease: ZecJobCursor = serde_json::from_str(legacy_lease_json).unwrap();
        assert!(matches!(parsed_lease, ZecJobCursor::LeaseClaimed { wal_not_before_unix: 0, .. }));

        let legacy_cp_json = r#"{"WalletCheckpointed":{"lease_epoch":1,"origin_solana_addr":"11111111111111111111111111111111","deposit_lamports":120000000,"per_job_u1_addr":"u1test","wallet_birthday":3731465,"wal_state_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]}}"#;
        let parsed_cp: ZecJobCursor = serde_json::from_str(legacy_cp_json).unwrap();
        assert!(matches!(parsed_cp, ZecJobCursor::WalletCheckpointed { ingress_not_before_unix: 0, .. }));

        // 3. Stage-2 (pre-WAL) and Stage-3 (pre-shield) CSPRNG jitter gates block early execution and unblock after elapsed!
        let kp = derive_hybrid_pq_keypair(&[0x77u8; 32]).unwrap();
        let rec_kp = derive_hybrid_pq_keypair(&[0x88u8; 32]).unwrap();
        let job_id = [0x44u8; 32];
        let payload = ZecJobPayload {
            version: 1,
            job_id_hex: format!("0x{}", hex::encode(job_id)),
            mode: ZecRouteMode::SolZecSol,
            dest_zec_u1_address: None,
            dest_sol_address: Some(REAL_SOL_DEST.to_string()),
            exit_to_helius_ring: false,
            helius_ring_owner_hash_hex: None,
            user_recovery_x25519_pubkey_hex: format!("0x{}", hex::encode(rec_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pubkey_hex: format!("0x{}", hex::encode(&rec_kp.public_key.ml_kem768_public_key)),
            min_zec_out_zats: 0,
            min_sol_out_lamports: 0,
            max_exit_legs: Some(2),
            min_dwell_delay_secs: 0,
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
        let mut sap = MockSapphire { checkpoints: vec![], epoch: 0 };
        let mut exec = MockExec { compliance_ok: true, refunded: false, wiped: false, spendable: 630_000_000, settled_legs: 0 };
        let mut fin = CoarseFinalizeBatcher::default();
        let t0 = 1_800_000_000u64;
        let ctx0 = ZecStepContext::default_with(&kp, t0);
        let ZecStepOutcome::Progressed { next_cursor: c1 } = advance_zec_job_step(&ctx0, job_id, 0, &sealed, &ZecJobCursor::AwaitingDeposit, &mut sap, &mut exec, &mut fin).unwrap() else {
            panic!("expected LeaseClaimed");
        };
        let ZecJobCursor::LeaseClaimed { wal_not_before_unix, .. } = c1 else {
            panic!("expected LeaseClaimed cursor");
        };
        assert!((t0 + 15..=t0 + 75).contains(&wal_not_before_unix));
        // Before jitter elapses -> WaitingForIngressJitter (NO WAL checkpoint yet!)
        assert_eq!(
            advance_zec_job_step(&ctx0, job_id, 1, &sealed, &c1, &mut sap, &mut exec, &mut fin).unwrap(),
            ZecStepOutcome::WaitingForIngressJitter
        );
        assert!(sap.checkpoints.is_empty());
        // Once wal_not_before_unix arrives -> WalletCheckpointed with 45..210s pre-shield gate!
        let ctx1 = ZecStepContext::default_with(&kp, wal_not_before_unix);
        let ZecStepOutcome::Progressed { next_cursor: c2 } = advance_zec_job_step(&ctx1, job_id, 1, &sealed, &c1, &mut sap, &mut exec, &mut fin).unwrap() else {
            panic!("expected WalletCheckpointed");
        };
        assert_eq!(sap.checkpoints.len(), 1);
        let ZecJobCursor::WalletCheckpointed { ingress_not_before_unix, .. } = c2 else {
            panic!("expected WalletCheckpointed cursor");
        };
        assert!((wal_not_before_unix + 45..=wal_not_before_unix + 210).contains(&ingress_not_before_unix));
        // Before pre-shield jitter elapses -> WaitingForIngressJitter!
        assert_eq!(
            advance_zec_job_step(&ctx1, job_id, 1, &sealed, &c2, &mut sap, &mut exec, &mut fin).unwrap(),
            ZecStepOutcome::WaitingForIngressJitter
        );
        // Once ingress_not_before_unix arrives -> IngressDispatched!
        let ctx2 = ZecStepContext::default_with(&kp, ingress_not_before_unix);
        let ZecStepOutcome::Progressed { next_cursor: c3 } = advance_zec_job_step(&ctx2, job_id, 1, &sealed, &c2, &mut sap, &mut exec, &mut fin).unwrap() else {
            panic!("expected IngressDispatched");
        };
        assert!(matches!(c3, ZecJobCursor::IngressDispatched { .. }));
    }
}
