//! Neat v3.3 Post-Quantum HNDL-Resistant Native Monero (XMR) TDX Enclave Crate.

pub mod appd;
pub mod churn_policy;
pub mod drivers;
pub mod http;
pub mod pq_crypto;
pub mod sapphire_crypto;
pub mod sapphire_queue;
pub mod sol_splitter;
pub mod wal;
pub mod worker;

#[cfg(test)]
mod tests {
    use crate::churn_policy::{
        is_output_unlocked, plan_churn_hop_schedule, verify_monero_tx_hygiene,
        JobMoneroIsolationGuard, MoneroTxHygieneInput, MultiGatewayBroadcastRotator,
        PendingSpendState, VerifiedMoneroTxDigest, MAX_CHURN_COOLDOWN_BLOCKS,
        MIN_CHURN_COOLDOWN_BLOCKS, STALE_PENDING_MEMPOOL_SECS,
    };
    use crate::pq_crypto::{
        is_x25519_small_order, keccak256, open_hybrid_pq_bytes, seal_hybrid_pq_bytes,
        validate_mainnet_monero_address, validate_mlkem768_public_key, HybridPqKeypair,
        HybridPqPublicKey, MoneroMainnetAddressKind, PqEnvelopeContext, MLKEM768_CIPHERTEXT_BYTES,
        PQ_HYBRID_ENVELOPE_VERSION, X25519_SMALL_ORDER_POINTS,
    };
    use crate::sapphire_queue::{
        encode_batch_finalize, encode_checkpoint_transcript, encode_claim_lease,
        encode_get_pending_jobs, encode_set_enclave_config, encode_submit_job,
        XMR_STATUS_ABORTED_TO_ORIGIN, XMR_STATUS_COMPLETED,
    };
    use crate::sol_splitter::{
        build_signed_sol_clean_payout_tx, build_signed_sol_fee_split_tx,
        build_signed_sol_origin_refund_tx, compute_sol_fee_split, JobSolIngressKey,
        NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TREASURY_SOL_ADDR, SOLANA_BASE_TX_FEE_LAMPORTS,
        SOLANA_RENT_EXEMPT_MIN_LAMPORTS,
    };
    use crate::wal::{
        build_verified_pre_lock_wal_checkpoint, check_mode_b_anonymity_gate,
        quantize_mode_b_xmr_exit, validate_xmr_job_payload, verify_multi_source_lock_consensus,
        ChainLockObservation, PreLockWalTranscript, XmrJobPayload, XmrRouteMode,
    };
    use crate::worker::{
        advance_xmr_job_step, BasicSwapExecutionDriver, CoarseFinalizeBatcher, JobStepCursor,
        JobStepOutcome, MoneroChainTip, OriginScreenVerdict, SapphireQueueDriver, SolDepositInfo,
        SolanaExecutionDriver, TrackedMoneroOutput, WorkerExecContext,
    };
    use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Helper: synthesize a valid mainnet Monero subaddress (`8…`) with genuine torsion-free
    /// Ed25519 spend & view points for deterministic tests.
    fn make_valid_mainnet_subaddress(seed: u8) -> String {
        const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        const ENC_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
        let spend = (Scalar::from(u64::from(seed) + 17) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let view = (Scalar::from(u64::from(seed) + 73) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut raw = Vec::with_capacity(69);
        raw.push(42u8); // mainnet subaddress ('8...')
        raw.extend_from_slice(&spend);
        raw.extend_from_slice(&view);
        let chk = keccak256(&raw);
        raw.extend_from_slice(&chk[..4]);

        let mut out = Vec::with_capacity(95);
        for chunk in raw.chunks(8) {
            let mut num = 0u128;
            for &b in chunk {
                num = (num << 8) | u128::from(b);
            }
            let target_len = ENC_SIZES[chunk.len()];
            let mut block = vec![ALPHABET[0]; target_len];
            for i in (0..target_len).rev() {
                block[i] = ALPHABET[(num % 58) as usize];
                num /= 58;
            }
            out.extend_from_slice(&block);
        }
        String::from_utf8(out).unwrap()
    }

    fn make_valid_wallet2_tx_extra(seed: u8) -> Vec<u8> {
        let pk = (Scalar::from(u64::from(seed) + 99) * ED25519_BASEPOINT_POINT)
            .compress()
            .to_bytes();
        let mut extra = Vec::with_capacity(44);
        extra.push(0x01);
        extra.extend_from_slice(&pk);
        extra.push(0x02);
        extra.push(0x09);
        extra.push(0x01);
        extra.extend_from_slice(&[seed; 8]);
        extra
    }

    #[test]
    fn test_hybrid_pq_mlkem768_x25519_seal_open_constant_padding_and_validation() {
        let seed = [0x42u8; 32];
        let kp1 = HybridPqKeypair::from_kms_seed(&seed).unwrap();
        let kp2 = HybridPqKeypair::from_kms_seed(&seed).unwrap();
        assert_eq!(kp1.public_key, kp2.public_key);
        assert_eq!(*kp1.queue_read_auth_token(), *kp2.queue_read_auth_token());
        assert_eq!(kp1.pq_pubkey_commitment(), kp2.pq_pubkey_commitment());

        let job_id = [0xAAu8; 32];
        let msg1 = br#"{"dest":"84zi..."}"#;
        let msg2 = br#"{"dest":"84zi...","extra":"longer payload for constant-size check"}"#;

        let ct1 = seal_hybrid_pq_bytes(&kp1.public_key, &job_id, msg1, Some(4096), PqEnvelopeContext::Job).unwrap();
        let ct2 = seal_hybrid_pq_bytes(&kp1.public_key, &job_id, msg2, Some(4096), PqEnvelopeContext::Job).unwrap();
        assert_eq!(ct1[0], PQ_HYBRID_ENVELOPE_VERSION);
        assert_eq!(ct1.len(), ct2.len());
        assert_eq!(ct1.len(), 1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + 4096 + 16);

        assert_eq!(
            seal_hybrid_pq_bytes(&kp1.public_key, &job_id, &[1u8; 100], Some(64), PqEnvelopeContext::Job).unwrap_err(),
            "plaintext_exceeds_fixed_pad_bucket"
        );
        assert_eq!(
            &*open_hybrid_pq_bytes(&kp2, &job_id, &ct1, PqEnvelopeContext::Job).unwrap(),
            msg1
        );
        assert_eq!(
            &*open_hybrid_pq_bytes(&kp2, &job_id, &ct2, PqEnvelopeContext::Job).unwrap(),
            msg2
        );
        assert!(open_hybrid_pq_bytes(&kp2, &job_id, &ct1, PqEnvelopeContext::Wal).is_err());

        let mut bad_ek = kp1.public_key.ml_kem768_public_key.clone();
        bad_ek[0] = 0xff;
        bad_ek[1] = 0x0f;
        assert_eq!(
            validate_mlkem768_public_key(&bad_ek).unwrap_err(),
            "invalid_mlkem_pubkey_modulus"
        );

        let bad_x_pk = HybridPqPublicKey {
            x25519_public_key: [0u8; 32],
            ml_kem768_public_key: kp1.public_key.ml_kem768_public_key.clone(),
        };
        assert_eq!(
            seal_hybrid_pq_bytes(&bad_x_pk, &job_id, msg1, Some(4096), PqEnvelopeContext::Job).unwrap_err(),
            "small_order_x25519_pubkey"
        );
        for low in X25519_SMALL_ORDER_POINTS {
            assert!(is_x25519_small_order(&low));
            let mut hi = low;
            hi[31] |= 0x80;
            assert!(is_x25519_small_order(&hi));
        }

        let mut bad_kem = ct1.clone();
        bad_kem[50] ^= 0x01;
        assert!(open_hybrid_pq_bytes(&kp2, &job_id, &bad_kem, PqEnvelopeContext::Job).is_err());
        let mut bad_x = ct1.clone();
        bad_x[4] ^= 0x80;
        assert!(open_hybrid_pq_bytes(&kp2, &job_id, &bad_x, PqEnvelopeContext::Job).is_err());
        assert!(open_hybrid_pq_bytes(&kp2, &[0xBBu8; 32], &ct1, PqEnvelopeContext::Job).is_err());
    }

    #[test]
    fn test_monero_mainnet_address_strict_checksum_and_torsion_validation() {
        let valid_primary = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        assert_eq!(
            validate_mainnet_monero_address(valid_primary).unwrap(),
            MoneroMainnetAddressKind::Primary
        );
        let valid_sub = make_valid_mainnet_subaddress(1);
        assert_eq!(
            validate_mainnet_monero_address(&valid_sub).unwrap(),
            MoneroMainnetAddressKind::Subaddress
        );
        let tampered = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3B";
        assert_eq!(
            validate_mainnet_monero_address(tampered).unwrap_err(),
            "monero_bad_checksum"
        );
    }

    #[test]
    fn test_native_sol_fee_splitter_domain_separated_egress_and_rent_floor() {
        let seed = [0x77u8; 32];
        let job_id = [0x11u8; 32];
        let k_in = JobSolIngressKey::derive(&seed, &job_id).unwrap();
        let k_out = JobSolIngressKey::derive_egress(&seed, &job_id).unwrap();
        // Verify domain-separated egress key NEVER collides with ingress(job_id ^ 0xff) (Claude H3 / Neon C1)
        let mut flipped = job_id;
        flipped[0] ^= 0xff;
        let k_flipped_in = JobSolIngressKey::derive(&seed, &flipped).unwrap();
        assert_ne!(k_out.pubkey_bytes, k_in.pubkey_bytes);
        assert_ne!(k_out.pubkey_bytes, k_flipped_in.pubkey_bytes);

        let dep = 10_000_000_000u64;
        let alloc = compute_sol_fee_split(dep).unwrap();
        let expected_fee = ((dep - SOLANA_BASE_TX_FEE_LAMPORTS) as u128 * 25 / 10_000) as u64;
        assert_eq!(alloc.treasury_lamports, expected_fee);
        assert_eq!(alloc.burn_lamports, expected_fee);
        assert_eq!(
            alloc.treasury_lamports + alloc.burn_lamports + alloc.forward_lamports + alloc.tx_fee_lamports,
            dep
        );

        let bh = [0x99u8; 32];
        let forward_dest = "HxfYsyhicKD2tsRa9CwjiXz5MqjNfGLNNSg1fez7LnDG";
        let (tx, tx_alloc) = build_signed_sol_fee_split_tx(&k_in, &bh, dep, forward_dest).unwrap();
        assert_eq!(tx_alloc, alloc);
        assert!(tx.len() > 200);
        assert!(build_signed_sol_fee_split_tx(&k_in, &bh, dep, NEAT_TREASURY_SOL_ADDR).is_err());
        assert!(build_signed_sol_fee_split_tx(&k_in, &bh, dep, NEAT_BURN_COLLECTOR_SOL_ADDR).is_err());

        let (payout_tx, net_out) = build_signed_sol_clean_payout_tx(&k_out, &bh, dep, forward_dest).unwrap();
        assert_eq!(net_out, dep - SOLANA_BASE_TX_FEE_LAMPORTS);
        assert!(payout_tx.len() > 140);

        assert!(build_signed_sol_origin_refund_tx(&k_in, &bh, SOLANA_RENT_EXEMPT_MIN_LAMPORTS, forward_dest).is_err());
        let (_, ref_amt) = build_signed_sol_origin_refund_tx(&k_in, &bh, dep, forward_dest).unwrap();
        assert_eq!(ref_amt, dep - SOLANA_BASE_TX_FEE_LAMPORTS);
    }

    #[test]
    fn test_pre_lock_wal_pq_checkpoint_strict_consensus_and_mode_b_invariants() {
        let user_kp = HybridPqKeypair::from_kms_seed(&[0x55u8; 32]).unwrap();
        let job_id = [0x33u8; 32];
        let valid_xmr = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

        let job = XmrJobPayload {
            job_id: format!("0x{}", hex::encode(job_id)),
            mode: XmrRouteMode::SolXmrSol,
            quantum_shielded_railgun: true,
            dest_xmr_address: Some(valid_xmr.to_string()),
            dest_solana_wallet: Some("HxfYsyhicKD2tsRa9CwjiXz5MqjNfGLNNSg1fez7LnDG".to_string()),
            user_recovery_x25519_pub_hex: format!("0x{}", hex::encode(user_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pub_hex: format!("0x{}", hex::encode(&user_kp.public_key.ml_kem768_public_key)),
            preferred_bridge_coin: "LTC".to_string(),
            target_dwell_unix: 1_800_003_600,
            min_xmr_out_piconero: 0,
            quote_expires_unix: 0,
        };
        let parsed_pk = validate_xmr_job_payload(&job_id, &job).unwrap();
        assert_eq!(parsed_pk, user_kp.public_key);

        // XmrToSol rejected fail-closed until dedicated XMR-ingress FSM ships (Claude H6 / Neon C5)
        let mut x2s = job.clone();
        x2s.mode = XmrRouteMode::XmrToSol;
        assert_eq!(validate_xmr_job_payload(&job_id, &x2s).unwrap_err(), "xmr_to_sol_not_yet_enabled");

        let mut wal = PreLockWalTranscript {
            job_id: job.job_id.clone(),
            lease_epoch: 1,
            bridge_coin: "LTC".to_string(),
            basicswap_bid_id: "bid-001".to_string(),
            lock_a_txid_hex: "aa".repeat(32),
            lock_a_vout: 0,
            lock_a_timelock_secs: 3_600,
            lock_a_script_hex: "51".repeat(20),
            cosigned_lock_a_refund_tx_hex: "02".repeat(80),
            taker_refund_privkey_hex: "11".repeat(32),
            taker_xmr_spend_privkey_hex: "22".repeat(32),
            taker_xmr_view_privkey_hex: "33".repeat(32),
            counterparty_xmr_pub_hex: "ab".repeat(32),
            adaptor_sig_hex: "cd".repeat(196),
            dleq_proof_hex: "ef".repeat(32),
            lock_a_refund_tx_script_hex: "51".repeat(24),
            lock_a_refund_spend_tx_hex: "02".repeat(90),
            lock_a_refund_value_atomic: 95_000_000,
            counterparty_chain_a_pub_hex: "02".to_string() + &"77".repeat(32),
            shared_xmr_view_privkey_hex: "44".repeat(32),
            lock_spend_adaptor_sig_hex: "bc".repeat(196),
            lock_a_timelock_2_secs: 4 * 3_600,
            b_lock_tx_id_hex: "bb".repeat(32),
            xmr_restore_height: 3_838_980,
            lock_a_value_atomic: 95_000_000,
            expected_xmr_piconero: 50_000_000_000,
            taker_xmr_spend_privkey_le_hex: "22".repeat(32),
            shared_xmr_view_privkey_le_hex: "44".repeat(32),
            scalar_format: "ed25519_monero_le_v1".to_string(),
        };
        assert_eq!(
            build_verified_pre_lock_wal_checkpoint(&job_id, 1, "LTC", &parsed_pk, &wal).unwrap_err(),
            "wal_timelock_below_4h"
        );
        wal.lock_a_timelock_secs = 80 * 3_600;
        assert_eq!(
            build_verified_pre_lock_wal_checkpoint(&job_id, 1, "LTC", &parsed_pk, &wal).unwrap_err(),
            "wal_timelock_exceeds_72h"
        );
        wal.lock_a_timelock_secs = 86_400;
        wal.lock_a_timelock_2_secs = 13 * 3_600;
        assert_eq!(
            build_verified_pre_lock_wal_checkpoint(&job_id, 1, "LTC", &parsed_pk, &wal).unwrap_err(),
            "wal_timelock_2_exceeds_12h"
        );
        wal.lock_a_timelock_2_secs = 4 * 3_600;
        let (state_hash, pq_ct) =
            build_verified_pre_lock_wal_checkpoint(&job_id, 1, "LTC", &parsed_pk, &wal).unwrap();
        let opened = open_hybrid_pq_bytes(&user_kp, &job_id, &pq_ct, PqEnvelopeContext::Wal).unwrap();
        let recovered: PreLockWalTranscript = serde_json::from_slice(&opened).unwrap();
        assert_eq!(recovered.taker_xmr_spend_privkey_hex, "22".repeat(32));

        // 0x-prefixed ETH txids + case-insensitive source deduplication (Neon H7)
        let want_script = "0020".to_string() + &"cc".repeat(32);
        let mk = |src: &str, tx: &str| ChainLockObservation {
            source_id: src.to_string(),
            txid: tx.to_string(),
            vout: 0,
            script_pubkey_hex: want_script.clone(),
            confirmed_height: 100,
            confirmations: 10,
            locked_atomic_units: 50_000_000_000,
        };
        let eth_tx = format!("0x{}", "aa".repeat(32));
        let g1 = mk("Eth-Rpc-1", &eth_tx);
        let g2 = mk("eth-rpc-2", &eth_tx);
        let g3 = mk("eth-rpc-3", &format!("0x{}", "bb".repeat(32)));
        assert_eq!(
            verify_multi_source_lock_consensus(&[Some(g1.clone()), Some(g2), Some(g3.clone())], &want_script, 10, 50_000_000_000).unwrap().txid,
            "aa".repeat(32)
        );
        // Case-insensitive duplicate source MUST reject!
        let dup_src = mk("eth-rpc-1", &eth_tx);
        assert!(verify_multi_source_lock_consensus(&[Some(g1), Some(dup_src), Some(g3)], &want_script, 10, 50_000_000_000).is_err());

        let (q, rem) = quantize_mode_b_xmr_exit(237_500_000_000).unwrap();
        assert_eq!(q, 200_000_000_000);
        assert_eq!(rem, 37_500_000_000);
        assert!(!check_mode_b_anonymity_gate(7));
        assert!(check_mode_b_anonymity_gate(8));

        let replica_id = [0x99u8; 32];
        assert_eq!(encode_set_enclave_config(&[1u8; 32], &[2u8; 32]).len(), 68);
        assert_eq!(encode_claim_lease(&job_id, 0, 600, &replica_id).len(), 132);
        assert_eq!(encode_get_pending_jobs(&[2u8; 32], 0, 50).len(), 100);
        assert!(encode_submit_job(&job_id, &pq_ct).len() > pq_ct.len());
        assert!(encode_checkpoint_transcript(&job_id, 1, &state_hash, &pq_ct, &replica_id).len() > pq_ct.len());
        assert_eq!(encode_batch_finalize(&[(job_id, 1, 2)]).len(), 4 + 96 + 64 * 3);
    }

    #[test]
    fn test_xmr_phantom_churn_hygiene_strict_wallet2_extra_and_gateway_isolation() {
        assert!(!is_output_unlocked(100, 0, false, 109, 1_800_000_000));
        assert!(is_output_unlocked(100, 0, false, 110, 1_800_000_000));
        assert!(!is_output_unlocked(100, 0, true, 159, 1_800_000_000));
        assert!(is_output_unlocked(100, 0, true, 160, 1_800_000_000));

        let good_extra = make_valid_wallet2_tx_extra(1);
        let good_decoys_a = vec![10, 22, 41, 77, 105, 199, 312, 405, 588, 701, 888, 999, 1203, 1501, 1987];
        let good_decoys_b = vec![11, 29, 55, 88, 130, 211, 344, 490, 612, 745, 902, 1055, 1310, 1620, 1999];
        let base_tx = MoneroTxHygieneInput {
            raw_tx_bytes: vec![0x42u8; 256],
            input_decoy_sets: vec![good_decoys_a.clone(), good_decoys_b],
            real_input_global_indices: vec![9001, 9002],
            total_usable_outputs: 50_000,
            output_count: 2,
            unlock_time: 0,
            tx_extra: good_extra.clone(),
            single_page_ohttp_parity_16_of_16: true,
        };
        assert!(verify_monero_tx_hygiene(&base_tx).is_ok());

        // Missing mandatory wallet2 dummy encrypted PID -> MUST reject (Claude M1 / Neon H4)
        let mut no_pid = base_tx.clone();
        no_pid.tx_extra = good_extra[..33].to_vec();
        assert_eq!(verify_monero_tx_hygiene(&no_pid).unwrap_err(), "tx_extra_missing_required_wallet2_fields");

        // Non-canonical varint (0x89 0x00) -> MUST reject
        let mut bad_varint = base_tx.clone();
        bad_varint.tx_extra = good_extra[..33].to_vec();
        bad_varint.tx_extra.extend_from_slice(&[0x02, 0x89, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(verify_monero_tx_hygiene(&bad_varint).unwrap_err(), "tx_extra_non_canonical_varint");

        // Duplicate 0x01 -> MUST reject
        let mut dup_pk = base_tx.clone();
        dup_pk.tx_extra.extend_from_slice(&good_extra[..33]);
        assert_eq!(verify_monero_tx_hygiene(&dup_pk).unwrap_err(), "tx_extra_non_canonical_order_or_duplicate");

        // Real input colliding inside its own decoy set -> MUST reject (Neon H4)
        let mut real_in_decoys = base_tx.clone();
        real_in_decoys.real_input_global_indices = vec![10, 9002];
        assert_eq!(verify_monero_tx_hygiene(&real_in_decoys).unwrap_err(), "duplicate_decoy_indices");

        // Constant stride & >= 50% overlap -> MUST reject
        let mut bad_stride = base_tx.clone();
        bad_stride.input_decoy_sets = vec![(1..=15).map(|i| i * 10).collect()];
        bad_stride.real_input_global_indices = vec![9001];
        assert_eq!(verify_monero_tx_hygiene(&bad_stride).unwrap_err(), "constant_arithmetic_decoy_stride");

        let mut bad_overlap = base_tx.clone();
        bad_overlap.input_decoy_sets = vec![good_decoys_a.clone(), good_decoys_a];
        assert_eq!(verify_monero_tx_hygiene(&bad_overlap).unwrap_err(), "excessive_cross_input_decoy_overlap");

        // Full is_output_unlocked enforced in plan_churn_hop_schedule (blocks coinbase < 60 confs!)
        assert!(plan_churn_hop_schedule(100, 0, true, 120, 1_800_000_000).is_err());
        let fresh = plan_churn_hop_schedule(100, 0, false, 110, 1_800_000_000).unwrap();
        assert!(!fresh.mature_lane);
        assert!((15_000..=90_000).contains(&fresh.broadcast_jitter_ms));
        assert!((MIN_CHURN_COOLDOWN_BLOCKS..=MAX_CHURN_COOLDOWN_BLOCKS).contains(&fresh.cooldown_blocks));

        // StalePending requires BOTH 14-day retention AND mempool_and_chain_absent proof (Neon M2)
        let stale = PendingSpendState::StalePending { broadcast_unix: 1_000 };
        assert!(!stale.can_auto_release(1_000 + STALE_PENDING_MEMPOOL_SECS, false));
        assert!(stale.can_auto_release(1_000 + STALE_PENDING_MEMPOOL_SECS, true));

        // Subaddress guard validates real mainnet subaddress & forbids reuse / cross-job merge
        let mut iso = JobMoneroIsolationGuard::default();
        assert!(iso.commit_used_subaddress("not-a-real-subaddr").is_err());
        let sub1 = make_valid_mainnet_subaddress(7);
        assert!(iso.commit_used_subaddress(&sub1).is_ok());
        assert_eq!(iso.ensure_subaddress_unused(&sub1).unwrap_err(), "subaddress_reuse_forbidden");
        assert!(iso.bind_output_to_job([1u8; 32], 42).is_ok());
        assert_eq!(iso.bind_output_to_job([2u8; 32], 42).unwrap_err(), "cross_job_output_merge_forbidden");

        // Distinct HTTPS hostnames required (rejects loopback & userinfo SSRF & duplicate host paths!)
        assert!(MultiGatewayBroadcastRotator::new(vec![
            "http://127.0.0.1:@evil.com".into(),
            "https://gw2.example".into(),
            "https://gw3.example".into(),
            "https://gw4.example".into(),
        ]).is_err());
        assert!(MultiGatewayBroadcastRotator::new(vec![
            "https://same.example/1".into(),
            "https://same.example/2".into(),
            "https://same.example/3".into(),
            "https://same.example/4".into(),
        ]).is_err());
        let mut rot = MultiGatewayBroadcastRotator::new(vec![
            "https://gw1.example".into(),
            "https://gw2.example".into(),
            "https://gw3.example".into(),
            "https://gw4.example".into(),
        ]).unwrap();
        let mut prev = String::new();
        for _ in 0..40 {
            let cur = rot.next_gateway_for_job([0x11u8; 32]).to_string();
            assert_ne!(cur, prev);
            prev = cur;
        }
    }

    #[test]
    fn test_worker_fsm_persisted_cursor_cooldowns_dwell_after_churn_and_coarse_finalize() {
        let events: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));

        struct MockSapphire {
            events: Rc<RefCell<Vec<String>>>,
            fail_first_batch: bool,
        }
        impl SapphireQueueDriver for MockSapphire {
            fn claim_lease(&mut self, _id: &[u8; 32], exp: u64, _dur: u64) -> Result<u64, &'static str> {
                self.events.borrow_mut().push("claim_lease".into());
                Ok(exp + 1)
            }
            fn renew_lease(&mut self, _id: &[u8; 32], _ep: u64, _dur: u64) -> Result<(), &'static str> {
                self.events.borrow_mut().push("renew_lease".into());
                Ok(())
            }
            fn checkpoint_transcript(&mut self, _id: &[u8; 32], _ep: u64, _h: &[u8; 32], _ct: &[u8]) -> Result<(), &'static str> {
                self.events.borrow_mut().push("checkpoint_wal".into());
                Ok(())
            }
            fn batch_finalize(&mut self, items: &[([u8; 32], u64, u8)]) -> Result<(), &'static str> {
                if self.fail_first_batch && items.len() > 1 {
                    self.fail_first_batch = false;
                    return Err("StaleLeaseEpoch");
                }
                self.events.borrow_mut().push(format!("batch_finalize:{}", items.len()));
                Ok(())
            }
            fn get_job_status(&mut self, _id: &[u8; 32]) -> Result<u8, &'static str> {
                Ok(1)
            }
        }

        struct MockSol {
            events: Rc<RefCell<Vec<String>>>,
            verdict: OriginScreenVerdict,
            deposit_lamports: u64,
            egress_balance: u64,
        }
        impl SolanaExecutionDriver for MockSol {
            fn inspect_deposit(&mut self, _addr: &str) -> Result<Option<SolDepositInfo>, &'static str> {
                Ok(Some(SolDepositInfo {
                    deposit_lamports: self.deposit_lamports,
                    origin_solana_addr: "HxfYsyhicKD2tsRa9CwjiXz5MqjNfGLNNSg1fez7LnDG".into(),
                }))
            }
            fn observed_balance(&mut self, _addr: &str) -> Result<u64, &'static str> {
                Ok(if self.egress_balance > 0 {
                    self.egress_balance
                } else {
                    self.deposit_lamports
                })
            }
            fn latest_blockhash(&mut self) -> Result<[u8; 32], &'static str> {
                Ok([0x12u8; 32])
            }
            fn screen_origin(&mut self, _addr: &str) -> Result<OriginScreenVerdict, &'static str> {
                self.events.borrow_mut().push("screen_origin".into());
                Ok(self.verdict)
            }
            fn request_leg1_deposit_address(&mut self, _coin: &str, _pq: bool, _amt: u64) -> Result<String, &'static str> {
                Ok("3k4Ps8BCTsaLVEJYcVxoZbchi7x1DUQQtR9RnCeP2QJN".into())
            }
            fn broadcast_signed_tx(&mut self, _raw: &[u8]) -> Result<String, &'static str> {
                self.events.borrow_mut().push("sol_broadcast".into());
                Ok("5MockSolSig".into())
            }
        }

        struct MockBs {
            events: Rc<RefCell<Vec<String>>>,
            job_id_hex: String,
            chain_height: u64,
            lock_ready: bool,
        }
        impl MockBs {
            fn sample_hygiene(&self, real_idx: u64, seed: u8) -> MoneroTxHygieneInput {
                MoneroTxHygieneInput {
                    raw_tx_bytes: vec![seed; 256],
                    input_decoy_sets: vec![vec![10, 22, 41, 77, 105, 199, 312, 405, 588, 701, 888, 999, 1203, 1501, 1987]],
                    real_input_global_indices: vec![real_idx],
                    total_usable_outputs: 50_000,
                    output_count: 2,
                    unlock_time: 0,
                    tx_extra: make_valid_wallet2_tx_extra(seed),
                    single_page_ohttp_parity_16_of_16: true,
                }
            }
        }
        impl BasicSwapExecutionDriver for MockBs {
            fn monero_chain_tip(&mut self) -> Result<MoneroChainTip, &'static str> {
                Ok(MoneroChainTip { blockchain_height: self.chain_height, median_timestamp: 1_800_000_000 })
            }
            fn derive_enclave_job_subaddress(&mut self, _job_id: &[u8; 32]) -> Result<String, &'static str> {
                Ok(make_valid_mainnet_subaddress(3))
            }
            fn prepare_pre_lock_a(&mut self, _id: &[u8; 32], ep: u64, coin: &str) -> Result<(PreLockWalTranscript, String, u128), &'static str> {
                let script = "0020".to_string() + &"cc".repeat(32);
                Ok((
                    PreLockWalTranscript {
                        job_id: self.job_id_hex.clone(),
                        lease_epoch: ep,
                        bridge_coin: coin.into(),
                        basicswap_bid_id: "bid-99".into(),
                        lock_a_txid_hex: "aa".repeat(32),
                        lock_a_vout: 0,
                        lock_a_timelock_secs: 86_400,
                        lock_a_script_hex: script.clone(),
                        cosigned_lock_a_refund_tx_hex: "02".repeat(80),
                        taker_refund_privkey_hex: "11".repeat(32),
                        taker_xmr_spend_privkey_hex: "22".repeat(32),
                        taker_xmr_view_privkey_hex: "33".repeat(32),
                        counterparty_xmr_pub_hex: "ab".repeat(32),
                        adaptor_sig_hex: "cd".repeat(196),
                        dleq_proof_hex: "ef".repeat(32),
                        lock_a_refund_tx_script_hex: String::new(),
                        lock_a_refund_spend_tx_hex: String::new(),
                        lock_a_refund_value_atomic: 0,
                        counterparty_chain_a_pub_hex: String::new(),
                        shared_xmr_view_privkey_hex: "44".repeat(32),
                        lock_spend_adaptor_sig_hex: String::new(),
                        lock_a_timelock_2_secs: 0,
                        b_lock_tx_id_hex: String::new(),
                        xmr_restore_height: 0,
                        lock_a_value_atomic: 0,
                        expected_xmr_piconero: 50_000_000_000,
                        taker_xmr_spend_privkey_le_hex: String::new(),
                        shared_xmr_view_privkey_le_hex: String::new(),
                        scalar_format: String::new(),
                    },
                    script,
                    50_000_000_000,
                ))
            }
            fn broadcast_lock_tx_a(&mut self, _bid: &str) -> Result<String, &'static str> {
                self.events.borrow_mut().push("broadcast_lock_a".into());
                Ok("aa".repeat(32))
            }
            fn observe_counterparty_lock(&mut self, _bid: &str) -> Result<Vec<Option<ChainLockObservation>>, &'static str> {
                if !self.lock_ready {
                    return Ok(vec![None, None, None]);
                }
                let s = "0020".to_string() + &"cc".repeat(32);
                let mk = |src: &str| Some(ChainLockObservation {
                    source_id: src.into(),
                    txid: format!("0x{}", "bb".repeat(32)),
                    vout: 0,
                    script_pubkey_hex: s.clone(),
                    confirmed_height: 500,
                    confirmations: 10,
                    locked_atomic_units: 120_000_000_000,
                });
                Ok(vec![mk("src1"), mk("src2"), mk("src3")])
            }
            fn complete_atomic_swap(&mut self, _bid: &str, dest: &str) -> Result<TrackedMoneroOutput, &'static str> {
                assert!(dest.starts_with('8'), "Mode B MUST redeem to enclave subaddress, NOT user primary!");
                self.events.borrow_mut().push("redeem_to_enclave_subaddr".into());
                Ok(TrackedMoneroOutput {
                    global_rct_idx: 9001,
                    balance_piconero: 185_000_000_000,
                    block_height: 1000,
                    unlock_time: 0,
                    is_coinbase: false,
                })
            }
            fn prepare_mode_b_churn_tx(&mut self, _id: &[u8; 32], hop: u8, input: &TrackedMoneroOutput) -> Result<(String, MoneroTxHygieneInput, TrackedMoneroOutput), &'static str> {
                let sub = make_valid_mainnet_subaddress(20 + hop);
                let post_fee = TrackedMoneroOutput {
                    global_rct_idx: input.global_rct_idx + 100,
                    balance_piconero: input.balance_piconero - 200_000_000, // realistic miner fee deducted!
                    block_height: self.chain_height,
                    unlock_time: 0,
                    is_coinbase: false,
                };
                Ok((sub, self.sample_hygiene(input.global_rct_idx, 30 + hop), post_fee))
            }
            fn broadcast_monero_tx_via_gateway(&mut self, _gw: &str, _raw: &[u8], _d: VerifiedMoneroTxDigest, _jit: u64) -> Result<String, &'static str> {
                self.events.borrow_mut().push("xmr_tx_broadcast".into());
                Ok("xmr_tx_ok".into())
            }
            fn prepare_mode_b_exit_swap(&mut self, _id: &[u8; 32], ep: u64, exit_coin: &str, _q: u128, _egress: &str, input: &TrackedMoneroOutput) -> Result<(PreLockWalTranscript, MoneroTxHygieneInput, u64, Option<TrackedMoneroOutput>), &'static str> {
                assert_eq!(exit_coin, "ETH", "Mode B MUST pick disjoint exit bridge coin (LTC -> ETH)!");
                let wal = PreLockWalTranscript {
                    job_id: self.job_id_hex.clone(),
                    lease_epoch: ep,
                    bridge_coin: exit_coin.into(),
                    basicswap_bid_id: "exit-bid-1".into(),
                    lock_a_txid_hex: "dd".repeat(32),
                    lock_a_vout: 0,
                    lock_a_timelock_secs: 86_400,
                    lock_a_script_hex: "51".repeat(20),
                    cosigned_lock_a_refund_tx_hex: "02".repeat(80),
                    taker_refund_privkey_hex: "11".repeat(32),
                    taker_xmr_spend_privkey_hex: "22".repeat(32),
                    taker_xmr_view_privkey_hex: "33".repeat(32),
                    counterparty_xmr_pub_hex: "ab".repeat(32),
                    adaptor_sig_hex: "cd".repeat(196),
                    dleq_proof_hex: "ef".repeat(32),
                    lock_a_refund_tx_script_hex: String::new(),
                    lock_a_refund_spend_tx_hex: String::new(),
                    lock_a_refund_value_atomic: 0,
                    counterparty_chain_a_pub_hex: String::new(),
                    shared_xmr_view_privkey_hex: "44".repeat(32),
                    lock_spend_adaptor_sig_hex: String::new(),
                    lock_a_timelock_2_secs: 0,
                    b_lock_tx_id_hex: String::new(),
                    xmr_restore_height: 0,
                    lock_a_value_atomic: 0,
                    expected_xmr_piconero: 0,
                    taker_xmr_spend_privkey_le_hex: String::new(),
                    shared_xmr_view_privkey_le_hex: String::new(),
                    scalar_format: String::new(),
                };
                let res_out = TrackedMoneroOutput {
                    global_rct_idx: 9999,
                    balance_piconero: 34_400_000_000,
                    block_height: self.chain_height,
                    unlock_time: 0,
                    is_coinbase: false,
                };
                Ok((wal, self.sample_hygiene(input.global_rct_idx, 77), 4_900_000_000, Some(res_out)))
            }
            fn broadcast_mode_b_exit_lock(&mut self, _bid: &str, _gw: &str, _raw: &[u8], _d: VerifiedMoneroTxDigest) -> Result<String, &'static str> {
                self.events.borrow_mut().push("broadcast_exit_lock".into());
                Ok("dd".repeat(32))
            }
            fn prepare_residual_sweep_tx(&mut self, _id: &[u8; 32], res: &TrackedMoneroOutput, _dest: &str) -> Result<MoneroTxHygieneInput, &'static str> {
                self.events.borrow_mut().push("prepare_residual_sweep".into());
                Ok(self.sample_hygiene(res.global_rct_idx, 88))
            }
        }

        let enc_kp = HybridPqKeypair::from_kms_seed(&[0x19u8; 32]).unwrap();
        let user_kp = HybridPqKeypair::from_kms_seed(&[0x29u8; 32]).unwrap();
        let sol_seed = [0x39u8; 32];
        let job_id = [0x49u8; 32];
        let job_id_hex = format!("0x{}", hex::encode(job_id));
        let valid_xmr = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

        let job = XmrJobPayload {
            job_id: job_id_hex.clone(),
            mode: XmrRouteMode::SolXmrSol,
            quantum_shielded_railgun: true,
            dest_xmr_address: Some(valid_xmr.into()),
            dest_solana_wallet: Some("HxfYsyhicKD2tsRa9CwjiXz5MqjNfGLNNSg1fez7LnDG".into()),
            user_recovery_x25519_pub_hex: format!("0x{}", hex::encode(user_kp.public_key.x25519_public_key)),
            user_recovery_mlkem768_pub_hex: format!("0x{}", hex::encode(&user_kp.public_key.ml_kem768_public_key)),
            preferred_bridge_coin: "LTC".into(),
            target_dwell_unix: 1, // Ignored by enclave CSPRNG dwell (Claude C4)!
            min_xmr_out_piconero: 0,
            quote_expires_unix: 0,
        };
        let sealed = seal_hybrid_pq_bytes(
            &enc_kp.public_key,
            &job_id,
            &serde_json::to_vec(&job).unwrap(),
            Some(4096),
            PqEnvelopeContext::Job,
        ).unwrap();

        let mut sap = MockSapphire { events: events.clone(), fail_first_batch: true };
        let mut sol = MockSol { events: events.clone(), verdict: OriginScreenVerdict::Clean, deposit_lamports: 5_000_000_000, egress_balance: 4_900_000_000 };
        let mut bs = MockBs { events: events.clone(), job_id_hex: job_id_hex.clone(), chain_height: 1005, lock_ready: false };
        let mut iso = JobMoneroIsolationGuard::default();
        let mut gws = MultiGatewayBroadcastRotator::new(vec![
            "https://gw1.example".into(),
            "https://gw2.example".into(),
            "https://gw3.example".into(),
            "https://gw4.example".into(),
        ]).unwrap();
        let mut finalizer = CoarseFinalizeBatcher::default();

        let mut ctx = WorkerExecContext {
            pq_keypair: &enc_kp,
            enclave_sol_seed: &sol_seed,
            sapphire_now_unix: 1_800_000_100, // Epoch 2,000,000
            mode_b_bucket_k: 3,               // Low k at entry MUST NOT block deposit/entry! (Neon C3)
            lease_duration_secs: 600,
            expected_min_lock_confs: 10,
        };

        // Step 1a: Deposit -> LeaseClaimed (persisted BEFORE any external NEAR/BasicSwap call — CRITICAL-3!)
        let mut cursor = JobStepCursor::AwaitingDeposit;
        let out1a = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out1a { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };
        assert!(matches!(cursor, JobStepCursor::LeaseClaimed { lease_epoch: 1, .. }));

        // Step 1b: LeaseClaimed -> SplitBroadcast (even though k=3 at entry!)
        let out1b = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out1b { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };

        // Step 2: SplitBroadcast -> WalCheckpointed (WAL strictly BEFORE Lock Tx A!)
        let out2 = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out2 { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };

        // Step 3: WalCheckpointed -> LockABroadcast (verifies returned txid == WAL txid!)
        let out3 = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out3 { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };

        // Step 4a: Counterparty lock not yet confirmed -> polls WaitingForCounterpartyLock without replaying/overwriting WAL!
        let out4a = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        assert_eq!(out4a, JobStepOutcome::WaitingForCounterpartyLock);

        // Step 4b: Lock confirmed -> ModeBChurning (enclave subaddr redemption!)
        bs.lock_ready = true;
        let out4b = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out4b { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };

        // Step 5a: Before cooldown height -> MUST yield WaitingForChurnCooldown!
        let out5a = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        assert!(matches!(out5a, JobStepOutcome::WaitingForChurnCooldown { .. }));

        // Step 5b: Advance height past all randomized 2..=3 churn cooldowns
        while let JobStepCursor::ModeBChurning { completed_hops, total_hops, next_hop_min_height, .. } = &cursor {
            if completed_hops == total_hops {
                break;
            }
            bs.chain_height = *next_hop_min_height + 5;
            let o = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
            cursor = match o { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };
        }

        // Step 6a: After churn hops, k=3 MUST hold right before Mode B EXIT!
        bs.chain_height += 200;
        let out6a = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        assert!(matches!(out6a, JobStepOutcome::WaitingForModeBExitGate { current_k: 3, .. }));

        // Step 6b: Once k=8 & enclave dwell elapsed -> ModeBExitWalCheckpointed -> ModeBExitSwapped -> Residual -> Payout!
        ctx.mode_b_bucket_k = 8;
        ctx.sapphire_now_unix += 13 * 3_600;
        let out6b = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out6b { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };
        let out7 = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out7 { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };

        // Residual sweep MUST wait for its own cooldown before broadcasting!
        let out8a = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        assert!(matches!(out8a, JobStepOutcome::WaitingForResidualCooldown { .. }));
        bs.chain_height += 250;
        let out8b = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        cursor = match out8b { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };

        // Step 9: Clean Wallet B payout -> ReadyToFinalize
        let out9 = advance_xmr_job_step(&ctx, job_id, 0, &sealed, &cursor, &mut sap, &mut sol, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        assert!(matches!(out9, JobStepOutcome::ReadyToFinalize { lease_epoch: 1, final_status: XMR_STATUS_COMPLETED, .. }));

        // CoarseFinalizeBatcher MUST NOT flush in the SAME 15-min epoch (fixes Claude H4 / Neon H3)!
        assert_eq!(finalizer.maybe_flush(&mut sap, ctx.sapphire_now_unix).unwrap(), 0);
        assert_eq!(finalizer.pending_len(), 1);
        // Push a second item to also test StaleLeaseEpoch per-item reconciliation (Neon C2)
        finalizer.push([0x99u8; 32], 1, XMR_STATUS_ABORTED_TO_ORIGIN, ctx.sapphire_now_unix);
        assert_eq!(finalizer.maybe_flush(&mut sap, ctx.sapphire_now_unix + crate::sapphire_queue::XMR_FINALIZE_EPOCH_SECS).unwrap(), 2);
        assert_eq!(finalizer.pending_len(), 0);

        // Sub-minimum clean deposit (< 0.01 SOL, >= rent floor): AwaitingDeposit -> LeaseClaimed -> clean refund!
        let mut sol_small = MockSol { events: events.clone(), verdict: OriginScreenVerdict::Clean, deposit_lamports: 5_000_000, egress_balance: 0 };
        let small_id = [0x59u8; 32];
        let mut small_job = job.clone();
        small_job.job_id = format!("0x{}", hex::encode(small_id));
        let small_sealed = seal_hybrid_pq_bytes(&enc_kp.public_key, &small_id, &serde_json::to_vec(&small_job).unwrap(), Some(4096), PqEnvelopeContext::Job).unwrap();
        let res_small_claim = advance_xmr_job_step(&ctx, small_id, 0, &small_sealed, &JobStepCursor::AwaitingDeposit, &mut sap, &mut sol_small, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        let small_cur = match res_small_claim { JobStepOutcome::Progressed { next_cursor } => next_cursor, other => panic!("unexpected {other:?}") };
        let res_small = advance_xmr_job_step(&ctx, small_id, 0, &small_sealed, &small_cur, &mut sap, &mut sol_small, &mut bs, &mut iso, &mut gws, &mut finalizer).unwrap();
        assert!(matches!(res_small, JobStepOutcome::ReadyToFinalize { final_status: XMR_STATUS_ABORTED_TO_ORIGIN, .. }));

        // Enclave Ed25519 deposit-address attestation signature verification (HIGH-1 / H9!)
        let att_sig = enc_kp.sign_ingress_attestation(&job_id, "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d");
        assert!(crate::pq_crypto::verify_ingress_attestation(
            &enc_kp.attest_ed25519_pubkey,
            &job_id,
            "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d",
            &att_sig,
        ));
        assert!(!crate::pq_crypto::verify_ingress_attestation(
            &enc_kp.attest_ed25519_pubkey,
            &job_id,
            "AttackerWallet111111111111111111111111111111",
            &att_sig,
        ));
    }

    #[test]
    fn test_live_driver_abi_decoders_cbor_iso8601_and_sealed_cursor_store() {
        use crate::appd::{
            decode_cbor_bytes, encode_sapphire_simulate_call_cbor, parse_sign_and_submit_response,
        };
        use crate::drivers::{
            format_atomic_to_decimal, format_unix_iso8601, parse_decimal_to_atomic,
            PerJobBridgeRecord, SealedBridgeLedger, SealedCursorStore,
        };
        use crate::sapphire_queue::{
            decode_bool_return, decode_bytes_return, decode_get_job_status,
            decode_get_pending_job_headers, decode_get_pending_jobs,
        };
        use std::collections::HashMap;

        assert_eq!(format_unix_iso8601(1_798_567_200), "2026-12-29T18:00:00Z");
        assert_eq!(parse_decimal_to_atomic("1.234567890123", 12).unwrap(), 1_234_567_890_123);
        assert_eq!(format_atomic_to_decimal(50_000_000_000, 12), "0.050000000000");

        // CBOR SimulateCallQuery + bstr roundtrip
        let cbor = encode_sapphire_simulate_call_cbor([0x42u8; 20], &[0x5d, 0x22, 0x02, 0xe2], 5_000_000);
        assert_eq!(cbor[0], 0xa6);
        let bstr = [0x44u8, 0xde, 0xad, 0xbe, 0xef];
        assert_eq!(decode_cbor_bytes(&bstr).unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);

        // Fail-closed sign-submit empty response & CBOR {"fail": ...} detection (Claude H2 / Neon L-1)
        assert!(parse_sign_and_submit_response("").is_err());
        assert!(parse_sign_and_submit_response(r#"{"data":"0xa1646661696c00"}"#).is_err());
        assert!(parse_sign_and_submit_response(r#"{"data":"0xa167756e6b6e6f776e00"}"#).is_ok());

        // ABI decode bool + 7-word v3.4 getJobStatus
        let mut word_true = vec![0u8; 32];
        word_true[31] = 1;
        assert!(decode_bool_return(&word_true).unwrap());

        fn push_u64(arr: &mut Vec<u8>, v: u64) {
            arr.extend_from_slice(&[0u8; 24]);
            arr.extend_from_slice(&v.to_be_bytes());
        }
        let mut status_raw = Vec::new();
        push_u64(&mut status_raw, 1); // status=PENDING
        status_raw.extend_from_slice(&[0u8; 12]);
        status_raw.extend_from_slice(&[0x22u8; 20]); // leaseHolder
        push_u64(&mut status_raw, 3); // leaseEpoch=3
        push_u64(&mut status_raw, 1_800_001_800); // leaseExpiresAt
        push_u64(&mut status_raw, 1_800_000_000); // createdAt
        push_u64(&mut status_raw, 2); // latestTranscriptEpoch=2
        status_raw.extend_from_slice(&[0xabu8; 32]); // latestStateHash
        let st = decode_get_job_status(&status_raw).unwrap();
        assert_eq!(st.status, 1);
        assert_eq!(st.lease_holder, [0x22u8; 20]);
        assert_eq!(st.lease_epoch, 3);
        assert_eq!(st.lease_expires_at, 1_800_001_800);
        assert_eq!(st.created_at, 1_800_000_000);
        assert_eq!(st.latest_transcript_epoch, 2);
        assert_eq!(st.latest_state_hash, [0xabu8; 32]);

        // ABI decode PendingXmrJobHeader[] (static 224-byte structs, zero OOG at 100+ jobs)
        let mut hdr_raw = Vec::new();
        push_u64(&mut hdr_raw, 32);
        push_u64(&mut hdr_raw, 1);
        hdr_raw.extend_from_slice(&[0x11u8; 32]);
        hdr_raw.extend_from_slice(&[0u8; 12]);
        hdr_raw.extend_from_slice(&[0x22u8; 20]);
        push_u64(&mut hdr_raw, 4);
        push_u64(&mut hdr_raw, 1_800_001_000);
        push_u64(&mut hdr_raw, 1_800_000_000);
        push_u64(&mut hdr_raw, 2);
        hdr_raw.extend_from_slice(&[0x33u8; 32]);
        let hdrs = decode_get_pending_job_headers(&hdr_raw).unwrap();
        assert_eq!(hdrs.len(), 1);
        assert_eq!(hdrs[0].job_id, [0x11u8; 32]);
        assert_eq!(hdrs[0].lease_epoch, 4);
        assert_eq!(hdrs[0].created_at, 1_800_000_000);

        // ABI decode bytes return (`getJobPayload`)
        let mut bytes_raw = Vec::new();
        push_u64(&mut bytes_raw, 32);
        push_u64(&mut bytes_raw, 4);
        bytes_raw.extend_from_slice(&[0x02, 0xca, 0xfe, 0xba]);
        bytes_raw.resize(bytes_raw.len() + 28, 0u8);
        assert_eq!(decode_bytes_return(&bytes_raw).unwrap(), vec![0x02, 0xca, 0xfe, 0xba]);

        // Legacy PendingXmrJob[] decode
        let mut arr = Vec::new();
        push_u64(&mut arr, 32);
        push_u64(&mut arr, 1);
        push_u64(&mut arr, 32);
        arr.extend_from_slice(&[0x11u8; 32]);
        arr.extend_from_slice(&[0u8; 12]);
        arr.extend_from_slice(&[0x22u8; 20]);
        push_u64(&mut arr, 4);
        push_u64(&mut arr, 1_800_000_000);
        arr.extend_from_slice(&[0x33u8; 32]);
        push_u64(&mut arr, 192);
        push_u64(&mut arr, 5);
        arr.extend_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd]);
        arr.resize(arr.len() + 27, 0u8);
        let decoded = decode_get_pending_jobs(&arr).unwrap();
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].encrypted_payload, vec![0x02, 0xaa, 0xbb, 0xcc, 0xdd]);

        // SealedCursorStore & SealedBridgeLedger atomic fsync save/load + wrong-key rejection
        let dir = std::env::temp_dir().join(format!("neat-xmr-cursor-test-{}", std::process::id()));
        let store = SealedCursorStore::new(&dir, [0x77u8; 32]).unwrap();
        let mut map = HashMap::new();
        map.insert(
            [0x44u8; 32],
            JobStepCursor::SplitBroadcast {
                lease_epoch: 1,
                deposit_lamports: 500_000_000,
                deposit_sapphire_unix: 1_798_567_200,
                split_sig: "5sig".to_string(),
                origin_solana_addr: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg".to_string(),
            },
        );
        store.save(&map).unwrap();
        assert_eq!(store.load().unwrap(), map);
        assert!(SealedCursorStore::new(&dir, [0x88u8; 32]).unwrap().load().is_err());

        let ledger = SealedBridgeLedger::open(&dir, [0x55u8; 32]).unwrap();
        let rec = PerJobBridgeRecord {
            bridge_coin: "LTC".to_string(),
            bridge_deposit_addr: "ltc1qtest".to_string(),
            leg1_deposit_addr: "solDep".to_string(),
            leg1_refund_addr: "solRef".to_string(),
            expected_bridge_min_atomic: 100_000_000,
            selected_offer_id: "aabb".to_string(),
            dest_xmr_address: "8test".to_string(),
            bid_id: Some("11".repeat(28)),
            bid_placed_unix: 1_800_000_000,
            reserved_bridge_atomic: 0,
            leg1_quote_expires_unix: 1_800_003_600,
            lock_a_confirmed: false,
            maker_addr_from: "maker1".to_string(),
            failed_makers: Vec::new(),
            bid_attempts: 1,
            origin_solana_addr: "HxfYsyhicKD2tsRa9CwjiXz5MqjNfGLNNSg1fez7LnDG".to_string(),
            split_tx_sig: "5sig".to_string(),
            refund_tx_sig: String::new(),
            credited_bridge_atomic: 100_000_000,
            bid_pending_offer_id: String::new(),
            needs_reverse_refund: false,
            split_broadcast_unix: 1_800_000_000,
            min_xmr_out_piconero: 0,
            reverse_refund_pending_dep: String::new(),
            reverse_refund_txid: String::new(),
            reverse_refund_completed: false,
            reserved_xmr_atomic: 0,
            reserved_exit_ltc_atomic: 0,
            xmr_op_in_flight: false,
            mode_b_pending_offer_id: String::new(),
            mode_b_pending_placed_unix: 0,
            mode_b_churn_subaddr: String::new(),
        };
        ledger.upsert([0x44u8; 32], rec.clone()).unwrap();
        assert!(ledger.has_unlocked_bid_on_coin("LTC", &[0x99u8; 32]));
        assert!(!ledger.has_unlocked_bid_on_coin("LTC", &[0x44u8; 32]));
        assert_eq!(ledger.total_reserved_for_other_jobs("LTC", &[0x99u8; 32]), 100_000_000);
        // Terminal `needs_reverse_refund` releases global coin lock (fixes P0-3!)
        let mut term = rec.clone();
        term.needs_reverse_refund = true;
        ledger.upsert([0x44u8; 32], term).unwrap();
        assert!(!ledger.has_unlocked_bid_on_coin("LTC", &[0x99u8; 32]));
        ledger.upsert([0x44u8; 32], rec.clone()).unwrap();
        ledger.mark_lock_a_confirmed(&[0x44u8; 32]).unwrap();
        assert!(!ledger.has_unlocked_bid_on_coin("LTC", &[0x99u8; 32]));
        assert_eq!(ledger.total_reserved_for_other_jobs("LTC", &[0x99u8; 32]), 0);
        let ledger2 = SealedBridgeLedger::open(&dir, [0x55u8; 32]).unwrap();
        assert!(ledger2.get(&[0x44u8; 32]).unwrap().lock_a_confirmed);
        assert!(SealedBridgeLedger::open(&dir, [0x66u8; 32]).is_err());
        let _ = std::fs::remove_dir_all(&dir);

        // CoarseFinalizeBatcher head-of-line fix + in-place epoch update (fixes P0-6 & P1-3!)
        let mut batcher = CoarseFinalizeBatcher::default();
        batcher.push_with_epoch([0xAAu8; 32], 1, XMR_STATUS_COMPLETED, 100); // newer epoch FIRST
        batcher.push_with_epoch([0xBBu8; 32], 1, XMR_STATUS_COMPLETED, 99);  // older epoch SECOND
        batcher.push_with_epoch([0xBBu8; 32], 2, XMR_STATUS_COMPLETED, 99);  // in-place epoch bump to 2!
        struct RecSap(Vec<([u8; 32], u64, u8)>);
        impl SapphireQueueDriver for RecSap {
            fn claim_lease(&mut self, _: &[u8; 32], e: u64, _: u64) -> Result<u64, &'static str> { Ok(e + 1) }
            fn renew_lease(&mut self, _: &[u8; 32], _: u64, _: u64) -> Result<(), &'static str> { Ok(()) }
            fn checkpoint_transcript(&mut self, _: &[u8; 32], _: u64, _: &[u8; 32], _: &[u8]) -> Result<(), &'static str> { Ok(()) }
            fn batch_finalize(&mut self, items: &[([u8; 32], u64, u8)]) -> Result<(), &'static str> {
                self.0.extend_from_slice(items);
                Ok(())
            }
            fn get_job_status(&mut self, _: &[u8; 32]) -> Result<u8, &'static str> { Ok(1) }
        }
        let mut rs = RecSap(Vec::new());
        // At epoch 100 (90_000s), 0xBB (epoch 99) MUST flush even though 0xAA (epoch 100) is ahead of it!
        assert_eq!(batcher.maybe_flush(&mut rs, 100 * crate::sapphire_queue::XMR_FINALIZE_EPOCH_SECS).unwrap(), 1);
        assert_eq!(rs.0, vec![([0xBBu8; 32], 2, XMR_STATUS_COMPLETED)]);
        assert_eq!(batcher.pending_len(), 1);
    }
}
