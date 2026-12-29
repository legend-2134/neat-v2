//! Neat v3.2 Post-Quantum HNDL-Resistant Native Monero (XMR) TDX Enclave Crate.

pub mod http;
pub mod pq_crypto;
pub mod sapphire_queue;
pub mod sol_splitter;
pub mod wal;

#[cfg(test)]
mod tests {
    use crate::pq_crypto::{
        open_hybrid_pq_bytes, seal_hybrid_pq_bytes, validate_mainnet_monero_address,
        validate_mlkem768_public_key, HybridPqKeypair, HybridPqPublicKey, MoneroMainnetAddressKind,
        PqEnvelopeContext, MLKEM768_CIPHERTEXT_BYTES, PQ_HYBRID_ENVELOPE_VERSION,
    };
    use crate::sapphire_queue::{
        encode_batch_finalize, encode_checkpoint_transcript, encode_claim_lease,
        encode_get_pending_jobs, encode_set_enclave_config, encode_submit_job,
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

    #[test]
    fn test_hybrid_pq_mlkem768_x25519_seal_open_constant_padding_and_validation() {
        let seed = [0x42u8; 32];
        let kp1 = HybridPqKeypair::from_kms_seed(&seed).unwrap();
        let kp2 = HybridPqKeypair::from_kms_seed(&seed).unwrap();
        assert_eq!(kp1.public_key, kp2.public_key);
        assert_eq!(kp1.queue_read_auth_token(), kp2.queue_read_auth_token());
        assert_eq!(kp1.pq_pubkey_commitment(), kp2.pq_pubkey_commitment());

        let job_id = [0xAAu8; 32];
        let msg1 = br#"{"dest":"84zi..."}"#;
        let msg2 = br#"{"dest":"84zi...","extra":"longer payload for constant-size check"}"#;

        let ct1 = seal_hybrid_pq_bytes(&kp1.public_key, &job_id, msg1, Some(4096), PqEnvelopeContext::Job).unwrap();
        let ct2 = seal_hybrid_pq_bytes(&kp1.public_key, &job_id, msg2, Some(4096), PqEnvelopeContext::Job).unwrap();
        assert_eq!(ct1[0], PQ_HYBRID_ENVELOPE_VERSION);
        assert_eq!(ct1.len(), ct2.len());
        assert_eq!(ct1.len(), 1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + 4096 + 16);

        // Fail-closed fixed pad bucket: oversized plaintext MUST error instead of silently leaking size
        assert_eq!(
            seal_hybrid_pq_bytes(&kp1.public_key, &job_id, &[1u8; 100], Some(64), PqEnvelopeContext::Job).unwrap_err(),
            "plaintext_exceeds_fixed_pad_bucket"
        );

        assert_eq!(open_hybrid_pq_bytes(&kp2, &job_id, &ct1, PqEnvelopeContext::Job).unwrap(), msg1);
        assert_eq!(open_hybrid_pq_bytes(&kp2, &job_id, &ct2, PqEnvelopeContext::Job).unwrap(), msg2);
        // Cross-context replay (Job ciphertext opened as Wal) MUST FAIL (Claude M3)!
        assert!(open_hybrid_pq_bytes(&kp2, &job_id, &ct1, PqEnvelopeContext::Wal).is_err());

        // FIPS 203 §7.2 ML-KEM modulus check rejects coeff >= 3329 (`0xfff` = 4095)
        let mut bad_ek = kp1.public_key.ml_kem768_public_key.clone();
        bad_ek[0] = 0xff;
        bad_ek[1] = 0x0f;
        assert_eq!(
            validate_mlkem768_public_key(&bad_ek).unwrap_err(),
            "invalid_mlkem_pubkey_modulus"
        );

        // Low-order all-zero X25519 pubkey rejected via `was_contributory()`
        let bad_x_pk = HybridPqPublicKey {
            x25519_public_key: [0u8; 32],
            ml_kem768_public_key: kp1.public_key.ml_kem768_public_key.clone(),
        };
        assert_eq!(
            seal_hybrid_pq_bytes(&bad_x_pk, &job_id, msg1, Some(4096), PqEnvelopeContext::Job).unwrap_err(),
            "non_contributory_x25519_pubkey"
        );

        // Tamper ML-KEM ct / X25519 pub / AAD -> MUST fail
        let mut bad_kem = ct1.clone();
        bad_kem[50] ^= 0x01;
        assert!(open_hybrid_pq_bytes(&kp2, &job_id, &bad_kem, PqEnvelopeContext::Job).is_err());

        let mut bad_x = ct1.clone();
        bad_x[4] ^= 0x80;
        assert!(open_hybrid_pq_bytes(&kp2, &job_id, &bad_x, PqEnvelopeContext::Job).is_err());

        let bad_job = [0xBBu8; 32];
        assert!(open_hybrid_pq_bytes(&kp2, &bad_job, &ct1, PqEnvelopeContext::Job).is_err());
    }

    #[test]
    fn test_monero_mainnet_address_strict_checksum_validation() {
        let valid_primary = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        assert_eq!(
            validate_mainnet_monero_address(valid_primary).unwrap(),
            MoneroMainnetAddressKind::Primary
        );
        let tampered = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3B";
        assert_eq!(
            validate_mainnet_monero_address(tampered).unwrap_err(),
            "monero_bad_checksum"
        );
    }

    #[test]
    fn test_native_sol_fee_splitter_rent_floor_and_clean_wallet_b_payout() {
        let seed = [0x77u8; 32];
        let job_id = [0x11u8; 32];
        let k1 = JobSolIngressKey::derive(&seed, &job_id).unwrap();
        let dep = 10_000_000_000u64;
        let alloc = compute_sol_fee_split(dep).unwrap();
        assert_eq!(alloc.treasury_lamports, 15_000_000);
        assert_eq!(alloc.burn_lamports, 15_000_000);
        assert_eq!(
            alloc.treasury_lamports + alloc.burn_lamports + alloc.forward_lamports + alloc.tx_fee_lamports,
            dep
        );

        let bh = [0x99u8; 32];
        let forward_dest = "HxfYsyhicKD2tsRa9CwjiXz5MqjNfGLNNSg1fez7LnDG";
        let (tx, tx_alloc) = build_signed_sol_fee_split_tx(&k1, &bh, dep, forward_dest).unwrap();
        assert_eq!(tx_alloc, alloc);
        assert!(tx.len() > 200);
        assert!(build_signed_sol_fee_split_tx(&k1, &bh, dep, NEAT_TREASURY_SOL_ADDR).is_err());
        assert!(build_signed_sol_fee_split_tx(&k1, &bh, dep, NEAT_BURN_COLLECTOR_SOL_ADDR).is_err());

        // Clean single-output Wallet B payout (zero static fee-sink tags!)
        let (payout_tx, net_out) =
            build_signed_sol_clean_payout_tx(&k1, &bh, dep, forward_dest).unwrap();
        assert_eq!(net_out, dep - SOLANA_BASE_TX_FEE_LAMPORTS);
        assert!(payout_tx.len() > 140);

        // Sub-rent refund rejected fail-closed; rent-exempt refund succeeds
        assert!(build_signed_sol_origin_refund_tx(&k1, &bh, SOLANA_RENT_EXEMPT_MIN_LAMPORTS, forward_dest).is_err());
        let (_, ref_amt) = build_signed_sol_origin_refund_tx(&k1, &bh, dep, forward_dest).unwrap();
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
        };
        let parsed_pk = validate_xmr_job_payload(&job_id, &job).unwrap();
        assert_eq!(parsed_pk, user_kp.public_key);

        // Mode B without residual XMR address MUST reject (prevents stranding!)
        let mut stranded_job = job.clone();
        stranded_job.dest_xmr_address = None;
        assert_eq!(
            validate_xmr_job_payload(&job_id, &stranded_job).unwrap_err(),
            "missing_mode_b_residual_xmr_address"
        );

        let mut wal = PreLockWalTranscript {
            job_id: job.job_id.clone(),
            lease_epoch: 1,
            bridge_coin: "LTC".to_string(),
            basicswap_bid_id: "bid-001".to_string(),
            lock_a_txid_hex: "aa".repeat(32),
            lock_a_vout: 0,
            lock_a_timelock_secs: 43_200,
            lock_a_script_hex: "51".repeat(20),
            cosigned_lock_a_refund_tx_hex: "02".repeat(80),
            taker_refund_privkey_hex: "11".repeat(32),
            taker_xmr_spend_privkey_hex: "22".repeat(32),
            taker_xmr_view_privkey_hex: "33".repeat(32),
            counterparty_xmr_pub_hex: "ab".repeat(32),
            adaptor_sig_hex: "cd".repeat(64),
            dleq_proof_hex: "ef".repeat(64),
        };
        assert_eq!(
            build_verified_pre_lock_wal_checkpoint(&job_id, &parsed_pk, &wal).unwrap_err(),
            "wal_timelock_below_24h"
        );

        wal.lock_a_timelock_secs = 86_400;
        let (state_hash, pq_ct) =
            build_verified_pre_lock_wal_checkpoint(&job_id, &parsed_pk, &wal).unwrap();
        let opened = open_hybrid_pq_bytes(&user_kp, &job_id, &pq_ct, PqEnvelopeContext::Wal).unwrap();
        let recovered: PreLockWalTranscript = serde_json::from_slice(&opened).unwrap();
        assert_eq!(recovered.taker_xmr_spend_privkey_hex, "22".repeat(32));

        // Multi-source RPC consensus: script_pubkey mismatch, duplicate source, and minority rejected!
        let want_script = "0020".to_string() + &"cc".repeat(32);
        let mk = |src: &str, tx: &str, script: &str| ChainLockObservation {
            source_id: src.to_string(),
            txid: tx.to_string(),
            vout: 0,
            script_pubkey_hex: script.to_string(),
            confirmed_height: 100,
            confirmations: 10,
            locked_atomic_units: 50_000_000_000,
        };
        let g1 = mk("electrum-1", &"aa".repeat(32), &want_script);
        let g2 = mk("electrum-2", &"aa".repeat(32), &want_script);
        let bad_script = mk("electrum-3", &"aa".repeat(32), &("0020".to_string() + &"dd".repeat(32)));
        assert_eq!(
            verify_multi_source_lock_consensus(&[Some(g1.clone()), Some(bad_script.clone()), Some(g2.clone())], &want_script, 10, 50_000_000_000).unwrap().txid,
            "aa".repeat(32)
        );
        // 2 agreeing out of 5 sources is NOT a strict majority (> N/2) -> MUST reject!
        let r4 = mk("electrum-4", &"bb".repeat(32), &want_script);
        let r5 = mk("electrum-5", &"ee".repeat(32), &want_script);
        assert!(verify_multi_source_lock_consensus(&[Some(g1), Some(g2), Some(bad_script), Some(r4), Some(r5)], &want_script, 10, 50_000_000_000).is_err());

        let (q, rem) = quantize_mode_b_xmr_exit(237_500_000_000).unwrap();
        assert_eq!(q, 200_000_000_000);
        assert_eq!(rem, 37_500_000_000);
        assert!(!check_mode_b_anonymity_gate(7));
        assert!(check_mode_b_anonymity_gate(8));

        assert_eq!(encode_set_enclave_config(&[1u8; 32], &[2u8; 32]).len(), 68);
        assert_eq!(encode_claim_lease(&job_id, 0, 600).len(), 100);
        assert_eq!(encode_get_pending_jobs(&[2u8; 32], 0, 50).len(), 100);
        assert!(encode_submit_job(&job_id, &pq_ct).len() > pq_ct.len());
        assert!(encode_checkpoint_transcript(&job_id, 1, &state_hash, &pq_ct).len() > pq_ct.len());
        assert_eq!(encode_batch_finalize(&[(job_id, 1, 2)]).len(), 4 + 96 + 64 * 3);
    }
}
