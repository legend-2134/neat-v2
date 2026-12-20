//! Multi-replica Oasis ROFL TDX enclave worker:
//! X25519 decrypt (`ZeroizeOnDrop`) -> enclave policy check -> live `V2_PoseidonMerkle` scan ->
//! fail-closed PPOI gate -> `25 bps` Railgun fee + solvency -> on-chain nullifier dedup ->
//! local BabyJubJub EdDSA + `01x02.wasm` + `01x02.zkey` Groth16 prove -> Mode B execution +
//! Sapphire `NeatJobQueue.claimAndComplete` authenticated subcall.

use crate::appd::{EnclaveKeys, RoflAppdClient};
use crate::crypto::{open_job_payload, seal_job_payload, RoflJobPayload};
use crate::logging::AuditLogger;
use crate::policy::{validate_enclave_job_policy, EnclavePolicy};
use crate::queue::{
    encode_claim_and_complete_calldata, is_nullifier_spent_on_chain, PendingQueueJob,
    QUEUE_STATUS_ABORTED_TO_ORIGIN, QUEUE_STATUS_COMPLETED,
};
use crate::witness::{CircomWasmWitnessCalc, Railgun01x02Inputs};
use crate::zkey::{verify_01x02_proof_locally, SnarkjsZKey};
use ark_bn254::Fr as Bn254Fr;
use ark_ff::UniformRand;
use neat_coprover::bjj::{bjj_to_bn254, bn254_mod_l, verify_eddsa_equation, BabyJubFr, BjjPoint};
use neat_coprover::config::{
    parse_bytes32, parse_evm_address, ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ARBITRUM,
    NEAT_V2_MAYAN_REFERRER_HEX, RAILGUN_01X02_VKEY_IPFS, RAILGUN_FEE_BASIS_POINTS,
};
use neat_coprover::merkle::{
    evm_address_to_fr, fetch_live_unshield_fee_bps, BoundParams, CommitmentCiphertext,
    PoseidonMerkleTree, ShieldRecord,
};
use neat_coprover::mpc::{ExitMode, Prepared01x02Task};
use neat_coprover::poseidon::{poseidon2, poseidon3, poseidon5};
use neat_coprover::ppoi::{evaluate_ppoi_gate, PpoiCleanSetSnapshot, PpoiGateDecision};
use neat_coprover::prover::{
    compute_gross_for_net_tranche, verify_railgun_unshield_fee, Groth16ProofJson,
};
use neat_coprover::submitter::{
    call_railgun_verify_on_rpc, encode_neat_exit_router_execute_with_auth,
    encode_transact_calldata, select_private_rpc_url,
};
use neat_coprover::types::{Eip3009Authorization, ExitParams};
use rand_core::OsRng;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Per-replica deterministic stagger interval (`15s` per replica index) to prevent gas collisions.
pub const REPLICA_STAGGER_SECS: u64 = 15;

pub fn replica_stagger_secs(replica_index: u32) -> u64 {
    (replica_index as u64).saturating_mul(REPLICA_STAGGER_SECS)
}

/// Resident in-enclave `01x02` witness calculator + Groth16 proving key.
pub struct RoflProverEngine {
    pub witness_calc: CircomWasmWitnessCalc,
    pub zkey: SnarkjsZKey,
}

impl RoflProverEngine {
    pub fn load(wasm_path: &Path, zkey_path: &Path) -> Result<Self, String> {
        let witness_calc = CircomWasmWitnessCalc::from_file(wasm_path)?;
        let zkey = SnarkjsZKey::from_file(zkey_path)?;
        Ok(Self { witness_calc, zkey })
    }
}

/// Outcome of processing a single sealed job inside TDX RAM.
#[derive(Debug)]
pub enum RoflJobOutcome {
    /// Still before `target_dwell_unix + replica_stagger_secs`.
    NotDueYet,
    /// Deposit not yet in PPOI clean-set, within grace window.
    PendingPpoiGrace,
    /// Another replica already settled this nullifier on-chain.
    AlreadyNullifiedByPeerReplica,
    /// Proof generated, locally verified, ready for Mode B or `unshieldToOrigin` submission.
    Proved(Box<RoflProvedJob>),
}

#[derive(Debug)]
pub struct RoflProvedJob {
    pub exit_mode: ExitMode,
    pub sapphire_final_status: u8,
    pub task: Prepared01x02Task,
    pub proof: Groth16ProofJson,
    pub witness_ms: f64,
    pub prove_ms: f64,
    pub local_verify_ms: f64,
    pub transact_calldata: Vec<u8>,
    pub exit_router_calldata: Option<Vec<u8>>,
    pub sapphire_claim_calldata: Vec<u8>,
    pub private_rpc_url: String,
}

/// Execute one sealed job inside enclave RAM (zero-PII logging strictly enforced).
#[allow(clippy::too_many_arguments)]
pub fn process_sealed_job(
    pending: &PendingQueueJob,
    keys: &EnclaveKeys,
    engine: &RoflProverEngine,
    tree: &PoseidonMerkleTree,
    ppoi: &PpoiCleanSetSnapshot,
    live_unshield_fee_bps: u64,
    min_gas_price: u128,
    evm_rpc_for_nullifier_check: Option<&str>,
    arbitrum_rpc_url: &str,
    ethereum_private_rpc_url: &str,
    policy: EnclavePolicy,
    replica_index: u32,
    now_unix: u64,
    grace_window_secs: u64,
    logger: &AuditLogger,
) -> Result<RoflJobOutcome, String> {
    let job_id_hex = pending.job_id_hex();
    logger.log(&job_id_hex, 0, "decrypt", "start");

    // 1. Decrypt X25519 sealed payload into `ZeroizeOnDrop` struct inside TDX RAM
    let secret_key = keys.x25519_secret();
    let job = open_job_payload(&secret_key, &pending.job_id, &pending.encrypted_payload)
        .inspect_err(|code| {
            logger.log(&job_id_hex, 0, "decrypt", code);
        })?;

    // Ensure inner job_id matches outer queue job_id (prevents ciphertext replay under a new ID)
    let inner_id = parse_bytes32(&job.job_id).map_err(|_| "invalid_inner_job_id")?;
    if inner_id != pending.job_id {
        logger.log(&job_id_hex, job.chain_id, "policy", "job_id_mismatch");
        return Err("job_id_mismatch".to_string());
    }

    // 2. Enforce hard enclave policy bounds
    let chain = validate_enclave_job_policy(&job, policy).map_err(|code| {
        logger.log(&job_id_hex, job.chain_id, "policy", code);
        code.to_string()
    })?;
    logger.log(&job_id_hex, chain.chain_id(), "policy", "ok");

    // 3. Enforce dwell + deterministic multi-replica stagger (`replica_index * 15s`)
    let effective_due = job
        .target_dwell_unix
        .saturating_add(replica_stagger_secs(replica_index));
    if now_unix < effective_due {
        logger.log(&job_id_hex, chain.chain_id(), "dwell", "waiting");
        return Ok(RoflJobOutcome::NotDueYet);
    }

    // 4. Parse note secrets locally in TDX RAM
    let target_npk = Bn254Fr::from_str(&job.npk_dec).map_err(|_| "invalid_npk")?;
    let sk_sub =
        BabyJubFr::from_str(&job.spending_key_scalar_dec).map_err(|_| "invalid_spending_key")?;
    let pub_key = BjjPoint {
        x: Bn254Fr::from_str(&job.public_key_x_dec).map_err(|_| "invalid_pk_x")?,
        y: Bn254Fr::from_str(&job.public_key_y_dec).map_err(|_| "invalid_pk_y")?,
    };
    let nullifying_key =
        Bn254Fr::from_str(&job.nullifying_key_dec).map_err(|_| "invalid_nullifying_key")?;
    let random_in = Bn254Fr::from_str(&job.random_in_dec).map_err(|_| "invalid_random_in")?;
    let random_change =
        Bn254Fr::from_str(&job.random_change_dec).map_err(|_| "invalid_random_change")?;

    // 5. Scan live `V2_PoseidonMerkle` shields in window for matching `npk`
    let shields = tree.shields_in_window(job.scan_window_start, job.scan_window_end);
    let matched = shields
        .iter()
        .find(|s| s.npk == target_npk)
        .ok_or_else(|| {
            logger.log(&job_id_hex, chain.chain_id(), "scan", "shield_not_found");
            "shield_not_found".to_string()
        })?;
    let leaf_index = matched.leaf_index;
    let value_in = matched.value;
    logger.log(&job_id_hex, chain.chain_id(), "scan", "matched");

    // 6. Multi-replica deduplication: compute nullifier & verify NOT already spent on-chain!
    let nullifier = poseidon2(nullifying_key, Bn254Fr::from(leaf_index as u64));
    if let Some(rpc) = evm_rpc_for_nullifier_check {
        if is_nullifier_spent_on_chain(rpc, tree.tree_number, nullifier)? {
            logger.log(
                &job_id_hex,
                chain.chain_id(),
                "dedup",
                "already_nullified_on_chain",
            );
            return Ok(RoflJobOutcome::AlreadyNullifiedByPeerReplica);
        }
    }

    // 7. HARD FAIL-CLOSED COMPLIANCE GATE — Mandatory Railgun PPOI Clean-Set Verification
    let is_flagged = ppoi.flagged_leaf_indices.contains(&leaf_index);
    let is_clean = !is_flagged && ppoi.clean_leaf_indices.contains(&leaf_index);
    let decision = evaluate_ppoi_gate(
        is_clean,
        is_flagged,
        now_unix,
        job.target_dwell_unix,
        grace_window_secs,
    );

    if decision == PpoiGateDecision::PendingWithinGraceWindow {
        logger.log(&job_id_hex, chain.chain_id(), "ppoi_gate", "pending_grace");
        return Ok(RoflJobOutcome::PendingPpoiGrace);
    }

    let token_addr = parse_evm_address(&job.token).map_err(|_| "invalid_token")?;
    let token_fr = evm_address_to_fr(&token_addr);

    let (exit_mode, sapphire_final_status, unshield_recipient, gross_unshield, net_unshield, value_out_0) =
        match decision {
            PpoiGateDecision::CleanProceedExit => {
                logger.log(&job_id_hex, chain.chain_id(), "ppoi_gate", "clean_pass");
                let exit_eoa = parse_evm_address(&job.exit_eoa).map_err(|_| "invalid_exit_eoa")?;
                let gross = compute_gross_for_net_tranche(job.tranche_usdc, live_unshield_fee_bps)
                    .map_err(|_| "fee_math_failed")?;
                verify_railgun_unshield_fee(gross, job.tranche_usdc, live_unshield_fee_bps)
                    .map_err(|_| "fee_verify_failed")?;
                if value_in < gross {
                    logger.log(
                        &job_id_hex,
                        chain.chain_id(),
                        "solvency",
                        "insufficient_value_in",
                    );
                    return Err("insufficient_value_in".to_string());
                }
                (
                    ExitMode::CleanModeB,
                    QUEUE_STATUS_COMPLETED,
                    exit_eoa,
                    gross,
                    job.tranche_usdc,
                    value_in - gross,
                )
            }
            PpoiGateDecision::HardAbortUnshieldToOrigin => {
                logger.log(
                    &job_id_hex,
                    chain.chain_id(),
                    "ppoi_gate",
                    "hard_abort_to_origin",
                );
                let origin_addr = parse_evm_address(&job.unshield_to_origin_addr)
                    .map_err(|_| "invalid_origin_addr")?;
                let fee = (value_in * live_unshield_fee_bps as u128) / 10_000u128;
                (
                    ExitMode::AbortedUnshieldToOrigin,
                    QUEUE_STATUS_ABORTED_TO_ORIGIN,
                    origin_addr,
                    value_in,
                    value_in.saturating_sub(fee),
                    0u128,
                )
            }
            PpoiGateDecision::PendingWithinGraceWindow => unreachable!(),
        };

    // 8. Build `01x02` commitments, Mode B vanilla `BoundParams` (`adaptContract = 0x0`), and BabyJubJub EdDSA signature
    let mpk = poseidon3(pub_key.x, pub_key.y, nullifying_key);
    let npk_out_0 = poseidon2(mpk, random_change);
    let npk_out_1 = evm_address_to_fr(&unshield_recipient);
    let commitment_out_0 = poseidon3(npk_out_0, token_fr, Bn254Fr::from(value_out_0));
    let commitment_out_1 = poseidon3(npk_out_1, token_fr, Bn254Fr::from(gross_unshield));

    let bound_params = BoundParams::mode_b_vanilla(
        chain,
        tree.tree_number,
        min_gas_price,
        CommitmentCiphertext::default(),
    );
    let bound_params_hash = bound_params.hash_bound_params();
    let merkle_root = tree.root;
    let sighash = poseidon5([
        merkle_root,
        bound_params_hash,
        nullifier,
        commitment_out_0,
        commitment_out_1,
    ]);

    let mut rng = OsRng;
    let r_nonce = BabyJubFr::rand(&mut rng);
    let r8 = BjjPoint::base8().mul_bjj_scalar(r_nonce);
    let eddsa_h = poseidon5([r8.x, r8.y, pub_key.x, pub_key.y, sighash]);
    let s_l = r_nonce + bn254_mod_l(eddsa_h) * sk_sub;
    let s_fp = bjj_to_bn254(s_l);
    if !verify_eddsa_equation(pub_key, r8, s_fp, eddsa_h) {
        logger.log(&job_id_hex, chain.chain_id(), "sign", "eddsa_selfcheck_fail");
        return Err("eddsa_selfcheck_fail".to_string());
    }

    let path_elements = tree.merkle_path(leaf_index);
    let circuit_inputs = Railgun01x02Inputs {
        merkle_root,
        bound_params_hash,
        nullifier,
        commitments_out: [commitment_out_0, commitment_out_1],
        token: token_fr,
        public_key: [pub_key.x, pub_key.y],
        signature: [r8.x, r8.y, s_fp],
        random_in,
        value_in: Bn254Fr::from(value_in),
        path_elements,
        leaf_index: Bn254Fr::from(leaf_index as u64),
        nullifying_key,
        npk_out: [npk_out_0, npk_out_1],
        value_out: [Bn254Fr::from(value_out_0), Bn254Fr::from(gross_unshield)],
    };

    // 9. Sub-second local witness (`01x02.wasm`) + parallel Groth16 prove (`01x02.zkey`) + local pairing check
    let t_wit = Instant::now();
    let witness = engine
        .witness_calc
        .calculate_01x02_witness(&circuit_inputs)
        .inspect_err(|_| {
            logger.log(&job_id_hex, chain.chain_id(), "witness", "wasm_error");
        })?;
    let witness_ms = t_wit.elapsed().as_secs_f64() * 1000.0;

    let t_prove = Instant::now();
    let (ark_proof, json_proof) = engine.zkey.prove(&witness).inspect_err(|_| {
        logger.log(&job_id_hex, chain.chain_id(), "prove", "groth16_error");
    })?;
    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

    let t_ver = Instant::now();
    let pub_inputs = [
        merkle_root,
        bound_params_hash,
        nullifier,
        commitment_out_0,
        commitment_out_1,
    ];
    let local_ok = verify_01x02_proof_locally(&ark_proof, &pub_inputs)?;
    let local_verify_ms = t_ver.elapsed().as_secs_f64() * 1000.0;
    if !local_ok {
        logger.log(&job_id_hex, chain.chain_id(), "verify_local", "failed");
        return Err("local_groth16_verification_failed".to_string());
    }
    logger.log(&job_id_hex, chain.chain_id(), "prove", "ok");

    // 10. Assemble vanilla Mode B `transact()`, optional `NeatExitRouter.executeWithAuth()`, and Sapphire `claimAndComplete()`
    let task = Prepared01x02Task {
        exit_mode,
        unshield_recipient,
        token_address: token_addr,
        gross_unshield_usdc: gross_unshield,
        net_unshield_usdc: net_unshield,
        merkle_root,
        bound_params,
        bound_params_hash,
        nullifier,
        commitment_out_0,
        commitment_out_1,
        sighash,
        co_circom_shared_input_json: serde_json::Value::Null,
        mpc_rounds_used: 0,
        mpc_bytes_sent: 0,
        mpc_bytes_recv: 0,
    };

    let transact_calldata = encode_transact_calldata(&json_proof, &task)?;
    let exit_router_calldata = match exit_mode {
        ExitMode::CleanModeB => Some(encode_neat_exit_router_execute_with_auth(
            exit_mode,
            &job.eip3009_auth,
            &job.exit_params,
            &job.exit_intent_sig,
            b"mayan_swift_mode_b_calldata",
        )?),
        ExitMode::AbortedUnshieldToOrigin => {
            // Hard invariant: NeatExitRouter is NEVER constructed for AbortedUnshieldToOrigin
            None
        }
    };
    let sapphire_claim_calldata =
        encode_claim_and_complete_calldata(&pending.job_id, sapphire_final_status);
    let private_rpc_url =
        select_private_rpc_url(chain, arbitrum_rpc_url, ethereum_private_rpc_url).to_string();

    logger.log(&job_id_hex, chain.chain_id(), "ready_submit", "ok");

    Ok(RoflJobOutcome::Proved(Box::new(RoflProvedJob {
        exit_mode,
        sapphire_final_status,
        task,
        proof: json_proof,
        witness_ms,
        prove_ms,
        local_verify_ms,
        transact_calldata,
        exit_router_calldata,
        sapphire_claim_calldata,
        private_rpc_url,
    })))
}

/// Options for `neat-rofl --dry-run-fork`.
#[derive(Debug, Clone)]
pub struct RoflDryRunForkOpts {
    pub fork_rpc_url: Option<String>,
    pub wasm_01x02: PathBuf,
    pub zkey_01x02: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RoflDryRunReport {
    pub live_unshield_fee_bps: u64,
    pub x25519_pubkey_hex: String,
    pub submitter_addr_hex: String,
    pub clean_witness_ms: f64,
    pub clean_prove_ms: f64,
    pub clean_local_verify_ms: f64,
    pub clean_fork_verify: Option<bool>,
    pub clean_fork_tamper_rejected: Option<bool>,
    pub flagged_aborted_to_origin: bool,
    pub flagged_sapphire_status: u8,
    pub flagged_router_forbidden: bool,
    pub flagged_fork_verify: Option<bool>,
    pub zero_pii_log_audit_passed: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

/// Self-contained `--dry-run-fork` E2E verification for `neat-rofl`:
/// Tests `appd` mock key derivation + boot metadata, X25519 seal/decrypt/zeroize,
/// live Arbitrum `V2_PoseidonMerkle` `unshieldFee` (`25 bps`) + `nullifiers` dedup check,
/// BOTH Clean PPOI PASS and Flagged PPOI ABORT-to-origin, sub-second local `01x02.wasm` + `01x02.zkey`
/// Groth16 proving, live `RailgunSmartWallet.verify(Transaction)`, and strict Zero-PII log audit!
pub async fn run_rofl_dry_run_fork(opts: &RoflDryRunForkOpts) -> Result<RoflDryRunReport, String> {
    let logger = AuditLogger::capturing();
    let appd = RoflAppdClient::local_dev_mock("dry-run-fork-v2");
    let keys = appd.derive_enclave_keys().await?;
    let _meta = appd
        .publish_boot_metadata(&keys, RAILGUN_01X02_VKEY_IPFS)
        .await?;

    let engine = RoflProverEngine::load(&opts.wasm_01x02, &opts.zkey_01x02)?;

    let live_fee_bps = match &opts.fork_rpc_url {
        Some(rpc) => fetch_live_unshield_fee_bps(rpc)?,
        None => RAILGUN_FEE_BASIS_POINTS,
    };
    if live_fee_bps != RAILGUN_FEE_BASIS_POINTS {
        return Err(format!("unexpected_unshield_fee_{live_fee_bps}"));
    }

    // Build realistic Railgun V2_PoseidonMerkle tree (tree_number=2) with 64 shields
    let usdc_addr = parse_evm_address(ARBITRUM_NATIVE_USDC_HEX)?;
    let mut tree = PoseidonMerkleTree::new(2);

    let sk_sub_dec =
        "1392105649562617970788959240411803399172666446092558892857087959419121593895";
    let pk_x_dec =
        "17403090114984634995691076088606286689905312870166298587771402004938333701956";
    let pk_y_dec =
        "11686443728124206965533675395218715181279824020209406379329530395240161730269";
    let nullifying_key = Bn254Fr::from(9876543210123456789u64);
    let mpk = poseidon3(
        Bn254Fr::from_str(pk_x_dec).unwrap(),
        Bn254Fr::from_str(pk_y_dec).unwrap(),
        nullifying_key,
    );

    let clean_leaf = 41_327u32;
    let flagged_leaf = 41_328u32;
    let rand_clean = Bn254Fr::from(111_222_333u64);
    let rand_flagged = Bn254Fr::from(777_888_999u64);
    let npk_clean = poseidon2(mpk, rand_clean);
    let npk_flagged = poseidon2(mpk, rand_flagged);

    for idx in 41_300u32..=41_363u32 {
        let (npk, val) = if idx == clean_leaf {
            (npk_clean, 105_000_000u128) // 105.00 USDC
        } else if idx == flagged_leaf {
            (npk_flagged, 50_000_000u128) // 50.00 USDC (flagged)
        } else {
            (Bn254Fr::from(10_000_000u64 + idx as u64), 25_000_000u128)
        };
        tree.insert_shield(ShieldRecord {
            block_number: 535_180_000 + idx as u64,
            tx_hash: format!("0x{:064x}", idx),
            tree_number: 2,
            leaf_index: idx,
            npk,
            token_address: usdc_addr,
            value: val,
            commitment_hash: Bn254Fr::from(0u64),
        });
    }

    let now = now_unix();
    let created_at = now.saturating_sub(4000);
    let target_dwell = created_at + 3600; // Satisfies hard >= created_at + 3600s policy!

    let mut clean_set = HashSet::new();
    for idx in 41_300u32..=41_363u32 {
        if idx != flagged_leaf {
            clean_set.insert(idx);
        }
    }
    let mut flagged_set = HashSet::new();
    flagged_set.insert(flagged_leaf);
    let ppoi = PpoiCleanSetSnapshot {
        chain_id: CHAIN_ID_ARBITRUM,
        tree_number: 2,
        clean_set_root_hex: format!("0x{}", "ee".repeat(32)),
        providers: vec!["Elliptic".to_string(), "Chainalysis".to_string()],
        fetched_at_unix: now,
        clean_leaf_indices: clean_set,
        flagged_leaf_indices: flagged_set,
    };

    let exit_eoa = "0x2222222222222222222222222222222222222222";
    let origin_addr = "0x9999999999999999999999999999999999999999";
    let router = "0x1111111111111111111111111111111111111111";
    let wallet_b = "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";

    let build_sealed = |id_byte: u8, npk: Bn254Fr, rand_in: Bn254Fr, tranche: u128| -> Result<PendingQueueJob, String> {
        let mut job_id = [0u8; 32];
        job_id[0] = id_byte;
        job_id[1] = 0xAA;
        job_id[2] = 0xBB;
        job_id[3] = 0xCC;
        let job_id_hex = format!("0x{}", hex::encode(job_id));
        let payload = RoflJobPayload {
            job_id: job_id_hex,
            chain_id: CHAIN_ID_ARBITRUM,
            token: ARBITRUM_NATIVE_USDC_HEX.to_string(),
            tree_number: 2,
            scan_window_start: 41_300,
            scan_window_end: 41_363,
            created_at_unix: created_at,
            target_dwell_unix: target_dwell,
            exit_jitter_secs: 240,
            tranche_usdc: tranche,
            exit_eoa: exit_eoa.to_string(),
            unshield_to_origin_addr: origin_addr.to_string(),
            spending_key_scalar_dec: sk_sub_dec.to_string(),
            public_key_x_dec: pk_x_dec.to_string(),
            public_key_y_dec: pk_y_dec.to_string(),
            nullifying_key_dec: nullifying_key.to_string(),
            npk_dec: npk.to_string(),
            random_in_dec: rand_in.to_string(),
            random_change_dec: "444555666".to_string(),
            eip3009_auth: Eip3009Authorization {
                from: exit_eoa.to_string(),
                to: router.to_string(),
                value: tranche,
                valid_after: target_dwell,
                valid_before: target_dwell + 7200,
                nonce: format!("0x{}", "ab".repeat(32)),
                v: 27,
                r: format!("0x{}", "11".repeat(32)),
                s: format!("0x{}", "22".repeat(32)),
            },
            exit_intent_sig: format!("0x{}", "33".repeat(65)),
            exit_params: ExitParams {
                wallet_b_solana: wallet_b.to_string(),
                min_out_lamports: 1_000_000_000,
                keeper_tip_usdc: 250_000,
                deadline_unix: target_dwell + 7200,
                mayan_referrer: NEAT_V2_MAYAN_REFERRER_HEX.to_string(),
                exit_router_contract: router.to_string(),
            },
        };
        let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id, &payload)?;
        Ok(PendingQueueJob {
            job_id,
            not_before: target_dwell,
            encrypted_payload: sealed,
        })
    };

    let clean_pending = build_sealed(0x01, npk_clean, rand_clean, 100_000_000)?;
    let flagged_pending = build_sealed(0x02, npk_flagged, rand_flagged, 45_000_000)?;

    let arb_rpc = opts
        .fork_rpc_url
        .as_deref()
        .unwrap_or("https://arb1.arbitrum.io/rpc");

    // 1. Run CLEAN PPOI PASS (strict production EnclavePolicy: 3600s dwell + $5,000 beta cap!)
    let clean_proved = match process_sealed_job(
        &clean_pending,
        &keys,
        &engine,
        &tree,
        &ppoi,
        live_fee_bps,
        100_000_000,
        opts.fork_rpc_url.as_deref(),
        arb_rpc,
        "https://rpc.flashbots.net/fast",
        EnclavePolicy::default(),
        0,
        now,
        600,
        &logger,
    )? {
        RoflJobOutcome::Proved(p) => *p,
        other => return Err(format!("expected Proved for clean job, got {other:?}")),
    };
    if clean_proved.exit_mode != ExitMode::CleanModeB
        || clean_proved.sapphire_final_status != QUEUE_STATUS_COMPLETED
        || clean_proved.exit_router_calldata.is_none()
    {
        return Err("clean_job_mode_mismatch".to_string());
    }

    // 2. Run FLAGGED PPOI ABORT-TO-ORIGIN
    let flagged_proved = match process_sealed_job(
        &flagged_pending,
        &keys,
        &engine,
        &tree,
        &ppoi,
        live_fee_bps,
        100_000_000,
        opts.fork_rpc_url.as_deref(),
        arb_rpc,
        "https://rpc.flashbots.net/fast",
        EnclavePolicy::default(),
        0,
        now,
        600,
        &logger,
    )? {
        RoflJobOutcome::Proved(p) => *p,
        other => return Err(format!("expected Proved(Aborted) for flagged job, got {other:?}")),
    };
    let origin_bytes = parse_evm_address(origin_addr)?;
    let flagged_aborted_to_origin = flagged_proved.exit_mode == ExitMode::AbortedUnshieldToOrigin
        && flagged_proved.task.unshield_recipient == origin_bytes
        && flagged_proved.sapphire_final_status == QUEUE_STATUS_ABORTED_TO_ORIGIN;
    let flagged_router_forbidden = flagged_proved.exit_router_calldata.is_none();
    if !flagged_aborted_to_origin || !flagged_router_forbidden {
        return Err("flagged_compliance_abort_invariant_violated".to_string());
    }

    // 3. Verify BOTH proofs against live Arbitrum One Anvil fork `RailgunSmartWallet.verify(Transaction)`
    let mut clean_fork_verify = None;
    let mut clean_fork_tamper_rejected = None;
    let mut flagged_fork_verify = None;

    if let Some(rpc) = &opts.fork_rpc_url {
        let ok_clean =
            call_railgun_verify_on_rpc(rpc, &clean_proved.proof, &clean_proved.task)?;
        clean_fork_verify = Some(ok_clean);
        if !ok_clean {
            return Err("arbitrum_fork_clean_verify_failed".to_string());
        }

        let mut tampered = clean_proved.task.clone();
        tampered.bound_params.min_gas_price += 1;
        let ok_tampered = call_railgun_verify_on_rpc(rpc, &clean_proved.proof, &tampered)?;
        clean_fork_tamper_rejected = Some(!ok_tampered);
        if ok_tampered {
            return Err("arbitrum_fork_tamper_not_rejected".to_string());
        }

        let ok_flagged =
            call_railgun_verify_on_rpc(rpc, &flagged_proved.proof, &flagged_proved.task)?;
        flagged_fork_verify = Some(ok_flagged);
        if !ok_flagged {
            return Err("arbitrum_fork_flagged_verify_failed".to_string());
        }
    }

    // 4. Strict Zero-PII Log Audit across the ENTIRE captured E2E log output!
    let logs = logger.captured_output();
    let forbidden_substrings = [
        exit_eoa,
        origin_addr,
        router,
        wallet_b,
        sk_sub_dec,
        pk_x_dec,
        pk_y_dec,
        &npk_clean.to_string(),
        &npk_flagged.to_string(),
        &clean_proved.task.nullifier.to_string(),
        &flagged_proved.task.nullifier.to_string(),
        "100000000",
        "105000000",
        "50000000",
        "45000000",
    ];
    let zero_pii_ok = !logs.is_empty();
    for needle in forbidden_substrings {
        if logs.contains(needle) {
            return Err("zero_pii_audit_failed_leaked_sensitive_token".to_string());
        }
    }

    Ok(RoflDryRunReport {
        live_unshield_fee_bps: live_fee_bps,
        x25519_pubkey_hex: keys.x25519_pubkey_hex(),
        submitter_addr_hex: keys.submitter_address_hex(),
        clean_witness_ms: clean_proved.witness_ms,
        clean_prove_ms: clean_proved.prove_ms,
        clean_local_verify_ms: clean_proved.local_verify_ms,
        clean_fork_verify,
        clean_fork_tamper_rejected,
        flagged_aborted_to_origin,
        flagged_sapphire_status: flagged_proved.sapphire_final_status,
        flagged_router_forbidden,
        flagged_fork_verify,
        zero_pii_log_audit_passed: zero_pii_ok,
    })
}
