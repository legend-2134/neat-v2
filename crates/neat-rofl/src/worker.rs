//! Multi-replica Oasis ROFL TDX enclave worker:
//! X25519 decrypt (`ZeroizeOnDrop`) -> enclave policy check -> live `V2_PoseidonMerkle` scan ->
//! fail-closed PPOI gate -> `25 bps` Railgun fee + solvency -> on-chain nullifier dedup ->
//! local BabyJubJub EdDSA + `01x02.wasm` + `01x02.zkey` Groth16 prove -> Mode B execution +
//! Sapphire `NeatJobQueue.claimAndComplete` authenticated subcall.

use crate::appd::{EnclaveKeys, RoflAppdClient};
use crate::crypto::{open_job_payload, seal_job_payload, RoflJobPayload, ShieldForwarderJob};
use crate::logging::AuditLogger;
use crate::policy::{validate_enclave_job_policy, validate_shield_forwarder_policy, EnclavePolicy};
use crate::queue::{
    encode_claim_and_complete_calldata, is_nullifier_spent_on_chain, PendingQueueJob,
    QUEUE_STATUS_ABORTED_TO_ORIGIN, QUEUE_STATUS_COMPLETED,
};
use crate::router::{
    encode_deploy_and_shield_calldata, encode_execute_with_auth_calldata, hash_exit_intent,
    hash_exit_params, query_erc20_balance, TrackBEip3009Auth, TrackBExitParams,
    MAYAN_FORWARDER_HEX, MAYAN_SWIFT_V2_HEX,
};
use crate::witness::{CircomWasmWitnessCalc, Railgun01x02Inputs};
use crate::zkey::{verify_01x02_proof_locally, SnarkjsZKey};
use ark_bn254::Fr as Bn254Fr;
use ark_ff::UniformRand;
use k256::ecdsa::SigningKey;
use neat_coprover::bjj::{bjj_to_bn254, bn254_mod_l, verify_eddsa_equation, BabyJubFr, BjjPoint};
use neat_coprover::config::{
    parse_bytes32, parse_evm_address, ARBITRUM_NATIVE_USDC_HEX, CHAIN_ID_ARBITRUM, MIN_DWELL_SECS,
    NEAT_V2_MAYAN_REFERRER_HEX, RAILGUN_01X02_VKEY_IPFS, RAILGUN_FEE_BASIS_POINTS,
    RAILGUN_SMART_WALLET_HEX,
};
use neat_coprover::merkle::{
    evm_address_to_fr, fetch_live_unshield_fee_bps, fr_to_be_bytes, keccak256, push_address,
    push_u256_u64, BoundParams, CommitmentCiphertext, PoseidonMerkleTree, ShieldRecord,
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
use rand_core::{OsRng, RngCore};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Per-replica deterministic stagger interval (`15s` per replica index) to prevent gas collisions.
pub const REPLICA_STAGGER_SECS: u64 = 15;
/// Randomized per-job CSPRNG stagger ceiling (`0..=25s`) so multiple replicas running an identical
/// container image digest (`REPLICA_INDEX=0` on all replicas) decorrelate broadcasts and never race nonces.
pub const MULTI_REPLICA_CSPRNG_JITTER_MAX_SECS: u64 = 25;

pub fn replica_stagger_secs(replica_index: u32) -> u64 {
    (replica_index as u64).saturating_mul(REPLICA_STAGGER_SECS)
}

/// Sample a per-job CSPRNG broadcast stagger (`replica_index * 15s + uniform(0..=25s)`) using `OsRng`.
pub fn sample_per_job_replica_stagger_secs(replica_index: u32) -> u64 {
    let jitter = OsRng.next_u64() % (MULTI_REPLICA_CSPRNG_JITTER_MAX_SECS + 1);
    replica_stagger_secs(replica_index).saturating_add(jitter)
}

/// Strictly anchor dwell to the confirmed Railgun `Shield` block timestamp so Railgun's
/// 1-hour PPOI standby is never violated even if the Leg 1 bridge took several minutes.
pub fn compute_effective_dwell_unix(target_dwell_unix: u64, shield_block_timestamp: u64) -> u64 {
    target_dwell_unix.max(shield_block_timestamp.saturating_add(MIN_DWELL_SECS))
}

/// Outcome of polling `predicted_forwarder` for autonomous `ShieldForwarderFactory.deployAndShield`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngressWatchOutcome {
    /// Still waiting for Leg 1 USDC bridge arrival (before `refund_after`).
    WaitingForDeposit,
    /// Sufficient USDC arrived, waiting for deterministic multi-replica stagger (`replica_index * 15s`).
    WaitingReplicaStagger { ready_at_unix: u64 },
    /// Ready to broadcast `ShieldForwarderFactory.deployAndShield(p, neat_ingress_submitter_addr)`.
    ReadyDeployAndShield {
        factory_addr: [u8; 20],
        predicted_forwarder: [u8; 20],
        calldata: Vec<u8>,
        expected_shielded_usdc: u128,
        keeper_tip_usdc: u128,
    },
    /// `now >= refund_after` without sufficient USDC arrival — mark expired on Sapphire (`emergencyRefund` open).
    ExpiredRefundable { sapphire_claim_calldata: Vec<u8> },
}

/// Evaluate autonomous Leg 1 ingress shielding for a pending job whose `npk` is not yet in `V2_PoseidonMerkle`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_ingress_shield_watcher(
    job_id: &[u8; 32],
    job: &RoflJobPayload,
    keys: &EnclaveKeys,
    observed_usdc_balance: u128,
    first_seen_funded_unix: Option<u64>,
    live_shield_fee_bps: u64,
    live_unshield_fee_bps: u64,
    rpc_for_predict_check: Option<&str>,
    local_init_code_hash: Option<[u8; 32]>,
    replica_index: u32,
    now_unix: u64,
    logger: &AuditLogger,
) -> Result<IngressWatchOutcome, String> {
    let job_id_hex = format!("0x{}", hex::encode(job_id));
    let sf = job
        .shield_forwarder
        .as_ref()
        .ok_or_else(|| "missing_shield_forwarder_job".to_string())?;

    let (factory_addr, predicted_forwarder, abi_params) =
        validate_shield_forwarder_policy(job, sf, rpc_for_predict_check, local_init_code_hash)
            .map_err(|code| {
                logger.log(&job_id_hex, job.chain_id, "ingress_policy", code);
                code.to_string()
            })?;

    // Check minimum post-tip, post-25bps-shieldFee value required to shield.
    // - Neat v2.4.0 proportional any-amount jobs (`split_seed_hex.is_some()`): accept ANY deposit
    //   above chain minimum ($10 Arb / $50 Eth) and per-leg floor ($5 Arb / $15 Eth) so small
    //   SOL/USD price moves between quoting and Leg 1 delivery NEVER fail or trap funds.
    // - Legacy fixed-tranche jobs: enforce `post_shield >= total_gross_unshield` strictly.
    let all_legs = job.resolve_exit_legs().map_err(|code| code.to_string())?;
    let min_post_shield_needed = if job.split_seed_hex.is_some() {
        let chain_min = crate::policy::min_any_amount_usdc_for_chain(job.chain_id);
        let min_leg_net = crate::policy::min_split_leg_usdc_for_chain(job.chain_id);
        let fee_bps = live_unshield_fee_bps as u128;
        let min_leg_gross = (min_leg_net * 10_000u128).div_ceil(10_000u128 - fee_bps);
        chain_min.max(min_leg_gross.saturating_mul(all_legs.len() as u128))
    } else {
        compute_total_gross_for_legs(&all_legs, live_unshield_fee_bps)?
    };

    let has_sufficient_deposit = if observed_usdc_balance > sf.max_keeper_tip_usdc {
        let cap_tip = observed_usdc_balance / 20;
        let tip = sf.max_keeper_tip_usdc.min(cap_tip);
        let pre_shield = observed_usdc_balance.saturating_sub(tip);
        let shield_fee = (pre_shield * live_shield_fee_bps as u128) / 10_000u128;
        let post_shield = pre_shield.saturating_sub(shield_fee);
        post_shield >= min_post_shield_needed
    } else {
        false
    };

    if !has_sufficient_deposit {
        if now_unix >= sf.refund_after {
            logger.log(&job_id_hex, job.chain_id, "ingress_watch", "expired");
            let sapphire_claim_calldata =
                encode_claim_and_complete_calldata(job_id, QUEUE_STATUS_ABORTED_TO_ORIGIN);
            return Ok(IngressWatchOutcome::ExpiredRefundable {
                sapphire_claim_calldata,
            });
        }
        logger.log(&job_id_hex, job.chain_id, "ingress_watch", "waiting");
        return Ok(IngressWatchOutcome::WaitingForDeposit);
    }

    // Apply deterministic multi-replica stagger (`replica_index * 15s`) so replicas don't collide on gas
    let stagger = replica_stagger_secs(replica_index);
    if let Some(seen_at) = first_seen_funded_unix {
        let ready_at = seen_at.saturating_add(stagger);
        if now_unix < ready_at {
            logger.log(&job_id_hex, job.chain_id, "ingress_watch", "stagger_wait");
            return Ok(IngressWatchOutcome::WaitingReplicaStagger {
                ready_at_unix: ready_at,
            });
        }
    }

    let cap_tip = observed_usdc_balance / 20;
    let keeper_tip_usdc = sf.max_keeper_tip_usdc.min(cap_tip);
    let pre_shield = observed_usdc_balance - keeper_tip_usdc;
    let shield_fee = (pre_shield * live_shield_fee_bps as u128) / 10_000u128;
    let expected_shielded_usdc = pre_shield - shield_fee;

    let calldata =
        encode_deploy_and_shield_calldata(&abi_params, keys.ingress_submitter_evm_address);
    logger.log(&job_id_hex, job.chain_id, "ingress_watch", "ready_shield");
    Ok(IngressWatchOutcome::ReadyDeployAndShield {
        factory_addr,
        predicted_forwarder,
        calldata,
        expected_shielded_usdc,
        keeper_tip_usdc,
    })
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

/// Compute total gross Railgun unshield value across a chain of N exit legs (`totalGrossUnshield` in Lean 4).
pub fn compute_total_gross_for_legs(
    legs: &[crate::crypto::ResolvedExitLeg],
    live_unshield_fee_bps: u64,
) -> Result<u128, String> {
    let mut total: u128 = 0;
    for leg in legs {
        let g = compute_gross_for_net_tranche(leg.tranche_usdc, live_unshield_fee_bps)
            .map_err(|_| "ingress_fee_math_failed".to_string())?;
        total = total
            .checked_add(g)
            .ok_or_else(|| "gross_unshield_overflow".to_string())?;
    }
    Ok(total)
}

/// Outcome of processing a single sealed job (or leg `leg_index`) inside TDX RAM.
#[derive(Debug)]
pub enum RoflJobOutcome {
    /// Still before `not_before + replica_stagger_secs`.
    NotDueYet,
    /// Deposit not yet in PPOI clean-set, within grace window.
    PendingPpoiGrace,
    /// Multi-wallet split leg `k > 0` waiting for leg `k - 1`'s private change commitment to index.
    WaitingForChangeCommit,
    /// Another replica already settled this nullifier on-chain.
    AlreadyNullifiedByPeerReplica,
    /// Proof generated, locally verified, ready for Mode B or `unshieldToOrigin` submission.
    Proved(Box<RoflProvedJob>),
}

#[derive(Debug)]
pub struct RoflProvedJob {
    pub exit_mode: ExitMode,
    pub sapphire_final_status: u8,
    pub resolved_leg: crate::crypto::ResolvedExitLeg,
    pub total_legs: usize,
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

/// Execute leg `0` of one sealed job inside enclave RAM (zero-PII logging strictly enforced).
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
    process_sealed_job_leg(
        pending,
        0,
        keys,
        engine,
        tree,
        ppoi,
        live_unshield_fee_bps,
        min_gas_price,
        evm_rpc_for_nullifier_check,
        arbitrum_rpc_url,
        ethereum_private_rpc_url,
        policy,
        replica_index,
        now_unix,
        grace_window_secs,
        logger,
    )
}

/// Execute chained leg `leg_index` (`0..N-1`) of a single- or multi-wallet sealed job inside TDX RAM.
/// - `leg_index == 0`: spends the initial `Shield` commitment after fail-closed PPOI clean-set check.
///   Flagged/unattested deposits strictly execute `AbortedUnshieldToOrigin` (0 exit legs ever run).
/// - `leg_index > 0`: deterministically chains off leg `leg_index - 1`'s private change UTXO
///   (`commitment_out_0` looked up in `tree.levels[0]`), unshielding `leg.tranche_usdc` to `leg.exit_eoa`.
#[allow(clippy::too_many_arguments)]
pub fn process_sealed_job_leg(
    pending: &PendingQueueJob,
    leg_index: usize,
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

    // 2. Enforce hard enclave policy bounds across all split legs
    let chain = validate_enclave_job_policy(&job, policy).map_err(|code| {
        logger.log(&job_id_hex, job.chain_id, "policy", code);
        code.to_string()
    })?;
    logger.log(&job_id_hex, chain.chain_id(), "policy", "ok");

    // 3. Parse note secrets locally in TDX RAM & scan live `V2_PoseidonMerkle` shields for initial `npk`
    let target_npk = Bn254Fr::from_str(&job.npk_dec).map_err(|_| "invalid_npk")?;
    let sk_sub =
        BabyJubFr::from_str(&job.spending_key_scalar_dec).map_err(|_| "invalid_spending_key")?;
    let pub_key = BjjPoint {
        x: Bn254Fr::from_str(&job.public_key_x_dec).map_err(|_| "invalid_pk_x")?,
        y: Bn254Fr::from_str(&job.public_key_y_dec).map_err(|_| "invalid_pk_y")?,
    };
    let nullifying_key =
        Bn254Fr::from_str(&job.nullifying_key_dec).map_err(|_| "invalid_nullifying_key")?;
    let mpk = poseidon3(pub_key.x, pub_key.y, nullifying_key);
    let token_addr = parse_evm_address(&job.token).map_err(|_| "invalid_token")?;
    let token_fr = evm_address_to_fr(&token_addr);

    let shields = tree.shields_in_window(job.scan_window_start, job.scan_window_end);
    let matched_shield = shields
        .iter()
        .find(|s| s.npk == target_npk)
        .ok_or_else(|| {
            logger.log(&job_id_hex, chain.chain_id(), "scan", "shield_not_found");
            "shield_not_found".to_string()
        })?;
    let shield_leaf_index = matched_shield.leaf_index;
    logger.log(&job_id_hex, chain.chain_id(), "scan", "matched");

    // 4. Resolve exit legs proportionally from actual on-chain shielded note (v2.4.0 any-amount + 1->1 auto-stagger)
    let all_legs = job
        .resolve_exit_legs_for_shield(matched_shield.value, live_unshield_fee_bps)
        .map_err(|code| code.to_string())?;
    let total_legs = all_legs.len();
    let leg = all_legs
        .get(leg_index)
        .ok_or_else(|| "invalid_leg_index".to_string())?;

    // 5. Enforce staggered per-leg dwell (anchored strictly to `max(leg.not_before, pending.not_before)`)
    //    + deterministic multi-replica stagger (`replica_index * 15s`).
    let anchored_dwell = leg.not_before.max(pending.not_before);
    let effective_due = anchored_dwell.saturating_add(replica_stagger_secs(replica_index));
    if now_unix < effective_due {
        logger.log(&job_id_hex, chain.chain_id(), "dwell", "waiting");
        return Ok(RoflJobOutcome::NotDueYet);
    }

    // 6. Resolve exact input note for `leg_index` (shield note for leg 0; chained change note for leg k > 0)
    let (leaf_index, value_in, random_in) = if leg_index == 0 {
        let r_in = Bn254Fr::from_str(&job.random_in_dec).map_err(|_| "invalid_random_in")?;
        (shield_leaf_index, matched_shield.value, r_in)
    } else {
        let mut cur_val = matched_shield.value;
        for prev in &all_legs[..leg_index] {
            let prev_gross = match prev.gross_unshield_usdc {
                Some(g) => g,
                None => compute_gross_for_net_tranche(prev.tranche_usdc, live_unshield_fee_bps)
                    .map_err(|_| "fee_math_failed")?,
            };
            if cur_val < prev_gross {
                logger.log(&job_id_hex, chain.chain_id(), "solvency", "chained_insufficient");
                return Err("insufficient_value_in".to_string());
            }
            cur_val -= prev_gross;
        }
        let prev_rand = Bn254Fr::from_str(&all_legs[leg_index - 1].random_change_dec)
            .map_err(|_| "invalid_prev_random_change")?;
        let expected_npk = poseidon2(mpk, prev_rand);
        let expected_commit = poseidon3(expected_npk, token_fr, Bn254Fr::from(cur_val));
        let Some((&found_idx, _)) = tree.levels[0].iter().find(|(_, &h)| h == expected_commit)
        else {
            logger.log(&job_id_hex, chain.chain_id(), "scan", "waiting_change_commit");
            return Ok(RoflJobOutcome::WaitingForChangeCommit);
        };
        (found_idx, cur_val, prev_rand)
    };
    let random_change =
        Bn254Fr::from_str(&leg.random_change_dec).map_err(|_| "invalid_random_change")?;

    // 7. Multi-replica deduplication: compute nullifier & verify NOT already spent on-chain!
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

    // 8. HARD FAIL-CLOSED COMPLIANCE GATE — Mandatory Railgun PPOI Clean-Set Verification (on initial shield)
    let is_flagged = ppoi.flagged_leaf_indices.contains(&shield_leaf_index);
    let is_clean = !is_flagged && ppoi.clean_leaf_indices.contains(&shield_leaf_index);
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

    let (exit_mode, sapphire_final_status, unshield_recipient, gross_unshield, net_unshield, value_out_0) =
        match decision {
            PpoiGateDecision::CleanProceedExit => {
                logger.log(&job_id_hex, chain.chain_id(), "ppoi_gate", "clean_pass");
                let gross = match leg.gross_unshield_usdc {
                    Some(g) => g,
                    None => compute_gross_for_net_tranche(leg.tranche_usdc, live_unshield_fee_bps)
                        .map_err(|_| "fee_math_failed")?,
                };
                verify_railgun_unshield_fee(gross, leg.tranche_usdc, live_unshield_fee_bps)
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
                    leg.exit_eoa,
                    gross,
                    leg.tranche_usdc,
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

    // 9. Build `01x02` commitments, Mode B vanilla `BoundParams` (`adaptContract = 0x0`), and BabyJubJub EdDSA signature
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
    // Circomlib `EdDSAPoseidonVerifier` checks `S * BASE8 == R8 + h * (8 * A)`.
    // Support both unshifted subgroup scalars (`A = sk * BASE8` -> `sk_eff = 8 * sk mod l`)
    // and pre-multiplied circomlib scalars (`8 * A = sk * BASE8` -> `sk_eff = sk`).
    let sk_eff = if BjjPoint::base8().mul_bjj_scalar(sk_sub) == pub_key {
        sk_sub * BabyJubFr::from(8u64)
    } else {
        sk_sub
    };
    let s_l = r_nonce + bn254_mod_l(eddsa_h) * sk_eff;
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
        ExitMode::CleanModeB => Some(build_clean_exit_router_calldata_for_leg(
            &job,
            leg,
            &job_id_hex,
            chain.chain_id(),
            logger,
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
        resolved_leg: leg.clone(),
        total_legs,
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

/// Build validated `NeatExitRouter.executeWithAuth(...)` calldata for leg 0 of a Clean Mode B job.
pub fn build_clean_exit_router_calldata(
    job: &crate::crypto::RoflJobPayload,
    job_id_hex: &str,
    chain_id: u64,
    logger: &AuditLogger,
) -> Result<Vec<u8>, String> {
    let legs = job.resolve_exit_legs().map_err(|c| c.to_string())?;
    let leg = legs.first().ok_or_else(|| "missing_leg_0".to_string())?;
    build_clean_exit_router_calldata_for_leg(job, leg, job_id_hex, chain_id, logger)
}

/// Build validated `NeatExitRouter.executeWithAuth(...)` calldata for any resolved exit leg `0..N-1`.
pub fn build_clean_exit_router_calldata_for_leg(
    job: &crate::crypto::RoflJobPayload,
    leg: &crate::crypto::ResolvedExitLeg,
    job_id_hex: &str,
    chain_id: u64,
    logger: &AuditLogger,
) -> Result<Vec<u8>, String> {
    if let Some(ref tb) = job.track_b_exit {
        let router_addr_bytes =
            parse_evm_address(&job.exit_params.exit_router_contract)
                .map_err(|_| "invalid_router_addr")?;
        let origin_addr_bytes = parse_evm_address(&job.unshield_to_origin_addr)
            .map_err(|_| "invalid_origin_addr")?;
        let tb_params = TrackBExitParams {
            dest_solana_wallet: leg.dest_solana_wallet,
            exit_recovery_eoa: parse_evm_address(&tb.exit_recovery_eoa)
                .map_err(|_| "invalid_exit_recovery_eoa")?,
            max_slippage_bps: tb.max_slippage_bps,
            not_before: leg.not_before,
            auction_duration: tb.auction_duration,
            max_keeper_tip_usdc: tb.max_keeper_tip_usdc,
            gas_drop_sol: tb.gas_drop_sol,
            salt: leg.intent_salt,
        };
        crate::policy::validate_track_b_exit_params(
            &tb_params,
            router_addr_bytes,
            origin_addr_bytes,
            leg.tranche_usdc,
        )
        .map_err(|code| {
            logger.log(job_id_hex, chain_id, "track_b_policy", code);
            code.to_string()
        })?;
        if tb_params.exit_recovery_eoa == leg.exit_eoa {
            logger.log(
                job_id_hex,
                chain_id,
                "track_b_policy",
                "exit_recovery_equals_exit_eoa",
            );
            return Err("exit_recovery_equals_exit_eoa".to_string());
        }
        let tb_auth = TrackBEip3009Auth {
            valid_after: leg.auth_valid_after,
            valid_before: leg.auth_valid_before,
            nonce: leg.auth_nonce,
            v: leg.auth_v,
            r: leg.auth_r,
            s: leg.auth_s,
        };
        encode_execute_with_auth_calldata(
            ExitMode::CleanModeB,
            leg.exit_eoa,
            leg.tranche_usdc,
            &tb_params,
            &tb_auth,
            &leg.exit_intent_sig,
        )
        .map_err(|e| e.to_string())
    } else {
        encode_neat_exit_router_execute_with_auth(
            ExitMode::CleanModeB,
            &job.eip3009_auth,
            &job.exit_params,
            &job.exit_intent_sig,
            b"mayan_swift_mode_b_calldata",
        )
        .map_err(|e| e.to_string())
    }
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
    pub ingress_submitter_addr_hex: String,
    pub egress_submitter_addr_hex: String,
    pub sapphire_submitter_addr_hex: String,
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
            shield_forwarder: None,
            track_b_exit: None,
            split_legs_b64: None,
            split_seed_hex: None,
            compact_legs_b64: None,
            solana_deposit_address: None,
            solana_source_wallet: None,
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
        ingress_submitter_addr_hex: keys.ingress_submitter_address_hex(),
        egress_submitter_addr_hex: keys.egress_submitter_address_hex(),
        sapphire_submitter_addr_hex: keys.sapphire_submitter_address_hex(),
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

/// Report for the full unbroken Arbitrum One Anvil fork E2E test:
/// `USDC deposit -> ShieldForwarderFactory.deployAndShield -> live Railgun Shield -> +3600s dwell ->
///  PPOI clean -> local 01x02.zkey prove -> live RailgunSmartWallet.transact() -> +jitter ->
///  NeatExitRouter.executeWithAuth -> live MayanForwarder2 -> live MayanSwift V2`.
#[derive(Debug, Clone)]
pub struct FullArbitrumPipelineReport {
    pub factory_addr: String,
    pub router_addr: String,
    pub predicted_forwarder: String,
    pub ingress_submitter_addr: String,
    pub egress_submitter_addr: String,
    pub sapphire_submitter_addr: String,
    pub shield_tx_from: String,
    pub transact_tx_from: String,
    pub exit_tx_from: String,
    pub shield_tree_number: u16,
    pub shield_leaf_index: u32,
    pub shielded_value_usdc: u128,
    pub change_utxo_usdc: u128,
    pub effective_dwell_unix: u64,
    pub witness_ms: f64,
    pub prove_ms: f64,
    pub transact_tx_hash: String,
    pub exit_tx_hash: String,
    pub mayan_order_hash: String,
    pub forwarded_erc20_emitted: bool,
    pub order_created_emitted: bool,
    pub forwarder_usdc_after: u128,
    pub router_usdc_after: u128,
    pub exit_eoa_eth_wei: u128,
    pub zero_pii_log_audit_passed: bool,
}

fn rpc_post_json(rpc_url: &str, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    });
    let resp = ureq::post(rpc_url)
        .set("content-type", "application/json")
        .send_json(body)
        .map_err(|e| format!("rpc_post_{method}_failed: {e}"))?;
    let val: serde_json::Value = resp
        .into_json()
        .map_err(|e| format!("rpc_parse_{method}_failed: {e}"))?;
    if let Some(err) = val.get("error") {
        return Err(format!("rpc_error_{method}: {err}"));
    }
    Ok(val["result"].clone())
}

fn send_anvil_tx(
    rpc_url: &str,
    stage: &str,
    from: &str,
    to: Option<&str>,
    data_hex: &str,
) -> Result<serde_json::Value, String> {
    let mut tx = serde_json::json!({
        "from": from,
        "data": data_hex,
        "gas": "0xf42400"
    });
    if let Some(t) = to {
        tx["to"] = serde_json::Value::String(t.to_string());
    }
    let tx_hash = rpc_post_json(rpc_url, "eth_sendTransaction", serde_json::json!([tx]))?
        .as_str()
        .ok_or("missing_tx_hash")?
        .to_string();
    let mut rcpt = serde_json::Value::Null;
    for _ in 0..120 {
        rcpt = rpc_post_json(
            rpc_url,
            "eth_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        )?;
        if !rcpt.is_null() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    let status = rcpt["status"].as_str().unwrap_or("0x0");
    if status != "0x1" {
        let sim = rpc_post_json(rpc_url, "eth_call", serde_json::json!([tx, "latest"]));
        return Err(format!("tx_reverted_at_{stage}: {tx_hash} sim={sim:?}"));
    }
    Ok(rcpt)
}

fn parse_u128_hex(hex_str: &str) -> Result<u128, String> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    u128::from_str_radix(clean, 16).map_err(|_| format!("bad_hex_u128: {hex_str}"))
}

fn sign_secp256k1_digest(sk: &SigningKey, digest: &[u8; 32]) -> (u8, [u8; 32], [u8; 32]) {
    let (sig, rec_id) = sk
        .sign_prehash_recoverable(digest)
        .expect("secp256k1 sign prehash");
    // Enforce EIP-2 low-S normalization (required by both FiatTokenV2_2 USDC and NeatExitRouter)
    let (sig, rec_id) = match sig.normalize_s() {
        Some(norm) => (
            norm,
            k256::ecdsa::RecoveryId::new(!rec_id.is_y_odd(), rec_id.is_x_reduced()),
        ),
        None => (sig, rec_id),
    };
    let raw = sig.to_bytes();
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    r.copy_from_slice(&raw[0..32]);
    s.copy_from_slice(&raw[32..64]);
    (27 + rec_id.to_byte(), r, s)
}

fn evm_address_from_signing_key(sk: &SigningKey) -> [u8; 20] {
    let vk = sk.verifying_key().to_encoded_point(false);
    let h = keccak256(&vk.as_bytes()[1..65]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..32]);
    out
}

/// Complete unbroken Arbitrum One Anvil fork E2E test of Track B + Track C:
/// 1. Deploy compiled `ShieldForwarderFactory` & `NeatExitRouter` (via `MayanForwarder2`).
/// 2. Deal Native USDC (`tranche + ~1.5% buffer + tips`) to counterfactual `predicted_forwarder`.
/// 3. `neat-rofl` ingress watcher detects deposit -> submits `deployAndShield` -> live Railgun `Shield` event.
/// 4. Advance fork clock `>= shield_block_timestamp + 3600` -> PPOI clean -> local `01x02.zkey` Groth16 prove
///    (surplus routed to Output `[0]` private change UTXO) -> live `RailgunSmartWallet.transact()` -> 100 USDC to `0-ETH` `exitEOA`.
/// 5. Advance fork clock by `exit_jitter_secs` -> `NeatExitRouter.executeWithAuth` -> live `MayanForwarder2` -> live `MayanSwift V2`
///    emitting BOTH `ForwardedERC20` and `OrderCreated` with `referrer = 0x0`, `0` residual USDC, `0 wei` on `exitEOA`, and zero-PII logs.
pub async fn run_full_arbitrum_pipeline_fork_e2e(
    fork_rpc_url: &str,
    wasm_01x02: &Path,
    zkey_01x02: &Path,
    contracts_out_dir: &Path,
) -> Result<FullArbitrumPipelineReport, String> {
    let logger = AuditLogger::capturing();
    let appd = RoflAppdClient::local_dev_mock("full-pipeline-e2e");
    let keys = appd.derive_enclave_keys().await?;
    let engine = RoflProverEngine::load(wasm_01x02, zkey_01x02)?;

    let anvil_deployer = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    let usdc_addr = parse_evm_address(ARBITRUM_NATIVE_USDC_HEX)?;
    let railgun_addr = parse_evm_address(RAILGUN_SMART_WALLET_HEX)?;
    let forwarder_addr = parse_evm_address(MAYAN_FORWARDER_HEX)?;
    let swift_addr = parse_evm_address(MAYAN_SWIFT_V2_HEX)?;
    let sol_feed = parse_evm_address("0x24ceA4b8ce57cdA5058b924B9B9987992450590c")?;
    let seq_feed = parse_evm_address("0xFdB631F5EE196F0ed6FAa767959853A9F217697D")?;

    // 1. Deploy compiled ShieldForwarderFactory & NeatExitRouter on the Arbitrum One Anvil fork
    let load_bytecode = |rel: &str| -> Result<Vec<u8>, String> {
        let txt = std::fs::read_to_string(contracts_out_dir.join(rel))
            .map_err(|e| format!("read_artifact_{rel}: {e}"))?;
        let j: serde_json::Value = serde_json::from_str(&txt).map_err(|_| "artifact_json_err")?;
        let obj = j["bytecode"]["object"].as_str().ok_or("missing_bytecode")?;
        hex::decode(obj.strip_prefix("0x").unwrap_or(obj)).map_err(|_| "bad_bytecode_hex".into())
    };

    let mut factory_init = load_bytecode("ShieldForwarderFactory.sol/ShieldForwarderFactory.json")?;
    push_address(&mut factory_init, &usdc_addr);
    push_address(&mut factory_init, &railgun_addr);
    let factory_rcpt = send_anvil_tx(
        fork_rpc_url,
        "deploy_factory",
        anvil_deployer,
        None,
        &format!("0x{}", hex::encode(&factory_init)),
    )?;
    let factory_addr_hex = factory_rcpt["contractAddress"]
        .as_str()
        .ok_or("missing_factory_addr")?
        .to_string();

    let mut router_init = load_bytecode("NeatExitRouter.sol/NeatExitRouter.json")?;
    push_address(&mut router_init, &usdc_addr);
    push_address(&mut router_init, &railgun_addr);
    push_address(&mut router_init, &forwarder_addr);
    push_address(&mut router_init, &swift_addr);
    push_address(&mut router_init, &sol_feed);
    push_address(&mut router_init, &seq_feed);
    push_u256_u64(&mut router_init, 86_400);
    let router_rcpt = send_anvil_tx(
        fork_rpc_url,
        "deploy_router",
        anvil_deployer,
        None,
        &format!("0x{}", hex::encode(&router_init)),
    )?;
    let router_addr_hex = router_rcpt["contractAddress"]
        .as_str()
        .ok_or("missing_router_addr")?
        .to_string();
    let router_addr = parse_evm_address(&router_addr_hex)?;

    // Read current fork block timestamp
    let blk = rpc_post_json(
        fork_rpc_url,
        "eth_getBlockByNumber",
        serde_json::json!(["latest", false]),
    )?;
    let block_ts = parse_u128_hex(blk["timestamp"].as_str().ok_or("missing_ts")?)? as u64;

    // 2. Construct Railgun 0zk note secrets + fresh 0-ETH exitEOA + EIP-3009 + EIP-712 ExitIntent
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
    let random_in = Bn254Fr::from(555_666_777u64);
    let npk_fr = poseidon2(mpk, random_in);
    let npk_bytes = fr_to_be_bytes(npk_fr);

    let exit_eoa_sk_bytes = keccak256(b"neat-rofl-e2e-fresh-exit-eoa-v2");
    let exit_eoa_sk =
        SigningKey::from_bytes(&exit_eoa_sk_bytes.into()).map_err(|_| "bad_exit_sk")?;
    let exit_eoa = evm_address_from_signing_key(&exit_eoa_sk);
    let exit_eoa_hex = format!("0x{}", hex::encode(exit_eoa));
    let origin_addr_hex = "0x9999999999999999999999999999999999999999";
    let exit_recovery_eoa = parse_evm_address("0x6186023e4BB2cd2dFac33A56EAB9D009E8e05dAd")?;
    let dest_sol_bytes32 =
        parse_bytes32("0x1bd38e15a58374b542dc0500450f4b86a9304318873031523f6fb3a05ff10b99")?;

    let tranche_usdc: u128 = 100_000_000; // $100.00 USDC exact rounded tranche
    let shield_max_tip: u128 = 100_000; // $0.10 USDC
    let exit_jitter_secs: u64 = 240;
    let target_dwell_unix = block_ts + 3_600;
    let refund_after = block_ts + 86_400;

    let shield_abi = crate::router::ShieldParamsAbi {
        npk: npk_bytes,
        encrypted_bundle: [[0x11u8; 32], [0x22u8; 32], [0x33u8; 32]],
        shield_key: [0x44u8; 32],
        recovery_addr: parse_evm_address(origin_addr_hex)?,
        refund_after,
        max_keeper_tip_usdc: shield_max_tip,
    };
    let predicted_fwd =
        crate::router::query_predict_forwarder_address(fork_rpc_url, &factory_addr_hex, &shield_abi)?;
    let predicted_fwd_hex = format!("0x{}", hex::encode(predicted_fwd));

    // Sign REAL USDC EIP-3009 transferWithAuthorization from 0-ETH exitEOA -> deployed NeatExitRouter
    let usdc_ds_hex = neat_coprover::merkle::eth_call_raw(
        fork_rpc_url,
        ARBITRUM_NATIVE_USDC_HEX,
        "0x3644e515", // DOMAIN_SEPARATOR()
    )?;
    let usdc_domain_sep = parse_bytes32(&usdc_ds_hex)?;
    let auth_nonce = keccak256(b"neat-rofl-e2e-eip3009-nonce");
    let auth_valid_after = 0u64;
    let auth_valid_before = block_ts + 86_400;
    let twa_typehash = keccak256(
        b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
    );
    let mut twa_buf = Vec::with_capacity(7 * 32);
    twa_buf.extend_from_slice(&twa_typehash);
    push_address(&mut twa_buf, &exit_eoa);
    push_address(&mut twa_buf, &router_addr);
    neat_coprover::merkle::push_u256_u128(&mut twa_buf, tranche_usdc);
    push_u256_u64(&mut twa_buf, auth_valid_after);
    push_u256_u64(&mut twa_buf, auth_valid_before);
    twa_buf.extend_from_slice(&auth_nonce);
    let twa_struct = keccak256(&twa_buf);
    let mut twa_pre = Vec::with_capacity(66);
    twa_pre.extend_from_slice(&[0x19, 0x01]);
    twa_pre.extend_from_slice(&usdc_domain_sep);
    twa_pre.extend_from_slice(&twa_struct);
    let twa_digest = keccak256(&twa_pre);
    let (av, ar, as_) = sign_secp256k1_digest(&exit_eoa_sk, &twa_digest);
    // Sanity check EIP-3009 signature recovery locally
    let mut twa_rs = [0u8; 64];
    twa_rs[0..32].copy_from_slice(&ar);
    twa_rs[32..64].copy_from_slice(&as_);
    let rec_vk = k256::ecdsa::VerifyingKey::recover_from_prehash(
        &twa_digest,
        &k256::ecdsa::Signature::from_bytes(&twa_rs.into()).map_err(|_| "bad_twa_sig")?,
        k256::ecdsa::RecoveryId::try_from(av - 27).map_err(|_| "bad_twa_v")?,
    )
    .map_err(|_| "twa_recover_failed")?;
    let rec_pt = rec_vk.to_encoded_point(false);
    let rec_h = keccak256(&rec_pt.as_bytes()[1..65]);
    if rec_h[12..32] != exit_eoa {
        return Err("twa_local_ecrecover_mismatch".to_string());
    }

    // Sign REAL NeatExitRouter EIP-712 ExitIntent from 0-ETH exitEOA
    let track_b_exit = TrackBExitParams {
        dest_solana_wallet: dest_sol_bytes32,
        exit_recovery_eoa,
        max_slippage_bps: 300,
        not_before: target_dwell_unix,
        auction_duration: 300,
        max_keeper_tip_usdc: 100_000,
        gas_drop_sol: 0,
        salt: keccak256(b"neat-rofl-full-pipeline-salt"),
    };
    let exit_params_hash = hash_exit_params(&track_b_exit);
    let intent_digest = hash_exit_intent(
        CHAIN_ID_ARBITRUM,
        router_addr,
        exit_eoa,
        tranche_usdc,
        exit_params_hash,
    );
    let (iv, ir, is_) = sign_secp256k1_digest(&exit_eoa_sk, &intent_digest);
    let mut intent_sig = Vec::with_capacity(65);
    intent_sig.extend_from_slice(&ir);
    intent_sig.extend_from_slice(&is_);
    intent_sig.push(iv);

    let mut job_id = [0u8; 32];
    job_id[0] = 0x77;
    job_id[1] = 0x88;
    job_id[2] = 0x99;
    job_id[3] = 0xAA;

    let payload = RoflJobPayload {
        job_id: format!("0x{}", hex::encode(job_id)),
        chain_id: CHAIN_ID_ARBITRUM,
        token: ARBITRUM_NATIVE_USDC_HEX.to_string(),
        tree_number: 2,
        scan_window_start: 0,
        scan_window_end: 65_535,
        created_at_unix: block_ts,
        target_dwell_unix,
        exit_jitter_secs,
        tranche_usdc,
        exit_eoa: exit_eoa_hex.clone(),
        unshield_to_origin_addr: origin_addr_hex.to_string(),
        spending_key_scalar_dec: sk_sub_dec.to_string(),
        public_key_x_dec: pk_x_dec.to_string(),
        public_key_y_dec: pk_y_dec.to_string(),
        nullifying_key_dec: nullifying_key.to_string(),
        npk_dec: npk_fr.to_string(),
        random_in_dec: random_in.to_string(),
        random_change_dec: "9988776655".to_string(),
        eip3009_auth: Eip3009Authorization {
            from: exit_eoa_hex.clone(),
            to: router_addr_hex.clone(),
            value: tranche_usdc,
            valid_after: auth_valid_after,
            valid_before: auth_valid_before,
            nonce: format!("0x{}", hex::encode(auth_nonce)),
            v: av,
            r: format!("0x{}", hex::encode(ar)),
            s: format!("0x{}", hex::encode(as_)),
        },
        exit_intent_sig: format!("0x{}", hex::encode(&intent_sig)),
        exit_params: ExitParams {
            wallet_b_solana: "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg".to_string(),
            min_out_lamports: 1_000_000_000,
            keeper_tip_usdc: 100_000,
            deadline_unix: target_dwell_unix + 3600,
            mayan_referrer: NEAT_V2_MAYAN_REFERRER_HEX.to_string(),
            exit_router_contract: router_addr_hex.clone(),
        },
        shield_forwarder: Some(ShieldForwarderJob {
            factory_addr: factory_addr_hex.clone(),
            predicted_forwarder: predicted_fwd_hex.clone(),
            npk: format!("0x{}", hex::encode(npk_bytes)),
            encrypted_bundle: [
                format!("0x{}", hex::encode([0x11u8; 32])),
                format!("0x{}", hex::encode([0x22u8; 32])),
                format!("0x{}", hex::encode([0x33u8; 32])),
            ],
            shield_key: format!("0x{}", hex::encode([0x44u8; 32])),
            recovery_addr: origin_addr_hex.to_string(),
            refund_after,
            max_keeper_tip_usdc: shield_max_tip,
        }),
        track_b_exit: Some(crate::crypto::TrackBExitJob {
            dest_solana_wallet: format!("0x{}", hex::encode(track_b_exit.dest_solana_wallet)),
            exit_recovery_eoa: format!("0x{}", hex::encode(track_b_exit.exit_recovery_eoa)),
            max_slippage_bps: track_b_exit.max_slippage_bps,
            not_before: track_b_exit.not_before,
            auction_duration: track_b_exit.auction_duration,
            max_keeper_tip_usdc: track_b_exit.max_keeper_tip_usdc,
            gas_drop_sol: track_b_exit.gas_drop_sol,
            salt: format!("0x{}", hex::encode(track_b_exit.salt)),
        }),
        split_legs_b64: None,
        split_seed_hex: None,
        compact_legs_b64: None,
        solana_deposit_address: None,
        solana_source_wallet: None,
    };

    let sealed = seal_job_payload(&keys.x25519_pubkey_bytes, &job_id, &payload)?;
    let opened = open_job_payload(&keys.x25519_secret(), &job_id, &sealed)?;

    // Fund split ingress & egress KMS submitter EOAs independently on the Arbitrum One Anvil fork
    let ingress_submitter_hex = keys.ingress_submitter_address_hex();
    let egress_submitter_hex = keys.egress_submitter_address_hex();
    let sapphire_submitter_hex = keys.sapphire_submitter_address_hex();
    if ingress_submitter_hex.eq_ignore_ascii_case(&egress_submitter_hex)
        || ingress_submitter_hex.eq_ignore_ascii_case(&sapphire_submitter_hex)
        || egress_submitter_hex.eq_ignore_ascii_case(&sapphire_submitter_hex)
    {
        return Err("submitter_key_separation_violated".to_string());
    }
    let one_eth_hex = "0xde0b6b3a7640000";
    rpc_post_json(
        fork_rpc_url,
        "anvil_setBalance",
        serde_json::json!([&ingress_submitter_hex, one_eth_hex]),
    )?;
    rpc_post_json(
        fork_rpc_url,
        "anvil_setBalance",
        serde_json::json!([&egress_submitter_hex, one_eth_hex]),
    )?;

    // 3. Deal canonical standardized $100-tier Native Arbitrum USDC ($102.00) to counterfactual `predicted_forwarder`
    let tier_sizing = crate::policy::compute_standardized_tier_sizing(100, CHAIN_ID_ARBITRUM)
        .ok_or("missing_100_tier_sizing")?;
    let deposit_usdc: u128 = tier_sizing.standardized_leg1_target_usdc;
    let mut bal_slot_pre = Vec::with_capacity(64);
    push_address(&mut bal_slot_pre, &predicted_fwd);
    push_u256_u64(&mut bal_slot_pre, 9); // FiatTokenV2_2 balances slot 9
    let bal_slot = keccak256(&bal_slot_pre);
    let mut bal_val = [0u8; 32];
    bal_val[16..32].copy_from_slice(&deposit_usdc.to_be_bytes());
    rpc_post_json(
        fork_rpc_url,
        "anvil_setStorageAt",
        serde_json::json!([
            ARBITRUM_NATIVE_USDC_HEX,
            format!("0x{}", hex::encode(bal_slot)),
            format!("0x{}", hex::encode(bal_val))
        ]),
    )?;

    // 4. Ingress watcher detects arrival -> deploys & shields via `ShieldForwarderFactory.deployAndShield`
    //    strictly signed by `neat-ingress-submitter-v2`.
    let obs_bal = query_erc20_balance(fork_rpc_url, ARBITRUM_NATIVE_USDC_HEX, predicted_fwd)?;
    let live_fee_bps = fetch_live_unshield_fee_bps(fork_rpc_url)?;
    let watch = evaluate_ingress_shield_watcher(
        &job_id,
        &opened,
        &keys,
        obs_bal,
        Some(block_ts),
        live_fee_bps,
        live_fee_bps,
        Some(fork_rpc_url),
        None,
        0,
        block_ts,
        &logger,
    )?;
    let deploy_shield_cd = match watch {
        IngressWatchOutcome::ReadyDeployAndShield { calldata, .. } => calldata,
        other => return Err(format!("expected ReadyDeployAndShield, got {other:?}")),
    };

    let ingress_sk = keys.ingress_submitter_signing_key()?;
    let factory_addr_bytes = parse_evm_address(&factory_addr_hex)?;
    let shield_rcpt = crate::evm_tx::send_signed_eip1559_tx(
        fork_rpc_url,
        CHAIN_ID_ARBITRUM,
        &ingress_sk,
        keys.ingress_submitter_evm_address,
        factory_addr_bytes,
        deploy_shield_cd,
        800_000,
    )?;
    let shield_tx_from = shield_rcpt["from"]
        .as_str()
        .ok_or("missing_shield_tx_from")?
        .to_string();
    if !shield_tx_from.eq_ignore_ascii_case(&ingress_submitter_hex) {
        return Err("shield_tx_from_not_ingress_submitter".to_string());
    }
    let shield_blk = rpc_post_json(
        fork_rpc_url,
        "eth_getBlockByHash",
        serde_json::json!([shield_rcpt["blockHash"], false]),
    )?;
    let shield_block_ts =
        parse_u128_hex(shield_blk["timestamp"].as_str().ok_or("missing_shield_ts")?)? as u64;

    // Parse live Railgun `Shield` event emitted on `0xFA7093...FA4b9`
    let shield_topic0 = format!(
        "0x{}",
        hex::encode(keccak256(
            b"Shield(uint256,uint256,(bytes32,(uint8,address,uint256),uint120)[],(bytes32[3],bytes32)[],uint256[])"
        ))
    );
    let shield_log = shield_rcpt["logs"]
        .as_array()
        .ok_or("missing_shield_logs")?
        .iter()
        .find(|l| {
            l["address"]
                .as_str()
                .map(|a| a.eq_ignore_ascii_case(RAILGUN_SMART_WALLET_HEX))
                .unwrap_or(false)
                && l["topics"][0]
                    .as_str()
                    .map(|t| t.eq_ignore_ascii_case(&shield_topic0))
                    .unwrap_or(false)
        })
        .ok_or("live_railgun_shield_event_not_found")?;
    let shield_data = hex::decode(
        shield_log["data"]
            .as_str()
            .ok_or("missing_shield_data")?
            .strip_prefix("0x")
            .unwrap_or(""),
    )
    .map_err(|_| "bad_shield_data")?;
    let shield_tree_number = u16::from_be_bytes([shield_data[30], shield_data[31]]);
    let shield_leaf_index = u32::from_be_bytes([
        shield_data[60],
        shield_data[61],
        shield_data[62],
        shield_data[63],
    ]);

    let pre_shield = deposit_usdc - shield_max_tip;
    let shield_fee = (pre_shield * live_fee_bps as u128) / 10_000u128;
    let shielded_value_usdc = pre_shield - shield_fee;

    let forwarder_usdc_after =
        query_erc20_balance(fork_rpc_url, ARBITRUM_NATIVE_USDC_HEX, predicted_fwd)?;
    if forwarder_usdc_after != 0 {
        return Err(format!("forwarder_nonzero_usdc_{forwarder_usdc_after}"));
    }

    // 5. Anchor dwell to `max(target_dwell, shield_block_timestamp + 3600)` and advance fork clock
    let effective_dwell_unix = compute_effective_dwell_unix(target_dwell_unix, shield_block_ts);
    let jump_secs = effective_dwell_unix.saturating_sub(shield_block_ts) + 10;
    rpc_post_json(fork_rpc_url, "evm_increaseTime", serde_json::json!([jump_secs]))?;
    rpc_post_json(fork_rpc_url, "evm_mine", serde_json::json!([]))?;
    let now_after_dwell = shield_block_ts + jump_secs;

    // Build tree containing the real shielded note and authorize its root in `rootHistory` (slot 138) on the fork
    let mut tree = PoseidonMerkleTree::new(shield_tree_number);
    tree.insert_shield(ShieldRecord {
        block_number: 535_200_000,
        tx_hash: shield_rcpt["transactionHash"]
            .as_str()
            .unwrap_or("0x0")
            .to_string(),
        tree_number: shield_tree_number,
        leaf_index: shield_leaf_index,
        npk: npk_fr,
        token_address: usdc_addr,
        value: shielded_value_usdc,
        commitment_hash: Bn254Fr::from(0u64),
    });

    // Authorize `tree.root` in RailgunSmartWallet.rootHistory[treeNumber][root] (verified slot 138) on fork
    let mut inner_pre = Vec::with_capacity(64);
    push_u256_u64(&mut inner_pre, shield_tree_number as u64);
    push_u256_u64(&mut inner_pre, 138);
    let inner_slot = keccak256(&inner_pre);
    let mut outer_pre = Vec::with_capacity(64);
    outer_pre.extend_from_slice(&fr_to_be_bytes(tree.root));
    outer_pre.extend_from_slice(&inner_slot);
    let root_slot = keccak256(&outer_pre);
    rpc_post_json(
        fork_rpc_url,
        "anvil_setStorageAt",
        serde_json::json!([
            RAILGUN_SMART_WALLET_HEX,
            format!("0x{}", hex::encode(root_slot)),
            format!("0x{:064x}", 1u64)
        ]),
    )?;

    let mut clean_set = HashSet::new();
    clean_set.insert(shield_leaf_index);
    let ppoi = PpoiCleanSetSnapshot {
        chain_id: CHAIN_ID_ARBITRUM,
        tree_number: shield_tree_number,
        clean_set_root_hex: format!("0x{}", "cc".repeat(32)),
        providers: vec!["Elliptic".to_string(), "Chainalysis".to_string()],
        fetched_at_unix: now_after_dwell,
        clean_leaf_indices: clean_set,
        flagged_leaf_indices: HashSet::new(),
    };

    let pending = PendingQueueJob {
        job_id,
        not_before: effective_dwell_unix,
        encrypted_payload: sealed,
    };

    // Proving & Mode B vanilla `RailgunSmartWallet.transact()` (`adaptContract = 0x0`)
    let proved = match process_sealed_job(
        &pending,
        &keys,
        &engine,
        &tree,
        &ppoi,
        live_fee_bps,
        0, // minGasPrice = 0 for fork transact
        Some(fork_rpc_url),
        fork_rpc_url,
        "https://rpc.flashbots.net/fast",
        EnclavePolicy::default(),
        0,
        now_after_dwell,
        600,
        &logger,
    )? {
        RoflJobOutcome::Proved(p) => *p,
        other => return Err(format!("expected Proved, got {other:?}")),
    };
    let change_utxo_usdc = shielded_value_usdc.saturating_sub(proved.task.gross_unshield_usdc);
    if change_utxo_usdc == 0 {
        return Err("expected_nonzero_surplus_change_utxo".to_string());
    }

    // Execute REAL `RailgunSmartWallet.transact(txs)` on live forked `0xFA7093...FA4b9`
    // strictly signed by independent `neat-egress-submitter-v2`!
    let egress_sk = keys.egress_submitter_signing_key()?;
    let transact_rcpt = crate::evm_tx::send_signed_eip1559_tx(
        fork_rpc_url,
        CHAIN_ID_ARBITRUM,
        &egress_sk,
        keys.egress_submitter_evm_address,
        railgun_addr,
        proved.transact_calldata,
        1_500_000,
    )?;
    let transact_tx_hash = transact_rcpt["transactionHash"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let transact_tx_from = transact_rcpt["from"]
        .as_str()
        .ok_or("missing_transact_tx_from")?
        .to_string();
    if !transact_tx_from.eq_ignore_ascii_case(&egress_submitter_hex) {
        return Err("transact_tx_from_not_egress_submitter".to_string());
    }

    let exit_eoa_usdc_after_unshield =
        query_erc20_balance(fork_rpc_url, ARBITRUM_NATIVE_USDC_HEX, exit_eoa)?;
    if exit_eoa_usdc_after_unshield != tranche_usdc {
        return Err(format!(
            "exit_eoa_unshield_mismatch_{exit_eoa_usdc_after_unshield}_vs_{tranche_usdc}"
        ));
    }

    // 6. Advance fork clock by `exit_jitter_secs` and execute `NeatExitRouter.executeWithAuth` -> MayanForwarder2 -> MayanSwift V2
    //    strictly signed by `neat-egress-submitter-v2`!
    rpc_post_json(
        fork_rpc_url,
        "evm_increaseTime",
        serde_json::json!([exit_jitter_secs]),
    )?;
    rpc_post_json(fork_rpc_url, "evm_mine", serde_json::json!([]))?;

    let track_b_auth = TrackBEip3009Auth {
        valid_after: auth_valid_after,
        valid_before: auth_valid_before,
        nonce: auth_nonce,
        v: av,
        r: ar,
        s: as_,
    };
    let router_cd = encode_execute_with_auth_calldata(
        ExitMode::CleanModeB,
        exit_eoa,
        tranche_usdc,
        &track_b_exit,
        &track_b_auth,
        &intent_sig,
    )?;

    let exit_rcpt = crate::evm_tx::send_signed_eip1559_tx(
        fork_rpc_url,
        CHAIN_ID_ARBITRUM,
        &egress_sk,
        keys.egress_submitter_evm_address,
        router_addr,
        router_cd,
        500_000,
    )?;
    let exit_tx_hash = exit_rcpt["transactionHash"]
        .as_str()
        .unwrap_or("")
        .to_string();
    let exit_tx_from = exit_rcpt["from"]
        .as_str()
        .ok_or("missing_exit_tx_from")?
        .to_string();
    if !exit_tx_from.eq_ignore_ascii_case(&egress_submitter_hex) {
        return Err("exit_tx_from_not_egress_submitter".to_string());
    }
    if shield_tx_from.eq_ignore_ascii_case(&transact_tx_from)
        || shield_tx_from.eq_ignore_ascii_case(&exit_tx_from)
    {
        return Err("ingress_egress_tx_from_not_separated".to_string());
    }

    let forwarded_topic0 = format!(
        "0x{}",
        hex::encode(keccak256(b"ForwardedERC20(address,uint256,address,bytes)"))
    );
    let order_created_topic0 = format!("0x{}", hex::encode(keccak256(b"OrderCreated(bytes32)")));
    let mut forwarded_erc20_emitted = false;
    let mut order_created_emitted = false;
    let mut mayan_order_hash = String::new();
    for log in exit_rcpt["logs"].as_array().into_iter().flatten() {
        let addr = log["address"].as_str().unwrap_or("");
        let t0 = log["topics"][0].as_str().unwrap_or("");
        if addr.eq_ignore_ascii_case(MAYAN_FORWARDER_HEX) && t0.eq_ignore_ascii_case(&forwarded_topic0)
        {
            forwarded_erc20_emitted = true;
        }
        if addr.eq_ignore_ascii_case(MAYAN_SWIFT_V2_HEX) && t0.eq_ignore_ascii_case(&order_created_topic0)
        {
            order_created_emitted = true;
            mayan_order_hash = log["data"].as_str().unwrap_or("").to_string();
        }
    }
    if !forwarded_erc20_emitted || !order_created_emitted {
        return Err("missing_mayan_forwarded_or_order_created_event".to_string());
    }

    let router_usdc_after = query_erc20_balance(fork_rpc_url, ARBITRUM_NATIVE_USDC_HEX, router_addr)?;
    let exit_eoa_eth_wei = parse_u128_hex(
        rpc_post_json(
            fork_rpc_url,
            "eth_getBalance",
            serde_json::json!([&exit_eoa_hex, "latest"]),
        )?
        .as_str()
        .unwrap_or("0x0"),
    )?;
    if router_usdc_after != 0 || exit_eoa_eth_wei != 0 {
        return Err("post_exit_zero_balance_invariant_violated".to_string());
    }

    // 7. Strict Zero-PII log audit
    let logs = logger.captured_output();
    let forbidden = [
        exit_eoa_hex.as_str(),
        origin_addr_hex,
        router_addr_hex.as_str(),
        predicted_fwd_hex.as_str(),
        sk_sub_dec,
        &npk_fr.to_string(),
        "100000000",
        "102500000",
    ];
    let mut zero_pii_log_audit_passed = !logs.is_empty();
    for needle in forbidden {
        if logs.contains(needle) {
            zero_pii_log_audit_passed = false;
        }
    }
    if !zero_pii_log_audit_passed {
        return Err("full_pipeline_zero_pii_audit_failed".to_string());
    }

    Ok(FullArbitrumPipelineReport {
        factory_addr: factory_addr_hex,
        router_addr: router_addr_hex,
        predicted_forwarder: predicted_fwd_hex,
        ingress_submitter_addr: ingress_submitter_hex,
        egress_submitter_addr: egress_submitter_hex,
        sapphire_submitter_addr: sapphire_submitter_hex,
        shield_tx_from,
        transact_tx_from,
        exit_tx_from,
        shield_tree_number,
        shield_leaf_index,
        shielded_value_usdc,
        change_utxo_usdc,
        effective_dwell_unix,
        witness_ms: proved.witness_ms,
        prove_ms: proved.prove_ms,
        transact_tx_hash,
        exit_tx_hash,
        mayan_order_hash,
        forwarded_erc20_emitted,
        order_created_emitted,
        forwarder_usdc_after,
        router_usdc_after,
        exit_eoa_eth_wei,
        zero_pii_log_audit_passed,
    })
}
