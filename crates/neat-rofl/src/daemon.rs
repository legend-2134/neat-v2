//! Live multi-replica Oasis ROFL background daemon loop:
//! 1. Polls Oasis Sapphire `NeatJobQueue.getPendingJobs(0, 50)` (and crash-recovers across restarts).
//! 2. Watches counterfactual `predicted_forwarder` Native USDC balance and autonomously signs &
//!    broadcasts `ShieldForwarderFactory.deployAndShield(p, neat_submitter_addr)`.
//! 3. Syncs live Railgun `V2_PoseidonMerkle` commitments via QuickSync Subsquid, verifies on-chain
//!    `rootHistory(treeNumber, root)`, and enforces the fail-closed live Railgun PPOI clean-set gate
//!    (`ppoi_pois_per_list` against `POI_REQUIRED_LISTS`).
//! 4. Runs sub-second `01x02.wasm` + `01x02.zkey` Groth16 proving in a blocking threadpool, signs &
//!    broadcasts Arbitrum `RailgunSmartWallet.transact(...)` -> waits `exit_jitter_secs` -> broadcasts
//!    `NeatExitRouter.executeWithAuth(...)` (strictly for `CleanModeB`), and finalizes on Sapphire
//!    via `rofl-appd` `NeatJobQueue.claimAndComplete(jobId, status)`.
//!
//! Zero-PII invariant: every log line passes through `AuditLogger` (8-hex-char job prefix + static code).

use crate::appd::{EnclaveKeys, RoflAppdClient};
use crate::crypto::{open_job_payload, RoflJobPayload};
use crate::evm_tx::{evm_rpc_call, send_signed_eip1559_tx};
use crate::logging::AuditLogger;
use crate::policy::{validate_enclave_job_policy, EnclavePolicy};
use crate::queue::{
    decode_pending_jobs_return, encode_claim_and_complete_calldata,
    encode_get_pending_jobs_calldata, poll_sapphire_pending_jobs, PendingQueueJob,
    QUEUE_STATUS_ABORTED_TO_ORIGIN, QUEUE_STATUS_COMPLETED,
};
use crate::router::query_erc20_balance;
use crate::worker::{
    compute_effective_dwell_unix, evaluate_ingress_shield_watcher, process_sealed_job,
    IngressWatchOutcome, RoflJobOutcome, RoflProverEngine,
};
use ark_bn254::Fr as Bn254Fr;
use neat_coprover::config::{
    parse_evm_address, CHAIN_ID_ARBITRUM, CHAIN_ID_ETHEREUM, RAILGUN_SMART_WALLET_HEX,
};
use neat_coprover::merkle::{
    eth_call_raw, fetch_live_unshield_fee_bps, fr_to_be_bytes, keccak256, push_u256_u64,
    PoseidonMerkleTree, ShieldRecord, SHIELD_EVENT_TOPIC0,
};
use neat_coprover::mpc::ExitMode;
use neat_coprover::poseidon::poseidon3;
use neat_coprover::ppoi::PpoiCleanSetSnapshot;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_ARBITRUM_QUICKSYNC_URL: &str =
    "https://rail-squid.squids.live/squid-railgun-arbitrum-v2/graphql";
pub const DEFAULT_ETHEREUM_QUICKSYNC_URL: &str =
    "https://rail-squid.squids.live/squid-railgun-ethereum-v2/graphql";
pub const DEFAULT_PPOI_AGGREGATOR_URL: &str = "https://ppoi.fdi.network";
/// Official Railgun PPOI Chainalysis OFAC Active List Key (`@railgun-community/shared-models`).
pub const RAILGUN_PPOI_REQUIRED_LIST_KEY: &str =
    "efc6ddb59c098a13fb2b618fdae94c1c3a807abc8fb1837c93620c9143ee9e88";

/// Runtime configuration for the autonomous ROFL enclave daemon loop.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub sapphire_rpc_url: String,
    pub sapphire_job_queue: String,
    pub arb_rpc_url: String,
    pub eth_private_rpc_url: String,
    pub ppoi_url: String,
    pub replica_index: u32,
    pub poll_interval_secs: u64,
    pub ppoi_grace_window_secs: u64,
}

#[derive(Debug, Clone)]
struct LiveShieldInfo {
    tree_number: u16,
    block_timestamp: u64,
}

#[derive(Debug, Clone)]
struct PendingExitState {
    transact_confirmed_unix: u64,
    exit_jitter_secs: u64,
    exit_router_addr: [u8; 20],
    exit_router_calldata: Vec<u8>,
    sapphire_claim_calldata: Vec<u8>,
}

#[derive(Debug, Default)]
struct JobRuntimeState {
    first_seen_funded_unix: Option<u64>,
    shield: Option<LiveShieldInfo>,
    pending_exit: Option<PendingExitState>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn quicksync_url_for_chain(chain_id: u64) -> Result<&'static str, String> {
    match chain_id {
        CHAIN_ID_ARBITRUM => Ok(DEFAULT_ARBITRUM_QUICKSYNC_URL),
        CHAIN_ID_ETHEREUM => Ok(DEFAULT_ETHEREUM_QUICKSYNC_URL),
        _ => Err("unsupported_chain_id".to_string()),
    }
}

/// Compute Railgun PPOI `blindedCommitment = Poseidon3(commitmentHash, npk, treeNumber * 65536 + leafIndex)`.
pub fn compute_shield_blinded_commitment_hex(
    commitment_hash: Bn254Fr,
    npk: Bn254Fr,
    tree_number: u16,
    leaf_index: u32,
) -> String {
    let global_pos = (tree_number as u64)
        .saturating_mul(65_536)
        .saturating_add(leaf_index as u64);
    let bc = poseidon3(commitment_hash, npk, Bn254Fr::from(global_pos));
    format!("0x{}", hex::encode(fr_to_be_bytes(bc)))
}

/// Query Railgun QuickSync Subsquid for a specific shield by `npk` hex (crash recovery + shield confirmation).
fn query_quicksync_shield_by_npk(
    chain_id: u64,
    tree_number: u16,
    npk_hex: &str,
) -> Result<Option<LiveShieldInfo>, String> {
    let url = quicksync_url_for_chain(chain_id)?;
    let npk_lower = npk_hex.to_lowercase();
    let query = format!(
        r#"{{ commitments(where: {{ treeNumber_eq: {tree_number}, commitmentType_eq: ShieldCommitment }}, limit: 1000, orderBy: treePosition_DESC) {{ treeNumber treePosition blockTimestamp ... on ShieldCommitment {{ preimage {{ npk }} }} }} }}"#
    );
    let resp = ureq::post(url)
        .set("content-type", "application/json")
        .send_json(serde_json::json!({ "query": query }))
        .map_err(|_| "quicksync_npk_net_err".to_string())?;
    let val: serde_json::Value = resp
        .into_json()
        .map_err(|_| "quicksync_npk_json_err".to_string())?;
    let arr = val
        .pointer("/data/commitments")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "quicksync_npk_schema_err".to_string())?;
    let Some(c) = arr.iter().find(|item| {
        item.pointer("/preimage/npk")
            .and_then(|v| v.as_str())
            .map(|s| s.eq_ignore_ascii_case(&npk_lower))
            .unwrap_or(false)
    }) else {
        return Ok(None);
    };
    let found_tree = c["treeNumber"]
        .as_u64()
        .ok_or_else(|| "quicksync_bad_tree".to_string())? as u16;
    let block_timestamp = c["blockTimestamp"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| c["blockTimestamp"].as_u64())
        .ok_or_else(|| "quicksync_bad_ts".to_string())?;
    Ok(Some(LiveShieldInfo {
        tree_number: found_tree,
        block_timestamp,
    }))
}

/// Sync the full live `PoseidonMerkleTree` for `(chain_id, tree_number)` from Railgun QuickSync Subsquid
/// and verify that `tree.root` is recognized by on-chain `RailgunSmartWallet.rootHistory(treeNumber, root)`.
pub fn sync_live_tree_from_quicksync(
    chain_id: u64,
    rpc_url: &str,
    tree_number: u16,
) -> Result<PoseidonMerkleTree, String> {
    let url = quicksync_url_for_chain(chain_id)?;
    let mut tree = PoseidonMerkleTree::new(tree_number);
    let mut next_pos: u64 = 0;

    loop {
        let query = format!(
            r#"{{ commitments(where: {{ treeNumber_eq: {tree_number}, treePosition_gte: {next_pos} }}, limit: 1000, orderBy: treePosition_ASC) {{ treePosition hash blockNumber transactionHash commitmentType ... on ShieldCommitment {{ preimage {{ npk value token {{ tokenAddress }} }} }} }} }}"#
        );
        let resp = ureq::post(url)
            .set("content-type", "application/json")
            .send_json(serde_json::json!({ "query": query }))
            .map_err(|_| "quicksync_tree_net_err".to_string())?;
        let val: serde_json::Value = resp
            .into_json()
            .map_err(|_| "quicksync_tree_json_err".to_string())?;
        let arr = val
            .pointer("/data/commitments")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "quicksync_tree_schema_err".to_string())?;
        if arr.is_empty() {
            break;
        }
        for c in arr {
            let pos = c["treePosition"]
                .as_u64()
                .ok_or_else(|| "quicksync_bad_pos".to_string())? as u32;
            let hash_str = c["hash"]
                .as_str()
                .ok_or_else(|| "quicksync_bad_hash".to_string())?;
            let commit_fr =
                Bn254Fr::from_str(hash_str).map_err(|_| "quicksync_bad_hash_fr".to_string())?;
            tree.insert_leaf(pos, commit_fr);

            if c["commitmentType"].as_str() == Some("ShieldCommitment") {
                if let Some(pre) = c.get("preimage") {
                    if let (Some(npk_hex), Some(val_str), Some(tok_hex)) = (
                        pre["npk"].as_str(),
                        pre["value"].as_str(),
                        pre.pointer("/token/tokenAddress").and_then(|v| v.as_str()),
                    ) {
                        if let (Ok(npk_bytes), Ok(value), Ok(token_address)) = (
                            neat_coprover::config::parse_bytes32(npk_hex),
                            val_str.parse::<u128>(),
                            parse_evm_address(tok_hex),
                        ) {
                            let npk = neat_coprover::merkle::be_bytes_to_fr_mod_order(&npk_bytes);
                            let block_number = c["blockNumber"]
                                .as_str()
                                .and_then(|s| s.parse::<u64>().ok())
                                .unwrap_or(0);
                            tree.shields.push(ShieldRecord {
                                block_number,
                                tx_hash: c["transactionHash"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_string(),
                                tree_number,
                                leaf_index: pos,
                                npk,
                                token_address,
                                value,
                                commitment_hash: commit_fr,
                            });
                        }
                    }
                }
            }
            next_pos = (pos as u64).saturating_add(1);
        }
        if arr.len() < 1000 {
            break;
        }
    }

    // Verify computed root against live `RailgunSmartWallet.rootHistory(uint256,bytes32)`
    let sel = &keccak256(b"rootHistory(uint256,bytes32)")[..4];
    let mut cd = Vec::with_capacity(4 + 64);
    cd.extend_from_slice(sel);
    push_u256_u64(&mut cd, tree_number as u64);
    cd.extend_from_slice(&fr_to_be_bytes(tree.root));
    let res_hex = eth_call_raw(rpc_url, RAILGUN_SMART_WALLET_HEX, &format!("0x{}", hex::encode(&cd)))
        .map_err(|_| "railgun_root_check_rpc_err".to_string())?;
    let raw = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex))
        .map_err(|_| "railgun_root_check_hex_err".to_string())?;
    if raw.len() < 32 || raw[31] != 1 {
        return Err("railgun_root_not_in_history".to_string());
    }
    Ok(tree)
}

/// Fail-closed live Railgun PPOI check via `ppoi_pois_per_list` against `POI_REQUIRED_LISTS`.
pub fn fetch_live_ppoi_snapshot_for_shield(
    ppoi_url: &str,
    chain_id: u64,
    tree_number: u16,
    leaf_index: u32,
    commitment_hash: Bn254Fr,
    npk: Bn254Fr,
) -> Result<PpoiCleanSetSnapshot, String> {
    let bc = compute_shield_blinded_commitment_hex(commitment_hash, npk, tree_number, leaf_index);
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ppoi_pois_per_list",
        "params": {
            "chainType": "0",
            "chainID": chain_id.to_string(),
            "txidVersion": "V2_PoseidonMerkle",
            "listKeys": [RAILGUN_PPOI_REQUIRED_LIST_KEY],
            "blindedCommitmentDatas": [{
                "type": "Shield",
                "blindedCommitment": bc
            }]
        }
    });
    let resp = ureq::post(ppoi_url)
        .set("content-type", "application/json")
        .send_json(payload)
        .map_err(|_| "ppoi_rpc_net_err".to_string())?;
    let val: serde_json::Value = resp
        .into_json()
        .map_err(|_| "ppoi_rpc_json_err".to_string())?;
    if val.get("error").is_some() {
        return Err("ppoi_rpc_error".to_string());
    }
    let status = val
        .pointer(&format!("/result/{bc}/{RAILGUN_PPOI_REQUIRED_LIST_KEY}"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| "ppoi_missing_status".to_string())?;

    let mut clean = HashSet::new();
    let mut flagged = HashSet::new();
    match status {
        "Valid" => {
            clean.insert(leaf_index);
        }
        "ShieldBlocked" => {
            flagged.insert(leaf_index);
        }
        _ => {
            // "Missing" / "ProofSubmitted" -> neither clean nor flagged (fail-closed pending/grace)
        }
    }

    Ok(PpoiCleanSetSnapshot {
        chain_id,
        tree_number,
        clean_set_root_hex: bc,
        providers: vec!["ChainalysisOFAC".to_string()],
        fetched_at_unix: now_unix(),
        clean_leaf_indices: clean,
        flagged_leaf_indices: flagged,
    })
}

fn extract_shield_info_from_receipt(
    rpc_url: &str,
    rcpt: &serde_json::Value,
    expected_npk: Bn254Fr,
    token_addr: [u8; 20],
) -> Result<LiveShieldInfo, String> {
    let blk_hash = rcpt["blockHash"]
        .as_str()
        .ok_or_else(|| "missing_shield_block_hash".to_string())?;
    let blk = evm_rpc_call(rpc_url, "eth_getBlockByHash", serde_json::json!([blk_hash, false]))?;
    let ts_hex = blk["timestamp"]
        .as_str()
        .ok_or_else(|| "missing_shield_block_ts".to_string())?;
    let block_timestamp =
        u64::from_str_radix(ts_hex.strip_prefix("0x").unwrap_or(ts_hex), 16)
            .map_err(|_| "bad_shield_block_ts".to_string())?;

    let shield_log = rcpt["logs"]
        .as_array()
        .ok_or_else(|| "missing_shield_logs".to_string())?
        .iter()
        .find(|l| {
            l["address"]
                .as_str()
                .map(|a| a.eq_ignore_ascii_case(RAILGUN_SMART_WALLET_HEX))
                .unwrap_or(false)
                && l["topics"][0]
                    .as_str()
                    .map(|t| t.eq_ignore_ascii_case(SHIELD_EVENT_TOPIC0))
                    .unwrap_or(false)
        })
        .ok_or_else(|| "shield_log_not_found".to_string())?;

    let data = hex::decode(
        shield_log["data"]
            .as_str()
            .unwrap_or("")
            .strip_prefix("0x")
            .unwrap_or(""),
    )
    .map_err(|_| "shield_log_hex_bad".to_string())?;
    if data.len() < 64 {
        return Err("shield_log_short".to_string());
    }
    let tree_number = u16::from_be_bytes([data[30], data[31]]);
    let _ = (expected_npk, token_addr);
    Ok(LiveShieldInfo {
        tree_number,
        block_timestamp,
    })
}

async fn fetch_pending_jobs_resilient(
    cfg: &DaemonConfig,
    appd: &RoflAppdClient,
    relayed_jobs: &Arc<Mutex<Vec<PendingQueueJob>>>,
    logger: &AuditLogger,
) -> Vec<PendingQueueJob> {
    let mut by_id: HashMap<[u8; 32], PendingQueueJob> = HashMap::new();
    let mut fetched_from_chain = false;

    // 1. Primary: direct local TDX host node query via `rofl-appd` POST /rofl/v1/query (`evm.SimulateCall`)
    if let Ok(q_addr) = parse_evm_address(&cfg.sapphire_job_queue) {
        let cd = encode_get_pending_jobs_calldata(0, 50);
        match appd.query_sapphire_evm_call(q_addr, &cd, 10_000_000).await {
            Ok(raw) => match decode_pending_jobs_return(&raw) {
                Ok(list) => {
                    for j in list {
                        by_id.insert(j.job_id, j);
                    }
                    fetched_from_chain = true;
                }
                Err(e) => logger.log("0x00000000", 0, "sapphire_appd_decode", &e),
            },
            Err(e) if e != "appd_query_mock_unavailable" => {
                logger.log("0x00000000", 0, "sapphire_appd_query", &e);
            }
            Err(_) => {}
        }
    }

    // 2. Fallback: public Sapphire JSON-RPC endpoints (primary + testnet.sapphire.oasis.dev mirror)
    if !fetched_from_chain {
        let mut rpcs = vec![cfg.sapphire_rpc_url.clone()];
        if cfg.sapphire_rpc_url.contains("testnet.sapphire.oasis.io") {
            rpcs.push("https://testnet.sapphire.oasis.dev".to_string());
        }
        let qaddr = cfg.sapphire_job_queue.clone();
        for rpc in rpcs {
            let q = qaddr.clone();
            let res =
                tokio::task::spawn_blocking(move || poll_sapphire_pending_jobs(&rpc, &q, 0, 50))
                    .await;
            match res {
                Ok(Ok(list)) => {
                    for j in list {
                        by_id.insert(j.job_id, j);
                    }
                    break;
                }
                Ok(Err(e)) => logger.log("0x00000000", 0, "sapphire_poll", &e),
                Err(_) => logger.log("0x00000000", 0, "sapphire_poll", "join_error"),
            }
        }
    }

    // 3. Always merge locally relayed jobs (fast-path & resilient if chain query transiently fails)
    if let Ok(q) = relayed_jobs.lock() {
        for j in q.iter() {
            by_id.entry(j.job_id).or_insert_with(|| j.clone());
        }
    }

    by_id.into_values().collect()
}

/// Spawn the autonomous multi-replica Sapphire/Arbitrum enclave worker daemon loop.
pub fn spawn_worker_loop(
    cfg: DaemonConfig,
    appd: RoflAppdClient,
    keys: Arc<EnclaveKeys>,
    engine: Arc<RoflProverEngine>,
    relayed_jobs: Arc<Mutex<Vec<PendingQueueJob>>>,
    logger: AuditLogger,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut states: HashMap<[u8; 32], JobRuntimeState> = HashMap::new();
        let mut finalized_ids: HashSet<[u8; 32]> = HashSet::new();
        logger.log("0x00000000", 0, "daemon", "started");

        loop {
            let jobs = fetch_pending_jobs_resilient(&cfg, &appd, &relayed_jobs, &logger).await;

            // Prune in-memory state for jobs already finalized on Sapphire
            let active_ids: HashSet<[u8; 32]> = jobs.iter().map(|j| j.job_id).collect();
            states.retain(|id, _| active_ids.contains(id));

            for pending in jobs {
                if finalized_ids.contains(&pending.job_id) {
                    continue;
                }
                let job_id_hex = pending.job_id_hex();
                let st = states.entry(pending.job_id).or_default();

                match tick_single_job(&cfg, &appd, &keys, &engine, &pending, st, &logger).await {
                    Ok(true) => {
                        finalized_ids.insert(pending.job_id);
                        if let Ok(mut q) = relayed_jobs.lock() {
                            q.retain(|j| j.job_id != pending.job_id);
                        }
                    }
                    Ok(false) => {}
                    Err(code) => {
                        logger.log(&job_id_hex, 0, "job_tick", &code);
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(cfg.poll_interval_secs)).await;
        }
    })
}

async fn tick_single_job(
    cfg: &DaemonConfig,
    appd: &RoflAppdClient,
    keys: &Arc<EnclaveKeys>,
    engine: &Arc<RoflProverEngine>,
    pending: &PendingQueueJob,
    st: &mut JobRuntimeState,
    logger: &AuditLogger,
) -> Result<bool, String> {
    let job_id_hex = pending.job_id_hex();
    let now = now_unix();

    // Phase 3: If `RailgunSmartWallet.transact` already settled, finish exit jitter + `NeatExitRouter` + Sapphire finalize
    if let Some(ref exit_st) = st.pending_exit {
        let ready_at = exit_st
            .transact_confirmed_unix
            .saturating_add(exit_st.exit_jitter_secs);
        if now < ready_at {
            return Ok(false);
        }
        let rpc = cfg.arb_rpc_url.clone();
        let sk = keys.submitter_signing_key()?;
        let sender = keys.submitter_evm_address;
        let to = exit_st.exit_router_addr;
        let cd = exit_st.exit_router_calldata.clone();
        logger.log(&job_id_hex, CHAIN_ID_ARBITRUM, "exit_router", "broadcast");
        tokio::task::spawn_blocking(move || {
            send_signed_eip1559_tx(&rpc, CHAIN_ID_ARBITRUM, &sk, sender, to, cd, 500_000)
        })
        .await
        .map_err(|_| "exit_join_err".to_string())??;
        logger.log(&job_id_hex, CHAIN_ID_ARBITRUM, "exit_router", "confirmed");

        let claim_hex = format!("0x{}", hex::encode(&exit_st.sapphire_claim_calldata));
        appd.submit_authenticated_sapphire_tx(&cfg.sapphire_job_queue, &claim_hex, 500_000)
            .await?;
        logger.log(&job_id_hex, CHAIN_ID_ARBITRUM, "sapphire_finalize", "completed");
        st.pending_exit = None;
        return Ok(true);
    }

    // Decrypt sealed job payload into ZeroizeOnDrop RAM & validate hard enclave policy
    let job: RoflJobPayload = open_job_payload(
        &keys.x25519_secret(),
        &pending.job_id,
        &pending.encrypted_payload,
    )?;
    let chain = validate_enclave_job_policy(&job, EnclavePolicy::default())
        .map_err(|code| code.to_string())?;
    let rpc_url = match chain.chain_id() {
        CHAIN_ID_ARBITRUM => cfg.arb_rpc_url.clone(),
        CHAIN_ID_ETHEREUM => cfg.eth_private_rpc_url.clone(),
        _ => return Err("unsupported_chain".to_string()),
    };

    // Phase 1: Autonomous Leg 1 Ingress Shielding (or crash-recovery lookup via QuickSync)
    if st.shield.is_none() {
        let npk_fr = Bn254Fr::from_str(&job.npk_dec).map_err(|_| "invalid_npk".to_string())?;
        let npk_hex = format!("0x{}", hex::encode(fr_to_be_bytes(npk_fr)));
        let cid = chain.chain_id();
        let tn = job.tree_number;
        if let Ok(Some(existing)) =
            tokio::task::spawn_blocking(move || query_quicksync_shield_by_npk(cid, tn, &npk_hex))
                .await
                .map_err(|_| "qs_join_err".to_string())?
        {
            logger.log(&job_id_hex, cid, "ingress_shield", "recovered_on_chain");
            st.shield = Some(existing);
        } else if let Some(ref sf) = job.shield_forwarder {
            let fwd_addr =
                parse_evm_address(&sf.predicted_forwarder).map_err(|_| "bad_fwd_addr".to_string())?;
            let token_hex = job.token.clone();
            let rpc_bal = rpc_url.clone();
            let (obs_bal, live_fee_bps) = tokio::task::spawn_blocking(move || {
                let bal = query_erc20_balance(&rpc_bal, &token_hex, fwd_addr)?;
                let fee = fetch_live_unshield_fee_bps(&rpc_bal)?;
                Ok::<_, String>((bal, fee))
            })
            .await
            .map_err(|_| "bal_join_err".to_string())??;

            if obs_bal > sf.max_keeper_tip_usdc && st.first_seen_funded_unix.is_none() {
                st.first_seen_funded_unix = Some(now);
            }

            let rpc_chk = rpc_url.clone();
            let keys_c = keys.clone();
            let job_c = job.clone();
            let pending_id = pending.job_id;
            let first_seen = st.first_seen_funded_unix;
            let rep_idx = cfg.replica_index;
            let log_c = logger.clone();
            let watch = tokio::task::spawn_blocking(move || {
                evaluate_ingress_shield_watcher(
                    &pending_id,
                    &job_c,
                    &keys_c,
                    obs_bal,
                    first_seen,
                    live_fee_bps,
                    live_fee_bps,
                    Some(&rpc_chk),
                    None,
                    rep_idx,
                    now,
                    &log_c,
                )
            })
            .await
            .map_err(|_| "watch_join_err".to_string())??;

            match watch {
                IngressWatchOutcome::WaitingForDeposit
                | IngressWatchOutcome::WaitingReplicaStagger { .. } => return Ok(false),
                IngressWatchOutcome::ExpiredRefundable {
                    sapphire_claim_calldata,
                } => {
                    let cd_hex = format!("0x{}", hex::encode(&sapphire_claim_calldata));
                    appd.submit_authenticated_sapphire_tx(&cfg.sapphire_job_queue, &cd_hex, 500_000)
                        .await?;
                    logger.log(&job_id_hex, cid, "ingress_shield", "expired_finalized");
                    return Ok(true);
                }
                IngressWatchOutcome::ReadyDeployAndShield {
                    factory_addr,
                    calldata,
                    ..
                } => {
                    let rpc_tx = rpc_url.clone();
                    let sk = keys.submitter_signing_key()?;
                    let sender = keys.submitter_evm_address;
                    let token_addr = parse_evm_address(&job.token).map_err(|_| "bad_token")?;
                    logger.log(&job_id_hex, cid, "ingress_shield", "broadcast");
                    let info = tokio::task::spawn_blocking(move || {
                        let rcpt = send_signed_eip1559_tx(
                            &rpc_tx,
                            cid,
                            &sk,
                            sender,
                            factory_addr,
                            calldata,
                            800_000,
                        )?;
                        extract_shield_info_from_receipt(&rpc_tx, &rcpt, npk_fr, token_addr)
                    })
                    .await
                    .map_err(|_| "shield_tx_join_err".to_string())??;
                    logger.log(&job_id_hex, cid, "ingress_shield", "confirmed");
                    st.shield = Some(info);
                    return Ok(false);
                }
            }
        } else {
            return Ok(false);
        }
    }

    // Phase 2: Dwell + Live Tree Sync + Fail-Closed PPOI + Groth16 Prove + `RailgunSmartWallet.transact`
    let shield_info = st.shield.clone().ok_or_else(|| "missing_shield_state")?;
    let effective_dwell =
        compute_effective_dwell_unix(job.target_dwell_unix, shield_info.block_timestamp);
    let due_unix = effective_dwell.saturating_add(crate::worker::replica_stagger_secs(cfg.replica_index));
    if now < due_unix {
        return Ok(false);
    }

    let cid = chain.chain_id();
    let rpc_prove = rpc_url.clone();
    let eth_priv = cfg.eth_private_rpc_url.clone();
    let ppoi_url = cfg.ppoi_url.clone();
    let rep_idx = cfg.replica_index;
    let grace = cfg.ppoi_grace_window_secs;
    let keys_c = keys.clone();
    let eng_c = engine.clone();
    let log_c = logger.clone();
    let mut anchored_pending = pending.clone();
    anchored_pending.not_before = effective_dwell;
    let npk_fr = Bn254Fr::from_str(&job.npk_dec).map_err(|_| "invalid_npk")?;

    let outcome = tokio::task::spawn_blocking(move || {
        let tree = sync_live_tree_from_quicksync(cid, &rpc_prove, shield_info.tree_number)?;
        let matched = tree
            .shields
            .iter()
            .find(|s| s.npk == npk_fr)
            .ok_or_else(|| "shield_not_yet_indexed".to_string())?;
        let ppoi = fetch_live_ppoi_snapshot_for_shield(
            &ppoi_url,
            cid,
            matched.tree_number,
            matched.leaf_index,
            matched.commitment_hash,
            npk_fr,
        )?;
        let live_fee_bps = fetch_live_unshield_fee_bps(&rpc_prove)?;
        process_sealed_job(
            &anchored_pending,
            &keys_c,
            &eng_c,
            &tree,
            &ppoi,
            live_fee_bps,
            0, // minGasPrice = 0 (enclave submits directly without third-party broadcaster fee)
            Some(&rpc_prove),
            &rpc_prove,
            &eth_priv,
            EnclavePolicy::default(),
            rep_idx,
            now,
            grace,
            &log_c,
        )
    })
    .await
    .map_err(|_| "prove_join_err".to_string())??;

    match outcome {
        RoflJobOutcome::NotDueYet | RoflJobOutcome::PendingPpoiGrace => Ok(false),
        RoflJobOutcome::AlreadyNullifiedByPeerReplica => {
            let cd = encode_claim_and_complete_calldata(&pending.job_id, QUEUE_STATUS_COMPLETED);
            let cd_hex = format!("0x{}", hex::encode(&cd));
            appd.submit_authenticated_sapphire_tx(&cfg.sapphire_job_queue, &cd_hex, 500_000)
                .await?;
            logger.log(&job_id_hex, cid, "sapphire_finalize", "dedup_completed");
            Ok(true)
        }
        RoflJobOutcome::Proved(proved) => {
            let rpc_tx = proved.private_rpc_url.clone();
            let sk = keys.submitter_signing_key()?;
            let sender = keys.submitter_evm_address;
            let railgun_addr = parse_evm_address(RAILGUN_SMART_WALLET_HEX)
                .map_err(|_| "bad_railgun_addr")?;
            let transact_cd = proved.transact_calldata;
            logger.log(&job_id_hex, cid, "railgun_transact", "broadcast");
            tokio::task::spawn_blocking(move || {
                send_signed_eip1559_tx(&rpc_tx, cid, &sk, sender, railgun_addr, transact_cd, 1_500_000)
            })
            .await
            .map_err(|_| "transact_join_err".to_string())??;
            logger.log(&job_id_hex, cid, "railgun_transact", "confirmed");

            match proved.exit_mode {
                ExitMode::CleanModeB => {
                    let exit_cd = proved
                        .exit_router_calldata
                        .ok_or_else(|| "missing_exit_router_calldata")?;
                    let router_addr = parse_evm_address(&job.exit_params.exit_router_contract)
                        .map_err(|_| "bad_router_addr")?;
                    st.pending_exit = Some(PendingExitState {
                        transact_confirmed_unix: now_unix(),
                        exit_jitter_secs: job.exit_jitter_secs,
                        exit_router_addr: router_addr,
                        exit_router_calldata: exit_cd,
                        sapphire_claim_calldata: proved.sapphire_claim_calldata,
                    });
                    logger.log(&job_id_hex, cid, "exit_jitter", "armed");
                    Ok(false)
                }
                ExitMode::AbortedUnshieldToOrigin => {
                    let cd = encode_claim_and_complete_calldata(
                        &pending.job_id,
                        QUEUE_STATUS_ABORTED_TO_ORIGIN,
                    );
                    let cd_hex = format!("0x{}", hex::encode(&cd));
                    appd.submit_authenticated_sapphire_tx(&cfg.sapphire_job_queue, &cd_hex, 500_000)
                        .await?;
                    logger.log(&job_id_hex, cid, "sapphire_finalize", "aborted_to_origin");
                    Ok(true)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_shield_blinded_commitment_matches_live_ppoi_vector() {
        // Real Arbitrum One Shield #11343 verified `Valid` on live https://ppoi.fdi.network
        let hash = Bn254Fr::from_str(
            "16409630255620026025782121378901250749844157602481002667718410155212697753238",
        )
        .unwrap();
        let npk_bytes = neat_coprover::config::parse_bytes32(
            "0x2d35611418e6e8de960aef508ad6ff9c351a93f928feee0a70ef70c3212196fa",
        )
        .unwrap();
        let npk = neat_coprover::merkle::be_bytes_to_fr_mod_order(&npk_bytes);
        let bc = compute_shield_blinded_commitment_hex(hash, npk, 2, 11343);
        assert_eq!(
            bc,
            "0x198eaa2ec9932ba39ce286a02e2a4353da5dc738ce853e4a306647a314d5f594"
        );
    }

    #[test]
    fn test_live_quicksync_and_ppoi_when_enabled() {
        if std::env::var("NEAT_LIVE_NET_TESTS").as_deref() != Ok("1") {
            return;
        }
        let tree = sync_live_tree_from_quicksync(
            CHAIN_ID_ARBITRUM,
            "https://arb1.arbitrum.io/rpc",
            2,
        )
        .expect("live Arbitrum Railgun tree #2 root must match on-chain rootHistory");
        assert!(tree.next_leaf_index >= 11_400);
        let shield = tree
            .shields
            .iter()
            .find(|s| s.leaf_index == 11343)
            .expect("shield #11343 present");
        let ppoi = fetch_live_ppoi_snapshot_for_shield(
            DEFAULT_PPOI_AGGREGATOR_URL,
            CHAIN_ID_ARBITRUM,
            2,
            11343,
            shield.commitment_hash,
            shield.npk,
        )
        .expect("live PPOI query");
        assert!(ppoi.clean_leaf_indices.contains(&11343));
        assert!(ppoi.flagged_leaf_indices.is_empty());
    }
}
