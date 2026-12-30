//! Live multi-replica Oasis ROFL background daemon loop:
//! 1. Polls Oasis Sapphire `NeatJobQueue.getPendingJobs(0, 50)` (and crash-recovers across restarts).
//! 2. Watches counterfactual `predicted_forwarder` Native USDC balance and autonomously signs &
//!    broadcasts `ShieldForwarderFactory.deployAndShield(p, neat_ingress_submitter_addr)` strictly
//!    using the dedicated ingress submitter EOA (`neat-ingress-submitter-v2`).
//! 3. Syncs live Railgun `V2_PoseidonMerkle` commitments via QuickSync Subsquid, verifies on-chain
//!    `rootHistory(treeNumber, root)`, and enforces the fail-closed live Railgun PPOI clean-set gate
//!    (`ppoi_pois_per_list` against `POI_REQUIRED_LISTS`).
//! 4. Runs sub-second `01x02.wasm` + `01x02.zkey` Groth16 proving in a blocking threadpool, signs &
//!    broadcasts Arbitrum `RailgunSmartWallet.transact(...)` -> waits `exit_jitter_secs` -> broadcasts
//!    `NeatExitRouter.executeWithAuth(...)` (strictly for `CleanModeB`) using the independent egress
//!    submitter EOA (`neat-egress-submitter-v2`), and finalizes on Sapphire via `rofl-appd`
//!    `NeatJobQueue.claimAndComplete(jobId, status)` (`gas_limit: 2_500_000`) with strict receipt &
//!    on-chain `getJobStatus` transition verification.
//!
//! Zero-PII invariant: every log line passes through `AuditLogger` (8-hex-char job prefix + static code).

use crate::appd::{EnclaveKeys, RoflAppdClient};
use crate::crypto::{
    derive_origin_recovery_signing_key, open_job_payload, RoflJobPayload,
};
use crate::evm_tx::{
    evm_rpc_call, parse_rpc_urls, select_healthy_rpc_url, send_signed_eip1559_tx_split_rpc,
};
use crate::logging::AuditLogger;
use crate::policy::{validate_enclave_job_policy, EnclavePolicy};
use crate::queue::{
    decode_job_status_return, decode_pending_jobs_return, encode_batch_claim_and_complete_calldata,
    encode_get_job_status_calldata, encode_get_pending_jobs_calldata,
    encode_is_read_auth_initialized_calldata, encode_set_read_auth_hash_calldata,
    is_nullifier_spent_on_chain, poll_sapphire_pending_jobs, query_sapphire_job_status_rpc,
    PendingQueueJob, QUEUE_STATUS_ABORTED_TO_ORIGIN, QUEUE_STATUS_COMPLETED,
    SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT,
};
use crate::router::{
    build_compliance_refund_to_origin_solana_calldata, encode_emergency_refund_calldata,
    query_erc20_balance, ShieldParamsAbi,
};
use crate::solana_screen::{
    decode_solana_address_bytes32, SolanaOriginDecision, SolanaScreeningEngine,
};
use crate::worker::{
    compute_effective_dwell_unix, evaluate_ingress_shield_watcher, process_sealed_job_leg,
    sample_per_job_replica_stagger_secs, IngressWatchOutcome, RoflJobOutcome, RoflProverEngine,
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

/// Built-in immutable multi-RPC fallback lists so an admin-burned ROFL enclave survives any
/// single public RPC outage or rate-limit across Oasis Sapphire, Arbitrum One, and Ethereum L1.
pub const SAPPHIRE_MAINNET_RPC_FALLBACKS: &[&str] = &[
    "https://sapphire.oasis.io",
    "https://1rpc.io/oasis/sapphire",
];
pub const SAPPHIRE_TESTNET_RPC_FALLBACKS: &[&str] = &[
    "https://testnet.sapphire.oasis.io",
    "https://testnet.sapphire.oasis.dev",
];
pub const ARBITRUM_RPC_FALLBACKS: &[&str] = &[
    "https://arb1.arbitrum.io/rpc",
    "https://arbitrum-one-rpc.publicnode.com",
    "https://arbitrum.drpc.org",
    "https://1rpc.io/arb",
];
pub const ETHEREUM_RPC_FALLBACKS: &[&str] = &[
    "https://ethereum-rpc.publicnode.com",
    "https://eth.drpc.org",
    "https://1rpc.io/eth",
    "https://eth.llamarpc.com",
];
pub const ETHEREUM_PRIVATE_RPC_FALLBACKS: &[&str] = &[
    "https://rpc.flashbots.net/fast",
    "https://rpc.mevblocker.io/fast",
    "https://ethereum-rpc.publicnode.com",
];

fn sapphire_rpc_candidates(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let fallbacks = if trimmed.contains("testnet") {
        SAPPHIRE_TESTNET_RPC_FALLBACKS
    } else if trimmed.contains("sapphire.oasis.io") || trimmed.contains("1rpc.io/oasis/sapphire") {
        SAPPHIRE_MAINNET_RPC_FALLBACKS
    } else {
        &[]
    };
    parse_rpc_urls(trimmed, fallbacks)
}

/// Runtime configuration for the autonomous ROFL enclave daemon loop.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub sapphire_rpc_url: String,
    pub sapphire_job_queue: String,
    pub arb_rpc_url: String,
    pub eth_rpc_url: String,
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
    shielded_usdc: u128,
}

#[derive(Debug, Clone)]
struct PendingExitState {
    chain_id: u64,
    leg_index: usize,
    total_legs: usize,
    read_rpc_url: String,
    submit_rpc_url: String,
    token_hex: String,
    exit_eoa: [u8; 20],
    transact_confirmed_unix: u64,
    exit_jitter_secs: u64,
    exit_router_addr: [u8; 20],
    exit_router_calldata: Vec<u8>,
    exit_confirmed: bool,
    sapphire_final_status: u8,
}

/// Coarse 15-minute UTC epoch boundary (`:00`, `:15`, `:30`, `:45` UTC) for batched Sapphire
/// `batchClaimAndComplete` finalization so individual job completion timestamps never leak.
pub const SAPPHIRE_FINALIZE_EPOCH_SECS: u64 = 900;
/// Maximum jobs finalized per single `batchClaimAndComplete` tx (well within Sapphire 15M block gas cap).
pub const SAPPHIRE_BATCH_FINALIZE_MAX_ITEMS: usize = 8;

#[derive(Debug, Default)]
struct JobRuntimeState {
    per_job_stagger_secs: Option<u64>,
    first_seen_funded_unix: Option<u64>,
    shield: Option<LiveShieldInfo>,
    solana_origin_blocked: bool,
    blocked_return_solana_wallet: Option<String>,
    current_leg_index: usize,
    pending_exit: Option<PendingExitState>,
    awaiting_batch_finalize: bool,
}

/// Returns `true` if `addr` already has deployed bytecode on-chain (e.g., a peer replica already
/// deployed this counterfactual `ShieldForwarder`).
fn contract_has_code(rpc_url: &str, addr: [u8; 20]) -> Result<bool, String> {
    let addr_hex = format!("0x{}", hex::encode(addr));
    let code = evm_rpc_call(rpc_url, "eth_getCode", serde_json::json!([addr_hex, "latest"]))?;
    let hex_str = code.as_str().unwrap_or("0x");
    Ok(hex_str.len() > 2 && hex_str != "0x0")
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
        r#"{{ commitments(where: {{ treeNumber_eq: {tree_number}, commitmentType_eq: ShieldCommitment }}, limit: 1000, orderBy: treePosition_DESC) {{ treeNumber treePosition blockTimestamp ... on ShieldCommitment {{ preimage {{ npk value }} }} }} }}"#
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
    let shielded_usdc = c
        .pointer("/preimage/value")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<u128>().ok())
        .unwrap_or(0);
    Ok(Some(LiveShieldInfo {
        tree_number: found_tree,
        block_timestamp,
        shielded_usdc,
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
    expected_shielded_usdc: u128,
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
    // Read exact shielded net USDC from the ERC-20 Transfer(..., to = RAILGUN_SMART_WALLET) log if present
    let transfer_topic = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
    let token_hex = format!("0x{}", hex::encode(token_addr));
    let rg_topic = format!(
        "0x000000000000000000000000{}",
        RAILGUN_SMART_WALLET_HEX
            .strip_prefix("0x")
            .unwrap_or(RAILGUN_SMART_WALLET_HEX)
            .to_lowercase()
    );
    let actual_usdc = rcpt["logs"]
        .as_array()
        .and_then(|logs| {
            logs.iter().find(|l| {
                l["address"]
                    .as_str()
                    .map(|a| a.eq_ignore_ascii_case(&token_hex))
                    .unwrap_or(false)
                    && l["topics"][0]
                        .as_str()
                        .map(|t| t.eq_ignore_ascii_case(transfer_topic))
                        .unwrap_or(false)
                    && l["topics"][2]
                        .as_str()
                        .map(|t| t.eq_ignore_ascii_case(&rg_topic))
                        .unwrap_or(false)
            })
        })
        .and_then(|l| l["data"].as_str())
        .and_then(|h| u128::from_str_radix(h.strip_prefix("0x").unwrap_or(h), 16).ok())
        .filter(|&v| v > 0)
        .unwrap_or(expected_shielded_usdc);
    let _ = expected_npk;
    Ok(LiveShieldInfo {
        tree_number,
        block_timestamp,
        shielded_usdc: actual_usdc,
    })
}

/// Ensure the attested ROFL enclave's confidential read-auth hash is registered write-once on
/// `NeatJobQueue.setReadAuthHash(keccak256(authToken))` so public RPC callers cannot scrape pending jobs.
async fn ensure_sapphire_read_auth_initialized(
    cfg: &DaemonConfig,
    appd: &RoflAppdClient,
    keys: &EnclaveKeys,
    logger: &AuditLogger,
) -> Result<(), String> {
    let Ok(q_addr) = parse_evm_address(&cfg.sapphire_job_queue) else {
        return Ok(());
    };
    let chk_cd = encode_is_read_auth_initialized_calldata();

    let check_initialized = || async {
        if let Ok(raw) = appd.query_sapphire_evm_call(q_addr, &chk_cd, 500_000).await {
            if raw.len() >= 32 {
                return Ok::<bool, String>(raw[31] == 1);
            }
        }
        let rpcs = sapphire_rpc_candidates(&cfg.sapphire_rpc_url);
        let qaddr = cfg.sapphire_job_queue.clone();
        let cd_hex = format!("0x{}", hex::encode(&chk_cd));
        for rpc in rpcs {
            let q = qaddr.clone();
            let d = cd_hex.clone();
            if let Ok(Ok(res_hex)) =
                tokio::task::spawn_blocking(move || eth_call_raw(&rpc, &q, &d)).await
            {
                if let Ok(raw) = hex::decode(res_hex.strip_prefix("0x").unwrap_or(&res_hex)) {
                    if raw.len() >= 32 {
                        return Ok(raw[31] == 1);
                    }
                }
            }
        }
        Err("sapphire_read_auth_check_failed".to_string())
    };

    if appd.is_local_dev_mock() && cfg.sapphire_rpc_url.trim().is_empty() {
        return Ok(());
    }

    match check_initialized().await {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => {
            logger.log("0x00000000", 0, "sapphire_read_auth_check", &e);
            return Err(e);
        }
    }

    let auth_hash = keys.queue_read_auth_hash();
    let set_cd = encode_set_read_auth_hash_calldata(&auth_hash);
    let set_hex = format!("0x{}", hex::encode(&set_cd));
    match appd
        .submit_authenticated_sapphire_tx(&cfg.sapphire_job_queue, &set_hex, 500_000)
        .await
    {
        Ok(_) => {
            if check_initialized().await.unwrap_or(false) {
                logger.log("0x00000000", 0, "sapphire_read_auth", "initialized");
                return Ok(());
            }
            logger.log("0x00000000", 0, "sapphire_read_auth_error", "not_initialized_after_tx");
            Err("not_initialized_after_tx".to_string())
        }
        Err(e) => {
            // If a peer replica won the race, verify on-chain initialization succeeded
            if check_initialized().await.unwrap_or(false) {
                logger.log("0x00000000", 0, "sapphire_read_auth", "peer_initialized");
                return Ok(());
            }
            logger.log("0x00000000", 0, "sapphire_read_auth_error", &e);
            Err(e)
        }
    }
}

async fn fetch_pending_jobs_resilient(
    cfg: &DaemonConfig,
    appd: &RoflAppdClient,
    keys: &EnclaveKeys,
    relayed_jobs: &Arc<Mutex<Vec<PendingQueueJob>>>,
    logger: &AuditLogger,
) -> Vec<PendingQueueJob> {
    let mut by_id: HashMap<[u8; 32], PendingQueueJob> = HashMap::new();
    let auth_token = keys.queue_read_auth_token();
    let mut fetched_from_chain = false;

    // 1. Primary: paginated direct local TDX host node query via `rofl-appd` POST /rofl/v1/query (`evm.SimulateCall`)
    const PAGE_SIZE: u64 = 50;
    const MAX_PAGES: u64 = 16;
    if let Ok(q_addr) = parse_evm_address(&cfg.sapphire_job_queue) {
        let mut offset = 0u64;
        for _ in 0..MAX_PAGES {
            let cd = encode_get_pending_jobs_calldata(&auth_token, offset, PAGE_SIZE);
            match appd.query_sapphire_evm_call(q_addr, &cd, 10_000_000).await {
                Ok(raw) => match decode_pending_jobs_return(&raw) {
                    Ok(list) => {
                        let count = list.len() as u64;
                        for j in list {
                            by_id.insert(j.job_id, j);
                        }
                        fetched_from_chain = true;
                        if count < PAGE_SIZE {
                            break;
                        }
                        offset += count;
                    }
                    Err(e) => {
                        logger.log("0x00000000", 0, "sapphire_appd_decode", &e);
                        break;
                    }
                },
                Err(e) if e != "appd_query_mock_unavailable" => {
                    logger.log("0x00000000", 0, "sapphire_appd_query", &e);
                    break;
                }
                Err(_) => break,
            }
        }
    }

    // 2. Fallback: paginated resilient TLS-encrypted Sapphire JSON-RPC endpoints (`eth_call` is off-chain/ephemeral)
    if !fetched_from_chain {
        let rpcs = sapphire_rpc_candidates(&cfg.sapphire_rpc_url);
        let qaddr = cfg.sapphire_job_queue.clone();
        'rpc_loop: for rpc in rpcs {
            let mut offset = 0u64;
            let mut any_ok = false;
            for _ in 0..MAX_PAGES {
                let q = qaddr.clone();
                let rpc_c = rpc.clone();
                let res = tokio::task::spawn_blocking(move || {
                    poll_sapphire_pending_jobs(&rpc_c, &q, &auth_token, offset, PAGE_SIZE)
                })
                .await;
                match res {
                    Ok(Ok(list)) => {
                        any_ok = true;
                        let count = list.len() as u64;
                        for j in list {
                            by_id.insert(j.job_id, j);
                        }
                        if count < PAGE_SIZE {
                            break 'rpc_loop;
                        }
                        offset += count;
                    }
                    Ok(Err(e)) => {
                        logger.log("0x00000000", 0, "sapphire_poll", &e);
                        if any_ok {
                            break 'rpc_loop;
                        }
                        break;
                    }
                    Err(_) => {
                        logger.log("0x00000000", 0, "sapphire_poll", "join_error");
                        break;
                    }
                }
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

/// Batch-finalize completed/aborted jobs on Oasis Sapphire in one encrypted `batchClaimAndComplete`
/// transaction and verify each job's on-chain `getJobStatus` transitioned out of `PENDING`.
pub async fn finalize_sapphire_batch_verified(
    sapphire_rpc_url: &str,
    queue_contract_hex: &str,
    appd: &RoflAppdClient,
    items: &[([u8; 32], u64, u8)],
    logger: &AuditLogger,
) -> Result<Vec<[u8; 32]>, String> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut confirmed_ids: Vec<[u8; 32]> = Vec::new();
    let mut to_submit: Vec<([u8; 32], u64, u8)> = Vec::new();

    for &(job_id, cid, expected_status) in items {
        if !appd.is_local_dev_mock() || !sapphire_rpc_url.trim().is_empty() {
            if let Ok(st) = fetch_sapphire_job_status_resilient(
                sapphire_rpc_url,
                queue_contract_hex,
                appd,
                &job_id,
            )
            .await
            {
                if st == QUEUE_STATUS_COMPLETED || st == QUEUE_STATUS_ABORTED_TO_ORIGIN {
                    confirmed_ids.push(job_id);
                    continue;
                }
            }
        }
        to_submit.push((job_id, cid, expected_status));
    }

    if to_submit.is_empty() {
        return Ok(confirmed_ids);
    }

    let pairs: Vec<([u8; 32], u8)> = to_submit.iter().map(|&(id, _, st)| (id, st)).collect();
    let cd = encode_batch_claim_and_complete_calldata(&pairs);
    let cd_hex = format!("0x{}", hex::encode(&cd));

    if let Err(code) = appd
        .submit_authenticated_sapphire_tx(
            queue_contract_hex,
            &cd_hex,
            SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT,
        )
        .await
    {
        logger.log("0x00000000", 0, "sapphire_batch_finalize_error", &code);
        return Err(code);
    }

    if appd.is_local_dev_mock() && sapphire_rpc_url.trim().is_empty() {
        for (job_id, cid, _) in to_submit {
            let hex_id = format!("0x{}", hex::encode(job_id));
            logger.log(&hex_id, cid, "sapphire_finalize", "batch_completed");
            confirmed_ids.push(job_id);
        }
        return Ok(confirmed_ids);
    }

    for (job_id, cid, _) in to_submit {
        let mut settled = false;
        for attempt in 0..3u8 {
            if let Ok(st) = fetch_sapphire_job_status_resilient(
                sapphire_rpc_url,
                queue_contract_hex,
                appd,
                &job_id,
            )
            .await
            {
                if st == QUEUE_STATUS_COMPLETED || st == QUEUE_STATUS_ABORTED_TO_ORIGIN {
                    settled = true;
                    break;
                }
            }
            if attempt < 2 {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        if settled {
            let hex_id = format!("0x{}", hex::encode(job_id));
            logger.log(&hex_id, cid, "sapphire_finalize", "batch_completed");
            confirmed_ids.push(job_id);
        }
    }

    Ok(confirmed_ids)
}

/// Spawn the autonomous multi-replica Sapphire/Arbitrum enclave worker daemon loop.
pub fn spawn_worker_loop(
    cfg: DaemonConfig,
    appd: RoflAppdClient,
    keys: Arc<EnclaveKeys>,
    engine: Arc<RoflProverEngine>,
    solana_screen: Arc<SolanaScreeningEngine>,
    relayed_jobs: Arc<Mutex<Vec<PendingQueueJob>>>,
    logger: AuditLogger,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut states: HashMap<[u8; 32], JobRuntimeState> = HashMap::new();
        let mut finalized_ids: HashSet<[u8; 32]> = HashSet::new();
        // job_id -> (chain_id, final_status, enqueued_epoch)
        let mut pending_finalizations: HashMap<[u8; 32], (u64, u8, u64)> = HashMap::new();
        let mut read_auth_ready = false;
        logger.log("0x00000000", 0, "daemon", "started");

        loop {
            if !read_auth_ready
                && ensure_sapphire_read_auth_initialized(&cfg, &appd, &keys, &logger)
                    .await
                    .is_ok()
            {
                read_auth_ready = true;
            }

            let jobs = fetch_pending_jobs_resilient(&cfg, &appd, &keys, &relayed_jobs, &logger).await;

            // Prune in-memory state for jobs already finalized on Sapphire
            let active_ids: HashSet<[u8; 32]> = jobs.iter().map(|j| j.job_id).collect();
            states.retain(|id, _| active_ids.contains(id));
            pending_finalizations.retain(|id, _| active_ids.contains(id));

            for pending in jobs {
                if finalized_ids.contains(&pending.job_id)
                    || pending_finalizations.contains_key(&pending.job_id)
                {
                    continue;
                }
                let job_id_hex = pending.job_id_hex();
                let st = states.entry(pending.job_id).or_default();
                if st.awaiting_batch_finalize {
                    continue;
                }

                match tick_single_job(
                    &cfg,
                    &appd,
                    &keys,
                    &engine,
                    &solana_screen,
                    &pending,
                    st,
                    &logger,
                )
                .await
                {
                    Ok(Some((cid, final_status))) => {
                        st.awaiting_batch_finalize = true;
                        let epoch = now_unix() / SAPPHIRE_FINALIZE_EPOCH_SECS;
                        pending_finalizations.insert(pending.job_id, (cid, final_status, epoch));
                        logger.log(&job_id_hex, cid, "sapphire_finalize", "queued_for_epoch_batch");
                    }
                    Ok(None) => {}
                    Err(code) => {
                        logger.log(&job_id_hex, 0, "job_tick", &code);
                    }
                }
            }

            // Flush queued finalizations in ONE coarse 15-minute UTC epoch `batchClaimAndComplete` tx
            // (zero individual exit-to-Sapphire timestamp correlation).
            if !pending_finalizations.is_empty() {
                let now = now_unix();
                let cur_epoch = now / SAPPHIRE_FINALIZE_EPOCH_SECS;
                let oldest_epoch = pending_finalizations
                    .values()
                    .map(|&(_, _, ep)| ep)
                    .min()
                    .unwrap_or(cur_epoch);
                let replica_offset = (cfg.replica_index as u64).saturating_mul(15);
                let epoch_boundary_reached = cur_epoch > oldest_epoch
                    && (now % SAPPHIRE_FINALIZE_EPOCH_SECS) >= replica_offset;
                let batch_full =
                    pending_finalizations.len() >= SAPPHIRE_BATCH_FINALIZE_MAX_ITEMS;

                if epoch_boundary_reached || batch_full {
                    let mut batch: Vec<([u8; 32], u64, u8)> = pending_finalizations
                        .iter()
                        .map(|(&id, &(cid, st, _))| (id, cid, st))
                        .collect();
                    batch.sort_by_key(|&(id, _, _)| id);
                    batch.truncate(SAPPHIRE_BATCH_FINALIZE_MAX_ITEMS);

                    if let Ok(done_ids) = finalize_sapphire_batch_verified(
                        &cfg.sapphire_rpc_url,
                        &cfg.sapphire_job_queue,
                        &appd,
                        &batch,
                        &logger,
                    )
                    .await
                    {
                        for id in done_ids {
                            finalized_ids.insert(id);
                            pending_finalizations.remove(&id);
                            if let Ok(mut q) = relayed_jobs.lock() {
                                q.retain(|j| j.job_id != id);
                            }
                        }
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(cfg.poll_interval_secs)).await;
        }
    })
}

/// Query on-chain `NeatJobQueue.getJobStatus(jobId)` via local `rofl-appd` `evm.SimulateCall`
/// first, falling back to public Sapphire JSON-RPC endpoints.
async fn fetch_sapphire_job_status_resilient(
    sapphire_rpc_url: &str,
    queue_contract_hex: &str,
    appd: &RoflAppdClient,
    job_id: &[u8; 32],
) -> Result<u8, String> {
    if let Ok(q_addr) = parse_evm_address(queue_contract_hex) {
        let cd = encode_get_job_status_calldata(job_id);
        match appd.query_sapphire_evm_call(q_addr, &cd, 1_000_000).await {
            Ok(raw) => {
                let (st, _) = decode_job_status_return(&raw)?;
                return Ok(st);
            }
            Err(e) if e == "appd_query_mock_unavailable" => {}
            Err(_) => {}
        }
    }

    if sapphire_rpc_url.trim().is_empty() {
        return Err("sapphire_status_query_failed".to_string());
    }

    let rpcs = sapphire_rpc_candidates(sapphire_rpc_url);
    let qaddr = queue_contract_hex.to_string();
    let id = *job_id;
    for rpc in rpcs {
        let q = qaddr.clone();
        let res =
            tokio::task::spawn_blocking(move || query_sapphire_job_status_rpc(&rpc, &q, &id))
                .await;
        if let Ok(Ok((st, _))) = res {
            return Ok(st);
        }
    }
    Err("sapphire_status_query_failed".to_string())
}

/// Decision when a replica observes that a peer replica already nullified the Railgun note on-chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerNullifiedAction {
    /// `exitEOA` is already drained (peer completed `NeatExitRouter.executeWithAuth` or aborted to origin).
    FinalizeSapphire,
    /// `exitEOA` still holds `>= tranche_usdc` (peer is sleeping on its 2–15m exit jitter);
    /// do NOT finalize Sapphire yet — arm a backup exit timer (`exit_jitter + 60s`).
    ArmBackupExit { backup_delay_secs: u64 },
}

/// Decide whether an `AlreadyNullifiedByPeerReplica` job is ready to finalize on Sapphire
/// or still awaiting `NeatExitRouter.executeWithAuth` during the peer's exit-jitter window.
pub fn decide_peer_nullified_action(
    exit_eoa_usdc_balance: u128,
    tranche_usdc: u128,
    exit_jitter_secs: u64,
) -> PeerNullifiedAction {
    if exit_eoa_usdc_balance > 0 && exit_eoa_usdc_balance >= tranche_usdc {
        PeerNullifiedAction::ArmBackupExit {
            backup_delay_secs: exit_jitter_secs.saturating_add(60),
        }
    } else {
        PeerNullifiedAction::FinalizeSapphire
    }
}

/// Submit `NeatJobQueue.claimAndComplete` with `SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT` (`2_500_000`),
/// inspect `SignAndSubmitResponse` for revert/failure, AND verify on-chain `getJobStatus(jobId)`
/// transitioned to `expected_status` (`COMPLETED` or `ABORTED_TO_ORIGIN`).
///
/// Never emits a success log unless BOTH receipt check and on-chain status transition confirm.
#[allow(clippy::too_many_arguments)]
pub async fn finalize_sapphire_job_verified(
    sapphire_rpc_url: &str,
    queue_contract_hex: &str,
    appd: &RoflAppdClient,
    job_id: &[u8; 32],
    chain_id: u64,
    claim_calldata: &[u8],
    expected_status: u8,
    success_code: &str,
    logger: &AuditLogger,
) -> Result<(), String> {
    let job_id_hex = format!("0x{}", hex::encode(job_id));
    let claim_hex = format!("0x{}", hex::encode(claim_calldata));

    // Multi-replica dedup: if a peer replica already finalized this job on Sapphire, skip duplicate tx.
    if !appd.is_local_dev_mock() || !sapphire_rpc_url.trim().is_empty() {
        if let Ok(st) =
            fetch_sapphire_job_status_resilient(sapphire_rpc_url, queue_contract_hex, appd, job_id)
                .await
        {
            if st == QUEUE_STATUS_COMPLETED || st == QUEUE_STATUS_ABORTED_TO_ORIGIN {
                logger.log(&job_id_hex, chain_id, "sapphire_finalize", success_code);
                return Ok(());
            }
        }
    }

    if let Err(code) = appd
        .submit_authenticated_sapphire_tx(
            queue_contract_hex,
            &claim_hex,
            SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT,
        )
        .await
    {
        logger.log(&job_id_hex, chain_id, "sapphire_finalize_error", &code);
        return Err(code);
    }

    // In pure unit-test `--local-dev-mock` mode without an external Sapphire RPC, skip chain read-back.
    if appd.is_local_dev_mock() && sapphire_rpc_url.trim().is_empty() {
        logger.log(&job_id_hex, chain_id, "sapphire_finalize", success_code);
        return Ok(());
    }

    // Verify on-chain `getJobStatus(jobId)` actually transitioned out of PENDING (1) to `expected_status`
    let mut last_status: Option<u8> = None;
    for attempt in 0..3u8 {
        if let Ok(st) =
            fetch_sapphire_job_status_resilient(sapphire_rpc_url, queue_contract_hex, appd, job_id)
                .await
        {
            last_status = Some(st);
            if st == expected_status {
                logger.log(&job_id_hex, chain_id, "sapphire_finalize", success_code);
                return Ok(());
            }
        }
        if attempt < 2 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    let err_code = match last_status {
        Some(1) => "sapphire_status_still_pending",
        Some(_) => "sapphire_status_mismatch",
        None => "sapphire_status_verify_failed",
    };
    logger.log(&job_id_hex, chain_id, "sapphire_finalize_error", err_code);
    Err(err_code.to_string())
}

fn parse_shield_params_abi_for_refund(
    sf: &crate::crypto::ShieldForwarderJob,
) -> Result<([u8; 20], ShieldParamsAbi), String> {
    let factory = parse_evm_address(&sf.factory_addr).map_err(|_| "bad_factory_addr".to_string())?;
    let npk = neat_coprover::config::parse_bytes32(&sf.npk).map_err(|_| "bad_npk".to_string())?;
    let b0 = neat_coprover::config::parse_bytes32(&sf.encrypted_bundle[0])
        .map_err(|_| "bad_bundle0".to_string())?;
    let b1 = neat_coprover::config::parse_bytes32(&sf.encrypted_bundle[1])
        .map_err(|_| "bad_bundle1".to_string())?;
    let b2 = neat_coprover::config::parse_bytes32(&sf.encrypted_bundle[2])
        .map_err(|_| "bad_bundle2".to_string())?;
    let shield_key = neat_coprover::config::parse_bytes32(&sf.shield_key)
        .map_err(|_| "bad_shield_key".to_string())?;
    let recovery_addr =
        parse_evm_address(&sf.recovery_addr).map_err(|_| "bad_recovery_addr".to_string())?;
    Ok((
        factory,
        ShieldParamsAbi {
            npk,
            encrypted_bundle: [b0, b1, b2],
            shield_key,
            recovery_addr,
            refund_after: sf.refund_after,
            max_keeper_tip_usdc: sf.max_keeper_tip_usdc,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn bridge_origin_recovery_usdc_back_to_solana(
    job: &RoflJobPayload,
    job_id: &[u8; 32],
    cid: u64,
    read_rpc_url: &str,
    submit_rpc_url: &str,
    keys: &Arc<EnclaveKeys>,
    solana_screen: &Arc<SolanaScreeningEngine>,
    cached_return_solana_wallet: Option<&str>,
    job_id_hex: &str,
    logger: &AuditLogger,
) -> Result<(), String> {
    let origin_eoa =
        parse_evm_address(&job.unshield_to_origin_addr).map_err(|_| "bad_origin_eoa".to_string())?;
    let normal_exit_eoa =
        parse_evm_address(&job.exit_eoa).map_err(|_| "bad_exit_eoa".to_string())?;
    let token_addr = parse_evm_address(&job.token).map_err(|_| "bad_token_addr".to_string())?;
    let router_addr = parse_evm_address(&job.exit_params.exit_router_contract)
        .map_err(|_| "bad_router_addr".to_string())?;

    let read_rpc_bal = read_rpc_url.to_string();
    let tok_bal = job.token.clone();
    let origin_bal = tokio::task::spawn_blocking(move || {
        query_erc20_balance(&read_rpc_bal, &tok_bal, origin_eoa)
    })
    .await
    .map_err(|_| "origin_bal_join_err".to_string())??;

    if origin_bal == 0 {
        return Ok(());
    }

    // Resolve the actual on-chain Solana sender wallet to return the funds to
    let return_sol = if let Some(cached) = cached_return_solana_wallet {
        cached.to_string()
    } else {
        let eng = solana_screen.clone();
        let dep = job.solana_deposit_address.clone();
        let src = job.solana_source_wallet.clone();
        tokio::task::spawn_blocking(move || {
            eng.resolve_primary_solana_sender(dep.as_deref(), src.as_deref())
        })
        .await
        .map_err(|_| "origin_sol_resolve_join_err".to_string())?
        .ok_or_else(|| "missing_return_solana_wallet".to_string())?
    };

    let origin_sol_bytes32 =
        decode_solana_address_bytes32(&return_sol).map_err(|e| e.to_string())?;
    let split_seed = job
        .split_seed_hex
        .as_deref()
        .ok_or_else(|| "missing_split_seed_for_refund".to_string())?;
    let (origin_sk, _) =
        derive_origin_recovery_signing_key(split_seed).map_err(|e| e.to_string())?;
    let forbidden_dests = job.all_destination_solana_wallets_bytes32();
    let max_tip = job
        .shield_forwarder
        .as_ref()
        .map(|sf| sf.max_keeper_tip_usdc)
        .unwrap_or(job.exit_params.keeper_tip_usdc);
    let now = now_unix();

    let refund_bridge_cd = build_compliance_refund_to_origin_solana_calldata(
        cid,
        token_addr,
        router_addr,
        job_id,
        &origin_sk,
        origin_eoa,
        normal_exit_eoa,
        origin_bal,
        max_tip,
        origin_sol_bytes32,
        &forbidden_dests,
        now,
    )
    .map_err(|e| e.to_string())?;

    let read_rpc_tx = read_rpc_url.to_string();
    let submit_rpc_tx = submit_rpc_url.to_string();
    let tok_recheck = job.token.clone();
    // Use `ingress_submitter` for transparent origin refunds (keeps `egress_submitter` strictly
    // isolated for clean Railgun privacy exits).
    let sk = keys.ingress_submitter_signing_key()?;
    let sender = keys.ingress_submitter_evm_address;
    logger.log(job_id_hex, cid, "refund_to_solana", "broadcast");
    let bridged = tokio::task::spawn_blocking(move || {
        if query_erc20_balance(&read_rpc_tx, &tok_recheck, origin_eoa)? == 0 {
            return Ok::<bool, String>(false);
        }
        send_signed_eip1559_tx_split_rpc(
            &read_rpc_tx,
            &submit_rpc_tx,
            cid,
            &sk,
            sender,
            router_addr,
            refund_bridge_cd,
            500_000,
        )?;
        Ok(true)
    })
    .await
    .map_err(|_| "refund_bridge_join_err".to_string())??;

    if bridged {
        logger.log(job_id_hex, cid, "refund_to_solana", "confirmed");
    } else {
        logger.log(job_id_hex, cid, "refund_to_solana", "peer_already_refunded");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn maybe_broadcast_emergency_refund(
    sf: &crate::crypto::ShieldForwarderJob,
    obs_bal: u128,
    cid: u64,
    read_rpc_url: &str,
    submit_rpc_url: &str,
    token_hex: &str,
    fwd_addr: [u8; 20],
    keys: &Arc<EnclaveKeys>,
    job_id_hex: &str,
    logger: &AuditLogger,
) -> Result<(), String> {
    if obs_bal == 0 {
        return Ok(());
    }
    let (factory_addr, params_abi) = parse_shield_params_abi_for_refund(sf)?;
    let refund_cd = encode_emergency_refund_calldata(&params_abi);
    let read_rpc_tx = read_rpc_url.to_string();
    let submit_rpc_tx = submit_rpc_url.to_string();
    let tok_recheck = token_hex.to_string();
    let sk = keys.ingress_submitter_signing_key()?;
    let sender = keys.ingress_submitter_evm_address;
    logger.log(job_id_hex, cid, "emergency_refund", "broadcast");
    let refunded = tokio::task::spawn_blocking(move || {
        if query_erc20_balance(&read_rpc_tx, &tok_recheck, fwd_addr)? == 0 {
            return Ok::<bool, String>(false);
        }
        send_signed_eip1559_tx_split_rpc(
            &read_rpc_tx,
            &submit_rpc_tx,
            cid,
            &sk,
            sender,
            factory_addr,
            refund_cd,
            500_000,
        )?;
        Ok(true)
    })
    .await
    .map_err(|_| "refund_join_err".to_string())??;
    if refunded {
        logger.log(job_id_hex, cid, "emergency_refund", "confirmed");
    } else {
        logger.log(job_id_hex, cid, "emergency_refund", "peer_already_refunded");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn tick_single_job(
    cfg: &DaemonConfig,
    appd: &RoflAppdClient,
    keys: &Arc<EnclaveKeys>,
    engine: &Arc<RoflProverEngine>,
    solana_screen: &Arc<SolanaScreeningEngine>,
    pending: &PendingQueueJob,
    st: &mut JobRuntimeState,
    logger: &AuditLogger,
) -> Result<Option<(u64, u8)>, String> {
    let job_id_hex = pending.job_id_hex();
    let now = now_unix();
    let job_stagger = *st
        .per_job_stagger_secs
        .get_or_insert_with(|| sample_per_job_replica_stagger_secs(cfg.replica_index));

    // Phase 3: If `RailgunSmartWallet.transact` already settled, finish exit jitter + `NeatExitRouter`
    // (strictly using `egress_submitter`) + queue for coarse 15-min UTC epoch `batchClaimAndComplete`.
    if let Some(ref mut exit_st) = st.pending_exit {
        let ready_at = exit_st
            .transact_confirmed_unix
            .saturating_add(exit_st.exit_jitter_secs)
            .saturating_add(job_stagger);
        if now < ready_at {
            return Ok(None);
        }
        let cid = exit_st.chain_id;
        // Multi-replica pre-broadcast state re-check: if a peer already finalized on Sapphire or drained exitEOA, skip duplicate broadcast
        if let Ok(sap_st) = fetch_sapphire_job_status_resilient(
            &cfg.sapphire_rpc_url,
            &cfg.sapphire_job_queue,
            appd,
            &pending.job_id,
        )
        .await
        {
            if sap_st == QUEUE_STATUS_COMPLETED || sap_st == QUEUE_STATUS_ABORTED_TO_ORIGIN {
                logger.log(&job_id_hex, cid, "sapphire_finalize", "peer_completed");
                st.pending_exit = None;
                return Ok(Some((cid, sap_st)));
            }
        }

        if !exit_st.exit_confirmed {
            let read_rpc_chk = exit_st.read_rpc_url.clone();
            let tok_chk = exit_st.token_hex.clone();
            let exit_eoa_chk = exit_st.exit_eoa;
            let remaining_bal = tokio::task::spawn_blocking(move || {
                query_erc20_balance(&read_rpc_chk, &tok_chk, exit_eoa_chk)
            })
            .await
            .map_err(|_| "exit_bal_join_err".to_string())??;
            if remaining_bal == 0 {
                logger.log(&job_id_hex, cid, "exit_router", "peer_already_exited");
                exit_st.exit_confirmed = true;
            } else {
                let read_rpc = exit_st.read_rpc_url.clone();
                let submit_rpc = exit_st.submit_rpc_url.clone();
                let sk = keys.egress_submitter_signing_key()?;
                let sender = keys.egress_submitter_evm_address;
                let to = exit_st.exit_router_addr;
                let cd = exit_st.exit_router_calldata.clone();
                logger.log(&job_id_hex, cid, "exit_router", "broadcast");
                tokio::task::spawn_blocking(move || {
                    send_signed_eip1559_tx_split_rpc(
                        &read_rpc, &submit_rpc, cid, &sk, sender, to, cd, 500_000,
                    )
                })
                .await
                .map_err(|_| "exit_join_err".to_string())??;
                logger.log(&job_id_hex, cid, "exit_router", "confirmed");
                exit_st.exit_confirmed = true;
            }
        }

        if exit_st.leg_index + 1 < exit_st.total_legs {
            let next_leg = exit_st.leg_index + 1;
            logger.log(&job_id_hex, cid, "split_leg", "advanced_next_leg");
            st.pending_exit = None;
            st.current_leg_index = next_leg;
            return Ok(None);
        }

        let final_st = exit_st.sapphire_final_status;
        st.pending_exit = None;
        return Ok(Some((cid, final_st)));
    }

    // Decrypt sealed job payload into ZeroizeOnDrop RAM & validate hard enclave policy
    let job: RoflJobPayload = open_job_payload(
        &keys.x25519_secret(),
        &pending.job_id,
        &pending.encrypted_payload,
    )?;
    let chain = validate_enclave_job_policy(&job, EnclavePolicy::default())
        .map_err(|code| code.to_string())?;
    let (read_rpc_url, submit_rpc_url) = match chain.chain_id() {
        CHAIN_ID_ARBITRUM => {
            let raw = cfg.arb_rpc_url.clone();
            let live = tokio::task::spawn_blocking(move || {
                select_healthy_rpc_url(&raw, ARBITRUM_RPC_FALLBACKS)
            })
            .await
            .map_err(|_| "rpc_probe_join_err".to_string())?;
            let submit_list = parse_rpc_urls(&cfg.arb_rpc_url, ARBITRUM_RPC_FALLBACKS).join(",");
            (live, submit_list)
        }
        CHAIN_ID_ETHEREUM => {
            let raw = cfg.eth_rpc_url.clone();
            let live = tokio::task::spawn_blocking(move || {
                select_healthy_rpc_url(&raw, ETHEREUM_RPC_FALLBACKS)
            })
            .await
            .map_err(|_| "rpc_probe_join_err".to_string())?;
            let submit_list =
                parse_rpc_urls(&cfg.eth_private_rpc_url, ETHEREUM_PRIVATE_RPC_FALLBACKS).join(",");
            (live, submit_list)
        }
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
            let rpc_bal = read_rpc_url.clone();
            let (obs_bal, live_fee_bps, fwd_deployed) = tokio::task::spawn_blocking(move || {
                let bal = query_erc20_balance(&rpc_bal, &token_hex, fwd_addr)?;
                let fee = fetch_live_unshield_fee_bps(&rpc_bal)?;
                let deployed = contract_has_code(&rpc_bal, fwd_addr)?;
                Ok::<_, String>((bal, fee, deployed))
            })
            .await
            .map_err(|_| "bal_join_err".to_string())??;

            // Multi-replica dedup: if a peer replica already deployed this CREATE2 forwarder, wait for QuickSync indexing
            if fwd_deployed {
                logger.log(&job_id_hex, cid, "ingress_shield", "peer_already_deployed");
                return Ok(None);
            }

            // If this job's Solana origin was already flagged, NEVER shield into Railgun.
            // Once `sf.refund_after` elapses, autonomously execute `emergencyRefund` to
            // `originRecoveryEoa`, immediately bridge 100% of USDC straight back to the
            // sender's original Solana wallet via `NeatExitRouter.executeWithAuth`, and
            // finalize on Sapphire as `ABORTED_TO_ORIGIN`.
            if st.solana_origin_blocked {
                if now >= sf.refund_after {
                    maybe_broadcast_emergency_refund(
                        sf,
                        obs_bal,
                        cid,
                        &read_rpc_url,
                        &submit_rpc_url,
                        &job.token,
                        fwd_addr,
                        keys,
                        &job_id_hex,
                        logger,
                    )
                    .await?;
                    bridge_origin_recovery_usdc_back_to_solana(
                        &job,
                        &pending.job_id,
                        cid,
                        &read_rpc_url,
                        &submit_rpc_url,
                        keys,
                        solana_screen,
                        st.blocked_return_solana_wallet.as_deref(),
                        &job_id_hex,
                        logger,
                    )
                    .await?;
                    logger.log(&job_id_hex, cid, "sapphire_finalize", "blocked_origin_refunded_to_solana");
                    return Ok(Some((cid, QUEUE_STATUS_ABORTED_TO_ORIGIN)));
                }
                return Ok(None);
            }

            if obs_bal > sf.max_keeper_tip_usdc && st.first_seen_funded_unix.is_none() {
                st.first_seen_funded_unix = Some(now);
            }

            // Enforce per-job CSPRNG multi-replica stagger even when REPLICA_INDEX is identical across replicas
            if let Some(first_seen) = st.first_seen_funded_unix {
                if now < first_seen.saturating_add(job_stagger) {
                    return Ok(None);
                }
            }

            let rpc_chk = read_rpc_url.clone();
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
                | IngressWatchOutcome::WaitingReplicaStagger { .. } => return Ok(None),
                IngressWatchOutcome::ExpiredRefundable { .. } => {
                    maybe_broadcast_emergency_refund(
                        sf,
                        obs_bal,
                        cid,
                        &read_rpc_url,
                        &submit_rpc_url,
                        &job.token,
                        fwd_addr,
                        keys,
                        &job_id_hex,
                        logger,
                    )
                    .await?;
                    // If USDC was refunded to originRecoveryEoa, bridge it straight back to the
                    // sender's original Solana wallet (best-effort if deposit had a Solana origin).
                    if obs_bal > 0 {
                        bridge_origin_recovery_usdc_back_to_solana(
                            &job,
                            &pending.job_id,
                            cid,
                            &read_rpc_url,
                            &submit_rpc_url,
                            keys,
                            solana_screen,
                            st.blocked_return_solana_wallet.as_deref(),
                            &job_id_hex,
                            logger,
                        )
                        .await?;
                    }
                    logger.log(&job_id_hex, cid, "sapphire_finalize", "expired_finalized");
                    return Ok(Some((cid, QUEUE_STATUS_ABORTED_TO_ORIGIN)));
                }
                IngressWatchOutcome::ReadyDeployAndShield {
                    factory_addr,
                    predicted_forwarder,
                    calldata,
                    expected_shielded_usdc,
                    ..
                } => {
                    // HARD FAIL-CLOSED COMPLIANCE GATE #1 (Option A — Double Protection):
                    // Resolve the actual on-chain 0-hop + 1-hop Solana funder(s) of the job's
                    // deposit address and screen against Official OFAC SDN + GoPlus Malicious
                    // Address Security API (+ optional external KYT) BEFORE shielding into Railgun.
                    let screen_eng = solana_screen.clone();
                    let dep_addr = job.solana_deposit_address.clone();
                    let src_addr = job.solana_source_wallet.clone();
                    let screen_decision = tokio::task::spawn_blocking(move || {
                        screen_eng.screen_deposit_origin(dep_addr.as_deref(), src_addr.as_deref())
                    })
                    .await
                    .map_err(|_| "solana_screen_join_err".to_string())?;

                    match screen_decision {
                        SolanaOriginDecision::Clean => {
                            logger.log(&job_id_hex, cid, "solana_origin_screen", "clean_pass");
                        }
                        SolanaOriginDecision::BlockedFlagged {
                            reason_code,
                            return_solana_wallet,
                        } => {
                            logger.log(&job_id_hex, cid, "solana_origin_screen", reason_code);
                            st.solana_origin_blocked = true;
                            st.blocked_return_solana_wallet = return_solana_wallet;
                            if now >= sf.refund_after {
                                maybe_broadcast_emergency_refund(
                                    sf,
                                    obs_bal,
                                    cid,
                                    &read_rpc_url,
                                    &submit_rpc_url,
                                    &job.token,
                                    fwd_addr,
                                    keys,
                                    &job_id_hex,
                                    logger,
                                )
                                .await?;
                                bridge_origin_recovery_usdc_back_to_solana(
                                    &job,
                                    &pending.job_id,
                                    cid,
                                    &read_rpc_url,
                                    &submit_rpc_url,
                                    keys,
                                    solana_screen,
                                    st.blocked_return_solana_wallet.as_deref(),
                                    &job_id_hex,
                                    logger,
                                )
                                .await?;
                                logger.log(&job_id_hex, cid, "sapphire_finalize", "blocked_origin_refunded_to_solana");
                                return Ok(Some((cid, QUEUE_STATUS_ABORTED_TO_ORIGIN)));
                            }
                            return Ok(None);
                        }
                        SolanaOriginDecision::TransientUnavailable { reason_code } => {
                            logger.log(&job_id_hex, cid, "solana_origin_screen", reason_code);
                            return Ok(None);
                        }
                    }

                    let read_rpc_tx = read_rpc_url.clone();
                    let submit_rpc_tx = submit_rpc_url.clone();
                    let sk = keys.ingress_submitter_signing_key()?;
                    let sender = keys.ingress_submitter_evm_address;
                    let token_addr = parse_evm_address(&job.token).map_err(|_| "bad_token")?;
                    let tok_recheck = job.token.clone();
                    let max_tip = sf.max_keeper_tip_usdc;
                    logger.log(&job_id_hex, cid, "ingress_shield", "broadcast");
                    let maybe_info = tokio::task::spawn_blocking(move || {
                        // Final pre-broadcast state re-check to prevent nonce collision with a peer replica
                        if contract_has_code(&read_rpc_tx, predicted_forwarder)?
                            || query_erc20_balance(&read_rpc_tx, &tok_recheck, predicted_forwarder)?
                                <= max_tip
                        {
                            return Ok::<Option<LiveShieldInfo>, String>(None);
                        }
                        let rcpt = send_signed_eip1559_tx_split_rpc(
                            &read_rpc_tx,
                            &submit_rpc_tx,
                            cid,
                            &sk,
                            sender,
                            factory_addr,
                            calldata,
                            800_000,
                        )?;
                        let info = extract_shield_info_from_receipt(
                            &read_rpc_tx,
                            &rcpt,
                            npk_fr,
                            token_addr,
                            expected_shielded_usdc,
                        )?;
                        Ok(Some(info))
                    })
                    .await
                    .map_err(|_| "shield_tx_join_err".to_string())??;
                    match maybe_info {
                        Some(info) => {
                            logger.log(&job_id_hex, cid, "ingress_shield", "confirmed");
                            st.shield = Some(info);
                        }
                        None => {
                            logger.log(&job_id_hex, cid, "ingress_shield", "peer_already_shielded");
                        }
                    }
                    return Ok(None);
                }
            }
        } else {
            return Ok(None);
        }
    }

    // Phase 2: Dwell + Live Tree Sync + Fail-Closed PPOI + Groth16 Prove + `RailgunSmartWallet.transact`
    // Supports v2.4.0 proportional any-amount allocation, 1->1 auto-staggered splits (2–3 legs),
    // and 1->N multi-wallet splits (`current_leg_index = 0..total_legs-1`) spending each prior change UTXO.
    let shield_info = st.shield.clone().ok_or("missing_shield_state")?;
    let all_legs = if shield_info.shielded_usdc > 0 {
        job.resolve_exit_legs_for_shield(shield_info.shielded_usdc, 25)
            .map_err(|c| c.to_string())?
    } else {
        job.resolve_exit_legs().map_err(|c| c.to_string())?
    };
    let total_legs = all_legs.len();
    let leg_idx = st.current_leg_index;
    let active_leg = all_legs
        .get(leg_idx)
        .ok_or_else(|| "invalid_leg_index".to_string())?
        .clone();

    let effective_dwell =
        compute_effective_dwell_unix(active_leg.not_before, shield_info.block_timestamp);
    let due_unix = effective_dwell.saturating_add(job_stagger);
    if now < due_unix {
        return Ok(None);
    }

    let cid = chain.chain_id();
    let rpc_prove = read_rpc_url.clone();
    let eth_priv = submit_rpc_url.clone();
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
        process_sealed_job_leg(
            &anchored_pending,
            leg_idx,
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
        RoflJobOutcome::NotDueYet
        | RoflJobOutcome::PendingPpoiGrace
        | RoflJobOutcome::WaitingForChangeCommit => Ok(None),
        RoflJobOutcome::AlreadyNullifiedByPeerReplica => {
            let exit_eoa = active_leg.exit_eoa;
            let read_rpc_chk = read_rpc_url.clone();
            let tok_chk = job.token.clone();
            let exit_eoa_bal = tokio::task::spawn_blocking(move || {
                query_erc20_balance(&read_rpc_chk, &tok_chk, exit_eoa)
            })
            .await
            .map_err(|_| "peer_exit_bal_join_err".to_string())??;

            match decide_peer_nullified_action(
                exit_eoa_bal,
                active_leg.tranche_usdc,
                active_leg.exit_jitter_secs,
            ) {
                PeerNullifiedAction::ArmBackupExit { backup_delay_secs } => {
                    let exit_cd = crate::worker::build_clean_exit_router_calldata_for_leg(
                        &job,
                        &active_leg,
                        &job_id_hex,
                        cid,
                        logger,
                    )?;
                    let router_addr = parse_evm_address(&job.exit_params.exit_router_contract)
                        .map_err(|_| "bad_router_addr")?;
                    st.pending_exit = Some(PendingExitState {
                        chain_id: cid,
                        leg_index: leg_idx,
                        total_legs,
                        read_rpc_url: read_rpc_url.clone(),
                        submit_rpc_url: submit_rpc_url.clone(),
                        token_hex: job.token.clone(),
                        exit_eoa,
                        transact_confirmed_unix: now_unix(),
                        exit_jitter_secs: backup_delay_secs,
                        exit_router_addr: router_addr,
                        exit_router_calldata: exit_cd,
                        exit_confirmed: false,
                        sapphire_final_status: QUEUE_STATUS_COMPLETED,
                    });
                    logger.log(&job_id_hex, cid, "exit_jitter", "backup_exit_armed");
                    Ok(None)
                }
                PeerNullifiedAction::FinalizeSapphire => {
                    if leg_idx + 1 < total_legs {
                        logger.log(&job_id_hex, cid, "split_leg", "peer_completed_leg");
                        st.current_leg_index = leg_idx + 1;
                        return Ok(None);
                    }
                    logger.log(&job_id_hex, cid, "sapphire_finalize", "dedup_completed");
                    Ok(Some((cid, QUEUE_STATUS_COMPLETED)))
                }
            }
        }
        RoflJobOutcome::Proved(proved) => {
            let read_rpc_tx = read_rpc_url.clone();
            let submit_rpc_tx = proved.private_rpc_url.clone();
            let sk = keys.egress_submitter_signing_key()?;
            let sender = keys.egress_submitter_evm_address;
            let railgun_addr = parse_evm_address(RAILGUN_SMART_WALLET_HEX)
                .map_err(|_| "bad_railgun_addr")?;
            let transact_cd = proved.transact_calldata;
            let tree_num = shield_info.tree_number;
            let nullifier = proved.task.nullifier;
            logger.log(&job_id_hex, cid, "railgun_transact", "broadcast");
            let peer_nullified = tokio::task::spawn_blocking(move || {
                // Final on-chain nullifier re-check right before broadcast to prevent multi-replica nonce race
                if is_nullifier_spent_on_chain(&read_rpc_tx, tree_num, nullifier)? {
                    return Ok::<bool, String>(true);
                }
                send_signed_eip1559_tx_split_rpc(
                    &read_rpc_tx,
                    &submit_rpc_tx,
                    cid,
                    &sk,
                    sender,
                    railgun_addr,
                    transact_cd,
                    1_500_000,
                )?;
                Ok(false)
            })
            .await
            .map_err(|_| "transact_join_err".to_string())??;
            if peer_nullified {
                logger.log(&job_id_hex, cid, "railgun_transact", "peer_already_nullified");
            } else {
                logger.log(&job_id_hex, cid, "railgun_transact", "confirmed");
            }

            match proved.exit_mode {
                ExitMode::CleanModeB => {
                    let exit_cd = proved
                        .exit_router_calldata
                        .ok_or("missing_exit_router_calldata")?;
                    let router_addr = parse_evm_address(&job.exit_params.exit_router_contract)
                        .map_err(|_| "bad_router_addr")?;
                    let proved_leg = &proved.resolved_leg;
                    let effective_exit_jitter = if peer_nullified {
                        proved_leg.exit_jitter_secs.saturating_add(60)
                    } else {
                        proved_leg.exit_jitter_secs
                    };
                    st.pending_exit = Some(PendingExitState {
                        chain_id: cid,
                        leg_index: leg_idx,
                        total_legs: proved.total_legs,
                        read_rpc_url: read_rpc_url.clone(),
                        submit_rpc_url: proved.private_rpc_url.clone(),
                        token_hex: job.token.clone(),
                        exit_eoa: proved_leg.exit_eoa,
                        transact_confirmed_unix: now_unix(),
                        exit_jitter_secs: effective_exit_jitter,
                        exit_router_addr: router_addr,
                        exit_router_calldata: exit_cd,
                        exit_confirmed: false,
                        sapphire_final_status: proved.sapphire_final_status,
                    });
                    logger.log(&job_id_hex, cid, "exit_jitter", "armed");
                    Ok(None)
                }
                ExitMode::AbortedUnshieldToOrigin => {
                    // Gate 2 (Railgun PPOI flagged): USDC was just unshielded to `originRecoveryEoa`;
                    // automatically bridge 100% of it straight back to the sender's actual Solana wallet!
                    bridge_origin_recovery_usdc_back_to_solana(
                        &job,
                        &pending.job_id,
                        cid,
                        &read_rpc_url,
                        &submit_rpc_url,
                        keys,
                        solana_screen,
                        st.blocked_return_solana_wallet.as_deref(),
                        &job_id_hex,
                        logger,
                    )
                    .await?;
                    logger.log(&job_id_hex, cid, "sapphire_finalize", "aborted_to_origin_solana");
                    Ok(Some((cid, QUEUE_STATUS_ABORTED_TO_ORIGIN)))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::encode_claim_and_complete_calldata;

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

    fn encode_cbor_bstr(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 3);
        if data.len() < 24 {
            out.push(0x40 | (data.len() as u8));
        } else {
            out.push(0x58);
            out.push(data.len() as u8);
        }
        out.extend_from_slice(data);
        out
    }

    fn encode_job_status_abi(status: u8, not_before: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        push_u256_u64(&mut out, status as u64);
        push_u256_u64(&mut out, not_before);
        out
    }

    #[tokio::test]
    async fn test_claim_and_complete_reverted_receipt_and_stuck_pending_zero_pii() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let job_id = [0xAAu8; 32];
        let claim_cd = encode_claim_and_complete_calldata(&job_id, QUEUE_STATUS_COMPLETED);
        let queue_addr = "0xd404f436Ca5Fc25B3B30AaEDDfc3813aa5Fc1ce0";
        let canary_secret = "0xdeadbeef11112222333344445555666677778888";

        // Case 1: `SignAndSubmitResponse` reports receipt status=0 (reverted/OOG) -> MUST fail & NEVER log `completed`
        let sock1 = std::env::temp_dir().join(format!(
            "neat-rofl-claim-revert-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock1);
        let listener1 = UnixListener::bind(&sock1).unwrap();
        let srv1 = tokio::spawn(async move {
            // 1 pre-check getJobStatus (returns PENDING=1) + 1 sign-submit (returns status=0 revert)
            for _ in 0..2 {
                let (mut stream, _) = listener1.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /rofl/v1/tx/sign-submit ") {
                    assert!(
                        req.contains(&format!("\"gas_limit\":{SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT}")),
                        "claimAndComplete must use 2_500_000 gas_limit"
                    );
                    format!(r#"{{"status":0,"error":"out of gas for {canary_secret}"}}"#)
                } else {
                    let abi = encode_job_status_abi(1, 1_800_003_600);
                    let cbor = encode_cbor_bstr(&abi);
                    format!(r#"{{"data":"{}"}}"#, hex::encode(cbor))
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let logger1 = AuditLogger::capturing();
        let appd1 = RoflAppdClient::unix(&sock1);
        let err1 = finalize_sapphire_job_verified(
            "",
            queue_addr,
            &appd1,
            &job_id,
            CHAIN_ID_ARBITRUM,
            &claim_cd,
            QUEUE_STATUS_COMPLETED,
            "completed",
            &logger1,
        )
        .await
        .unwrap_err();
        assert_eq!(err1, "sapphire_tx_reverted");
        srv1.await.unwrap();
        let _ = std::fs::remove_file(&sock1);

        let log1 = logger1.captured_output();
        assert!(log1.contains("sapphire_finalize_error"));
        assert!(log1.contains("sapphire_tx_reverted"));
        assert!(!log1.contains("\"code\":\"completed\""));
        assert!(!log1.contains(canary_secret));

        // Case 2: `sign-submit` returns OK, but on-chain `getJobStatus` remains `1 (PENDING)` -> MUST fail & retry
        let sock2 = std::env::temp_dir().join(format!(
            "neat-rofl-claim-pending-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock2);
        let listener2 = UnixListener::bind(&sock2).unwrap();
        let srv2 = tokio::spawn(async move {
            // 1 pre-check getJobStatus + 1 sign-submit + 3 post-check getJobStatus polls
            for _ in 0..5 {
                let (mut stream, _) = listener2.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /rofl/v1/tx/sign-submit ") {
                    assert!(req.contains(&format!("\"gas_limit\":{SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT}")));
                    r#"{"data":"a1626f6b40"}"#.to_string()
                } else {
                    let abi = encode_job_status_abi(1, 1_800_003_600);
                    let cbor = encode_cbor_bstr(&abi);
                    format!(r#"{{"data":"{}"}}"#, hex::encode(cbor))
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let logger2 = AuditLogger::capturing();
        let appd2 = RoflAppdClient::unix(&sock2);
        let err2 = finalize_sapphire_job_verified(
            "",
            queue_addr,
            &appd2,
            &job_id,
            CHAIN_ID_ARBITRUM,
            &claim_cd,
            QUEUE_STATUS_COMPLETED,
            "completed",
            &logger2,
        )
        .await
        .unwrap_err();
        assert_eq!(err2, "sapphire_status_still_pending");
        srv2.await.unwrap();
        let _ = std::fs::remove_file(&sock2);

        let log2 = logger2.captured_output();
        assert!(log2.contains("sapphire_finalize_error"));
        assert!(log2.contains("sapphire_status_still_pending"));
        assert!(!log2.contains("\"code\":\"completed\""));
        assert!(!log2.contains(canary_secret));

        // Case 3: `sign-submit` OK + `getJobStatus` transitions to `2 (COMPLETED)` -> succeeds
        let sock3 = std::env::temp_dir().join(format!(
            "neat-rofl-claim-ok-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock3);
        let listener3 = UnixListener::bind(&sock3).unwrap();
        let srv3 = tokio::spawn(async move {
            // 1 pre-check getJobStatus (PENDING=1) + 1 sign-submit + 1 post-check getJobStatus (COMPLETED=2)
            for idx in 0..3 {
                let (mut stream, _) = listener3.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /rofl/v1/tx/sign-submit ") {
                    assert!(req.contains(&format!("\"gas_limit\":{SAPPHIRE_CLAIM_AND_COMPLETE_GAS_LIMIT}")));
                    r#"{"data":"a1626f6b40"}"#.to_string()
                } else {
                    let st = if idx == 0 { 1 } else { QUEUE_STATUS_COMPLETED };
                    let abi = encode_job_status_abi(st, 1_800_003_600);
                    let cbor = encode_cbor_bstr(&abi);
                    format!(r#"{{"data":"{}"}}"#, hex::encode(cbor))
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let logger3 = AuditLogger::capturing();
        let appd3 = RoflAppdClient::unix(&sock3);
        finalize_sapphire_job_verified(
            "",
            queue_addr,
            &appd3,
            &job_id,
            CHAIN_ID_ARBITRUM,
            &claim_cd,
            QUEUE_STATUS_COMPLETED,
            "completed",
            &logger3,
        )
        .await
        .expect("verified claimAndComplete must succeed");
        srv3.await.unwrap();
        let _ = std::fs::remove_file(&sock3);

        let log3 = logger3.captured_output();
        assert!(log3.contains("\"stage\":\"sapphire_finalize\""));
        assert!(log3.contains("\"code\":\"completed\""));

        // Case 4: Encrypted Sapphire `sign-submit` returns CBOR `{"unknown": {...}}` (normal encrypt:true output)
        //         and on-chain `getJobStatus` transitions to `2 (COMPLETED)` -> MUST succeed!
        let sock4 = std::env::temp_dir().join(format!(
            "neat-rofl-claim-encrypted-unknown-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock4);
        let listener4 = UnixListener::bind(&sock4).unwrap();
        let srv4 = tokio::spawn(async move {
            for idx in 0..3 {
                let (mut stream, _) = listener4.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /rofl/v1/tx/sign-submit ") {
                    // CBOR {"unknown": {"data": h'0102', "nonce": h'0304'}}
                    r#"{"data":"a167756e6b6e6f776ea26464617461420102656e6f6e6365420304"}"#.to_string()
                } else {
                    let st = if idx == 0 { 1 } else { QUEUE_STATUS_COMPLETED };
                    let abi = encode_job_status_abi(st, 1_800_003_600);
                    let cbor = encode_cbor_bstr(&abi);
                    format!(r#"{{"data":"{}"}}"#, hex::encode(cbor))
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let logger4 = AuditLogger::capturing();
        let appd4 = RoflAppdClient::unix(&sock4);
        finalize_sapphire_job_verified(
            "",
            queue_addr,
            &appd4,
            &job_id,
            CHAIN_ID_ARBITRUM,
            &claim_cd,
            QUEUE_STATUS_COMPLETED,
            "completed",
            &logger4,
        )
        .await
        .expect("encrypted Sapphire CBOR unknown + on-chain COMPLETED must succeed");
        srv4.await.unwrap();
        let _ = std::fs::remove_file(&sock4);

        let log4 = logger4.captured_output();
        assert!(log4.contains("\"stage\":\"sapphire_finalize\""));
        assert!(log4.contains("\"code\":\"completed\""));
    }

    #[test]
    fn test_peer_nullified_defers_while_exit_eoa_holds_usdc_and_finalizes_when_zero() {
        // Peer ran RailgunSmartWallet.transact and is sleeping on 600s exit jitter with $25 USDC in exitEOA
        assert_eq!(
            decide_peer_nullified_action(25_000_000, 25_000_000, 600),
            PeerNullifiedAction::ArmBackupExit {
                backup_delay_secs: 660
            }
        );
        // Once exitEOA is drained by NeatExitRouter.executeWithAuth, finalize Sapphire cleanly
        assert_eq!(
            decide_peer_nullified_action(0, 25_000_000, 600),
            PeerNullifiedAction::FinalizeSapphire
        );
    }

    #[test]
    fn test_v251_coarse_router_timestamp_bucketing_eliminates_second_fingerprints() {
        use crate::crypto::{
            quantize_router_timestamps, ROUTER_AUTH_VALIDITY_SECS, ROUTER_TIMESTAMP_BUCKET_SECS,
        };
        // Two transfers scheduled at completely different seconds inside the same 6h UTC bucket
        let t1 = 1_798_531_616u64;
        let t2 = 1_798_538_999u64;
        let (rnb1, vb1) = quantize_router_timestamps(t1);
        let (rnb2, vb2) = quantize_router_timestamps(t2);
        assert_eq!(rnb1, rnb2, "both legs in same 6h UTC bucket must share exact router_not_before");
        assert_eq!(vb1, vb2, "both legs in same 6h UTC bucket must share exact auth_valid_before");
        assert_eq!(rnb1 % ROUTER_TIMESTAMP_BUCKET_SECS, 0);
        assert!(rnb1 <= t1 && rnb2 <= t2);
        assert_eq!(vb1, rnb1 + ROUTER_AUTH_VALIDITY_SECS);
        assert!(vb1 > t2 + 86_400, "auth window must comfortably exceed 24h after execution");
    }

    #[tokio::test]
    async fn test_v251_batch_claim_and_complete_verified() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::UnixListener;

        let j1 = [0x11u8; 32];
        let j2 = [0x22u8; 32];
        let queue_addr = "0xd404f436Ca5Fc25B3B30AaEDDfc3813aa5Fc1ce0";
        let sock = std::env::temp_dir().join(format!(
            "neat-rofl-batch-claim-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = tokio::spawn(async move {
            // 2 pre-checks (PENDING) + 1 batch sign-submit + 2 post-checks (COMPLETED)
            for idx in 0..5 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST /rofl/v1/tx/sign-submit ") {
                    r#"{"data":"a167756e6b6e6f776ea26464617461420102656e6f6e6365420304"}"#.to_string()
                } else {
                    let st = if idx < 2 { 1 } else { QUEUE_STATUS_COMPLETED };
                    let abi = encode_job_status_abi(st, 0);
                    let cbor = encode_cbor_bstr(&abi);
                    format!(r#"{{"data":"{}"}}"#, hex::encode(cbor))
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let logger = AuditLogger::capturing();
        let appd = RoflAppdClient::unix(&sock);
        let confirmed = finalize_sapphire_batch_verified(
            "",
            queue_addr,
            &appd,
            &[
                (j1, CHAIN_ID_ARBITRUM, QUEUE_STATUS_COMPLETED),
                (j2, CHAIN_ID_ARBITRUM, QUEUE_STATUS_COMPLETED),
            ],
            &logger,
        )
        .await
        .expect("batch finalize must succeed");
        srv.await.unwrap();
        let _ = std::fs::remove_file(&sock);
        assert_eq!(confirmed, vec![j1, j2]);
        assert!(logger.captured_output().contains("batch_completed"));
    }
}
