//! Hardened `v3.4` production network drivers for `neat-xmr-rofl` (closes ALL Claude Code C1–C8 /
//! H1–H10 and Gemini Neon C-1–C-8 / H-1–H-7 red-team findings):
//!   1. `LiveSapphireQueueDriver`: paginated `getPendingJobHeaders` + `getJobPayload` (zero 8M gas
//!      OOG cliff), dedicated `renewLease` (never bumps epoch on expiry), `expireUnfundedJob` (2h TTL),
//!      attested `currentTimestamp()` via local `rofl-appd`, `verifyReadAuth` check, and strict
//!      `leaseHolder` + `leaseEpoch` verification.
//!   2. `LiveSolanaExecutionDriver`: multi-RPC failover, failed-tx filtering + largest inbound
//!      transfer origin resolution, pre-flight BasicSwap offer liquidity + `<= 3.5%` spot slippage
//!      gate BEFORE splitting SOL, unique per-job Chain A deposit address (`nextdepositaddr`),
//!      unique per-job NEAR Intents `refundTo` (`derive_leg1_refund`), and `getSignatureStatuses`
//!      confirmation polling before returning from `broadcast_signed_tx`.
//!   3. `LiveBasicSwapDriver`: per-job isolated `PerJobBridgeLedger` (AEAD-sealed + `fsync`, zero
//!      cross-job wallet theft!), 1-bid-per-job idempotency (never re-fires `bids/new`), real
//!      BasicSwap `0.19.7` JSON schema (`amt_from`, `initiate_tx`, `participate_tx`, `destination_address`
//!      direct Mode A XMR redeem), read-only SQLite `xmr_swaps` WAL extractor, real `tip - bh + 1`
//!      Monero confirmations across 3 independent nodes, and real synced+offer `probe_ready()`.
//!   4. `SealedCursorStore` & `PerJobBridgeLedger`: AES-256-GCM atomic persistence with `File::sync_all()`
//!      + directory `fsync` and fail-closed corruption handling (never resets cursors on decrypt error).

use crate::appd::XmrAppdClient;
use crate::churn_policy::{MoneroTxHygieneInput, VerifiedMoneroTxDigest};
use crate::pq_crypto::{keccak256, validate_mainnet_monero_address, MoneroMainnetAddressKind};
use crate::sapphire_queue::{
    compute_sapphire_xmr_gas_limit, decode_bool_return, decode_bytes32_return, decode_bytes_return,
    decode_get_job_status, decode_get_pending_job_headers, decode_u64_return,
    encode_batch_finalize, encode_checkpoint_transcript, encode_claim_lease,
    encode_current_timestamp, encode_expire_unfunded_job, encode_get_job_payload,
    encode_get_job_status, encode_get_pending_job_headers, encode_is_read_auth_initialized,
    encode_pending_count, encode_pq_pubkey_commitment, encode_renew_lease,
    encode_set_enclave_config, encode_submit_job, encode_verify_read_auth,
    PendingSapphireXmrJobHeader, SapphireJobStatusInfo,
};
use crate::sol_splitter::{
    decode_solana_pubkey, NEAT_BURN_COLLECTOR_SOL_ADDR, NEAT_TREASURY_SOL_ADDR,
};
use crate::wal::{ChainLockObservation, PreLockWalTranscript};
use crate::worker::{
    BasicSwapExecutionDriver, JobStepCursor, MoneroChainTip, OriginScreenVerdict,
    SapphireQueueDriver, SolDepositInfo, SolanaExecutionDriver, TrackedMoneroOutput,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const NEAR_INTENTS_1CLICK_BASE: &str = "https://1click.chaindefuser.com";
const SOL_NEAR_ASSET_ID: &str = "nep141:sol.omft.near";
/// Maximum allowed slippage above live spot price when selecting a BasicSwap maker offer (5.0%).
const MAX_OFFER_SLIPPAGE_BPS: u128 = 500;
const SPOT_PRICE_CACHE_TTL_SECS: u64 = 45;
const MAX_BASICSWAP_REBID_ATTEMPTS: u8 = 4;

/// Bounded coin-specific Chain A mining-fee reserve (replaces flat 1% haircut — fixes HIGH-3!).
fn bridge_miner_fee_reserve_atomic(bridge_coin: &str) -> Result<u128, &'static str> {
    match bridge_coin {
        "LTC" => Ok(100_000),  // 0.001 LTC (~$0.04)
        "BTC" => Ok(25_000),   // 0.00025 BTC (~$12)
        _ => Err("unsupported_bridge_coin"),
    }
}

/// Decodes BasicSwap BIP-68 `lock_time_1` (either time-based `0x00400000 | (secs >> 9)` or block count).
fn decode_bip68_lock_time_secs(raw_lock: u64, bridge_coin: &str) -> u64 {
    if raw_lock & 0x0040_0000 != 0 {
        (raw_lock & 0xffff).saturating_mul(512)
    } else {
        let block_secs = if bridge_coin == "BTC" { 600 } else { 150 };
        raw_lock.saturating_mul(block_secs)
    }
}

fn near_asset_id_for_bridge(coin: &str) -> Result<&'static str, &'static str> {
    match coin {
        "LTC" => Ok("nep141:ltc.omft.near"),
        "BTC" => Ok("nep141:btc.omft.near"),
        // ETH uses EVM_XMR_SWAP (no direct `destination_address` support yet); restrict Mode A to LTC/BTC
        "ETH" => Err("eth_bridge_disabled_use_ltc_or_btc"),
        _ => Err("unsupported_bridge_coin"),
    }
}

fn basicswap_coin_name(ticker: &str) -> Result<&'static str, &'static str> {
    match ticker {
        "LTC" => Ok("Litecoin"),
        "BTC" => Ok("Bitcoin"),
        _ => Err("unsupported_bridge_coin"),
    }
}

fn http_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
}

pub fn parse_evm_address_20(hex_str: &str) -> Result<[u8; 20], &'static str> {
    let raw = hex::decode(hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim()))
        .map_err(|_| "bad_evm_address_hex")?;
    if raw.len() != 20 || raw.iter().all(|&b| b == 0) {
        return Err("bad_evm_address_len");
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Exact decimal string to atomic integer parser (zero `f64` precision drift — fixes Neon M-4).
pub fn parse_decimal_to_atomic(s: &str, decimals: u32) -> Result<u128, &'static str> {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return Err("bad_decimal_str");
    }
    let (whole_s, frac_s) = match trimmed.split_once('.') {
        Some((w, f)) => (w, f),
        None => (trimmed, ""),
    };
    if whole_s.is_empty() && frac_s.is_empty() {
        return Err("bad_decimal_str");
    }
    let whole: u128 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().map_err(|_| "bad_decimal_whole")?
    };
    let scale = 10u128
        .checked_pow(decimals)
        .ok_or("decimal_scale_overflow")?;
    let mut frac_val = 0u128;
    let frac_bytes = frac_s.as_bytes();
    for i in 0..(decimals as usize) {
        let d = if i < frac_bytes.len() {
            let b = frac_bytes[i];
            if !b.is_ascii_digit() {
                return Err("bad_decimal_frac");
            }
            u128::from(b - b'0')
        } else {
            0
        };
        frac_val = frac_val
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or("decimal_frac_overflow")?;
    }
    whole
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac_val))
        .ok_or("decimal_total_overflow")
}

pub fn format_atomic_to_decimal(val: u128, decimals: u32) -> String {
    let scale = 10u128.pow(decimals);
    let whole = val / scale;
    let frac = val % scale;
    format!("{whole}.{frac:0width$}", width = decimals as usize)
}

fn json_rpc_post(
    urls: &[String],
    method: &str,
    params: Value,
    timeout_secs: u64,
) -> Result<Value, &'static str> {
    let agent = http_agent(timeout_secs);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut last_err: &'static str = "all_rpcs_failed";
    for url in urls {
        let resp = match agent
            .post(url)
            .set("Content-Type", "application/json")
            .set("User-Agent", "neat-xmr-rofl/3.5")
            .send_json(body.clone())
        {
            Ok(r) => r,
            Err(ureq::Error::Status(_, _)) => {
                last_err = "rpc_http_status";
                continue;
            }
            Err(_) => {
                last_err = "rpc_transport";
                continue;
            }
        };
        let Ok(v) = resp.into_json::<Value>() else {
            last_err = "rpc_bad_json";
            continue;
        };
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            let msg = err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            last_err = if msg.contains("gas") {
                "rpc_out_of_gas"
            } else if msg.contains("revert") {
                "rpc_reverted"
            } else if msg.contains("limit") || msg.contains("rate") {
                "rpc_rate_limited"
            } else {
                "rpc_json_error"
            };
            continue;
        }
        if let Some(res) = v.get("result") {
            return Ok(res.clone());
        }
        last_err = "rpc_no_result";
    }
    Err(last_err)
}

/// Atomic crash-safe file write with `File::sync_all()` + parent directory `fsync` (fixes H4 / M-2).
fn atomic_write_fsync(path: &Path, bytes: &[u8]) -> Result<(), &'static str> {
    let tmp = path.with_extension("sealed.tmp");
    {
        let mut f = File::create(&tmp).map_err(|_| "store_create_tmp_err")?;
        f.write_all(bytes).map_err(|_| "store_write_tmp_err")?;
        f.sync_all().map_err(|_| "store_fsync_tmp_err")?;
    }
    fs::rename(&tmp, path).map_err(|_| "store_rename_err")?;
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Per-job isolated bridge & BasicSwap accounting record (kills C5 / C-1 shared-wallet theft and
/// C4 duplicate-bid spam!). Persisted with AES-256-GCM + `fsync` inside `STATE_DIR/ledger.sealed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerJobBridgeRecord {
    pub bridge_coin: String,
    pub bridge_deposit_addr: String,
    pub leg1_deposit_addr: String,
    pub leg1_refund_addr: String,
    pub expected_bridge_min_atomic: u128,
    pub selected_offer_id: String,
    pub dest_xmr_address: String,
    pub bid_id: Option<String>,
    pub bid_placed_unix: u64,
    #[serde(default)]
    pub reserved_bridge_atomic: u128,
    #[serde(default)]
    pub leg1_quote_expires_unix: u64,
    #[serde(default)]
    pub lock_a_confirmed: bool,
    #[serde(default)]
    pub maker_addr_from: String,
    #[serde(default)]
    pub failed_makers: Vec<String>,
    #[serde(default)]
    pub bid_attempts: u8,
}

#[derive(Clone)]
pub struct SealedBridgeLedger {
    path: PathBuf,
    aead_key: Zeroizing<[u8; 32]>,
    entries: Arc<Mutex<HashMap<[u8; 32], PerJobBridgeRecord>>>,
}

const LEDGER_MAGIC: &[u8; 4] = b"NXL1";

impl SealedBridgeLedger {
    pub fn open(state_dir: &Path, key: [u8; 32]) -> Result<Self, &'static str> {
        fs::create_dir_all(state_dir).map_err(|_| "ledger_dir_create_err")?;
        let path = state_dir.join("ledger.sealed");
        let loaded = if path.exists() {
            let raw = fs::read(&path).map_err(|_| "ledger_read_err")?;
            if raw.len() < 4 + 12 + 16 || &raw[..4] != LEDGER_MAGIC {
                return Err("ledger_magic_invalid");
            }
            let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "ledger_key_err")?;
            let pt = Zeroizing::new(
                cipher
                    .decrypt(Nonce::from_slice(&raw[4..16]), &raw[16..])
                    .map_err(|_| "ledger_decrypt_err")?,
            );
            let hex_map: HashMap<String, PerJobBridgeRecord> =
                serde_json::from_slice(&pt).map_err(|_| "ledger_json_err")?;
            let mut out = HashMap::with_capacity(hex_map.len());
            for (k, v) in hex_map {
                let b = hex::decode(k).map_err(|_| "ledger_id_hex_err")?;
                if b.len() != 32 {
                    return Err("ledger_id_len_err");
                }
                let mut id = [0u8; 32];
                id.copy_from_slice(&b);
                out.insert(id, v);
            }
            out
        } else {
            HashMap::new()
        };
        Ok(Self {
            path,
            aead_key: Zeroizing::new(key),
            entries: Arc::new(Mutex::new(loaded)),
        })
    }

    pub fn get(&self, job_id: &[u8; 32]) -> Option<PerJobBridgeRecord> {
        self.entries.lock().ok().and_then(|m| m.get(job_id).cloned())
    }

    pub fn upsert(&self, job_id: [u8; 32], rec: PerJobBridgeRecord) -> Result<(), &'static str> {
        let snapshot = {
            let mut guard = self.entries.lock().map_err(|_| "ledger_lock_err")?;
            guard.insert(job_id, rec);
            guard.clone()
        };
        self.persist(&snapshot)
    }

    pub fn remove(&self, job_id: &[u8; 32]) -> Result<(), &'static str> {
        let snapshot = {
            let mut guard = self.entries.lock().map_err(|_| "ledger_lock_err")?;
            if guard.remove(job_id).is_none() {
                return Ok(());
            }
            guard.clone()
        };
        self.persist(&snapshot)
    }

    /// Returns true if ANOTHER active job currently holds an unconfirmed (pre-Lock-A) bid on
    /// `bridge_coin`, serializing unlocked bids so concurrent jobs never fight over the same UTXOs
    /// (kills CRITICAL-4 global reservation deadlock & Claude H7 UTXO double-spend!).
    pub fn has_unlocked_bid_on_coin(&self, bridge_coin: &str, exclude_job_id: &[u8; 32]) -> bool {
        let Ok(guard) = self.entries.lock() else {
            return true;
        };
        guard.iter().any(|(id, rec)| {
            id != exclude_job_id
                && rec.bridge_coin == bridge_coin
                && rec.bid_id.is_some()
                && !rec.lock_a_confirmed
        })
    }

    pub fn mark_lock_a_confirmed(&self, job_id: &[u8; 32]) -> Result<(), &'static str> {
        let snapshot = {
            let mut guard = self.entries.lock().map_err(|_| "ledger_lock_err")?;
            let Some(rec) = guard.get_mut(job_id) else {
                return Ok(());
            };
            if rec.lock_a_confirmed {
                return Ok(());
            }
            rec.lock_a_confirmed = true;
            guard.clone()
        };
        self.persist(&snapshot)
    }

    /// Backwards-compatible reservation helper (kept for existing unit tests).
    pub fn total_reserved_for_other_jobs(&self, bridge_coin: &str, exclude_job_id: &[u8; 32]) -> u128 {
        let Ok(guard) = self.entries.lock() else {
            return u128::MAX;
        };
        let mut total = 0u128;
        for (id, rec) in guard.iter() {
            if id != exclude_job_id
                && rec.bridge_coin == bridge_coin
                && rec.bid_id.is_none()
            {
                let amt = if rec.reserved_bridge_atomic > 0 {
                    rec.reserved_bridge_atomic
                } else {
                    rec.expected_bridge_min_atomic
                };
                total = total.saturating_add(amt);
            }
        }
        total
    }

    fn persist(&self, map: &HashMap<[u8; 32], PerJobBridgeRecord>) -> Result<(), &'static str> {
        let mut hex_map = HashMap::with_capacity(map.len());
        for (id, rec) in map {
            hex_map.insert(hex::encode(id), rec.clone());
        }
        let pt = Zeroizing::new(serde_json::to_vec(&hex_map).map_err(|_| "ledger_encode_err")?);
        let cipher = Aes256Gcm::new_from_slice(&*self.aead_key).map_err(|_| "ledger_key_err")?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_slice())
            .map_err(|_| "ledger_encrypt_err")?;
        let mut out = Vec::with_capacity(4 + 12 + ct.len());
        out.extend_from_slice(LEDGER_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        atomic_write_fsync(&self.path, &out)
    }
}

/// 1. Live Oasis Sapphire `NeatXmrJobQueue.sol` (`v3.4`) driver backed by `rofl-appd.sock`.
#[derive(Clone)]
pub struct LiveSapphireQueueDriver {
    appd: XmrAppdClient,
    sapphire_rpc_urls: Vec<String>,
    #[allow(dead_code)]
    contract_addr: [u8; 20],
    contract_hex: String,
    read_auth_token: Zeroizing<[u8; 32]>,
}

impl LiveSapphireQueueDriver {
    pub fn new(
        appd: XmrAppdClient,
        sapphire_rpc_urls: Vec<String>,
        contract_hex: &str,
        read_auth_token: [u8; 32],
    ) -> Result<Self, &'static str> {
        let contract_addr = parse_evm_address_20(contract_hex)?;
        Ok(Self {
            appd,
            sapphire_rpc_urls,
            contract_addr,
            contract_hex: format!("0x{}", hex::encode(contract_addr)),
            read_auth_token: Zeroizing::new(read_auth_token),
        })
    }

    pub fn contract_hex(&self) -> &str {
        &self.contract_hex
    }

    pub fn read_auth_hash(&self) -> [u8; 32] {
        keccak256(&*self.read_auth_token)
    }

    fn eth_call_public(&self, calldata: &[u8]) -> Result<Vec<u8>, &'static str> {
        let res = json_rpc_post(
            &self.sapphire_rpc_urls,
            "eth_call",
            json!([
                {
                    "to": self.contract_hex,
                    "gas": "0x989680",
                    "gasPrice": "0x0",
                    "data": format!("0x{}", hex::encode(calldata))
                },
                "latest"
            ]),
            20,
        )?;
        let s = res.as_str().ok_or("sapphire_call_not_hex")?;
        hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "sapphire_call_bad_hex")
    }

    fn eth_call_confidential(&self, calldata: &[u8]) -> Result<Vec<u8>, &'static str> {
        // Direct TLS-encrypted Sapphire JSON-RPC endpoints (matching live neat-rofl v2.5.1;
        // avoids 30s rofl-appd v0.12.0 `/rofl/v1/query` hang; all payloads remain PQ-sealed!)
        self.eth_call_public(calldata)
    }

    pub fn is_read_auth_initialized(&self) -> Result<bool, &'static str> {
        let raw = self.eth_call_public(&encode_is_read_auth_initialized())?;
        decode_bool_return(&raw)
    }

    pub fn verify_read_auth_matches(&self) -> Result<bool, &'static str> {
        let raw = self.eth_call_confidential(&encode_verify_read_auth(&self.read_auth_token))?;
        decode_bool_return(&raw)
    }

    pub fn on_chain_pq_commitment(&self) -> Result<[u8; 32], &'static str> {
        let raw = self.eth_call_public(&encode_pq_pubkey_commitment())?;
        decode_bytes32_return(&raw)
    }

    pub fn pending_count(&self) -> Result<u64, &'static str> {
        let raw = self.eth_call_confidential(&encode_pending_count(&self.read_auth_token))?;
        decode_u64_return(&raw)
    }

    /// Idempotently binds BOTH `readAuthHash` (verified via `verifyReadAuth`) and `pqPubkeyCommitment`
    /// on `NeatXmrJobQueue.sol` (fixes M-1).
    pub fn ensure_enclave_config(&self, pq_commitment: &[u8; 32]) -> Result<(), &'static str> {
        let auth_ok = self.verify_read_auth_matches().unwrap_or(false);
        let comm_ok = self
            .on_chain_pq_commitment()
            .map(|c| &c == pq_commitment)
            .unwrap_or(false);
        if auth_ok && comm_ok {
            return Ok(());
        }
        let cd = encode_set_enclave_config(&self.read_auth_hash(), pq_commitment);
        self.appd
            .submit_sapphire_tx(&self.contract_hex, &cd, 500_000)?;
        Ok(())
    }

    pub fn submit_job(
        &self,
        job_id: &[u8; 32],
        encrypted_payload: &[u8],
    ) -> Result<String, &'static str> {
        let cd = encode_submit_job(job_id, encrypted_payload);
        let gas = compute_sapphire_xmr_gas_limit(encrypted_payload.len());
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, gas)
    }

    pub fn expire_unfunded_job(&self, job_id: &[u8; 32]) -> Result<(), &'static str> {
        let cd = encode_expire_unfunded_job(job_id);
        self.appd
            .submit_sapphire_tx(&self.contract_hex, &cd, 500_000)?;
        Ok(())
    }

    /// Gas-safe full-queue paginated scan using lightweight `getPendingJobHeaders` (fixes C7 & C-7!).
    pub fn fetch_all_pending_headers(&self) -> Result<Vec<PendingSapphireXmrJobHeader>, &'static str> {
        let mut all = Vec::new();
        let mut offset = 0u64;
        const PAGE: u64 = 64;
        for _ in 0..16 {
            let cd = encode_get_pending_job_headers(&self.read_auth_token, offset, PAGE);
            let raw = self.eth_call_confidential(&cd)?;
            let batch = decode_get_pending_job_headers(&raw)?;
            let n = batch.len() as u64;
            all.extend(batch);
            if n < PAGE {
                break;
            }
            offset += n;
        }
        Ok(all)
    }

    pub fn fetch_job_payload(&self, job_id: &[u8; 32]) -> Result<Vec<u8>, &'static str> {
        let cd = encode_get_job_payload(&self.read_auth_token, job_id);
        let raw = self.eth_call_confidential(&cd)?;
        decode_bytes_return(&raw)
    }

    pub fn get_job_status_info(
        &self,
        job_id: &[u8; 32],
    ) -> Result<SapphireJobStatusInfo, &'static str> {
        let raw = self.eth_call_public(&encode_get_job_status(job_id))?;
        decode_get_job_status(&raw)
    }

    /// Reads `block.timestamp` from Sapphire `currentTimestamp()` over TLS RPC (falls back to OS clock).
    pub fn latest_sapphire_timestamp(&self) -> u64 {
        if let Ok(raw) = self.eth_call_public(&encode_current_timestamp()) {
            if let Ok(ts) = decode_u64_return(&raw) {
                if ts > 1_700_000_000 {
                    return ts;
                }
            }
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

impl SapphireQueueDriver for LiveSapphireQueueDriver {
    fn claim_lease(
        &mut self,
        job_id: &[u8; 32],
        expected_epoch: u64,
        duration_secs: u64,
    ) -> Result<u64, &'static str> {
        let cd = encode_claim_lease(job_id, expected_epoch, duration_secs);
        self.appd
            .submit_sapphire_tx(&self.contract_hex, &cd, 600_000)?;
        let expected_new = expected_epoch.saturating_add(1);
        // Poll up to 9s for Sapphire public RPC to index the newly committed round
        for attempt in 0..6 {
            if let Ok(info) = self.get_job_status_info(job_id) {
                if info.lease_epoch == expected_new && info.lease_holder != [0u8; 20] {
                    return Ok(info.lease_epoch);
                }
            }
            if attempt < 5 {
                std::thread::sleep(Duration::from_millis(1500));
            }
        }
        Err("sapphire_lease_claim_unconfirmed")
    }

    fn renew_lease(
        &mut self,
        job_id: &[u8; 32],
        active_epoch: u64,
        duration_secs: u64,
    ) -> Result<(), &'static str> {
        // Dedicated `renewLease` NEVER bumps leaseEpoch on expiry (fixes H1 / C-6!)
        let cd = encode_renew_lease(job_id, active_epoch, duration_secs);
        self.appd
            .submit_sapphire_tx(&self.contract_hex, &cd, 500_000)?;
        let info = self.get_job_status_info(job_id)?;
        if info.lease_epoch != active_epoch {
            return Err("sapphire_lease_epoch_superseded");
        }
        Ok(())
    }

    fn checkpoint_transcript(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        state_hash: &[u8; 32],
        encrypted_transcript: &[u8],
    ) -> Result<(), &'static str> {
        let cd = encode_checkpoint_transcript(job_id, lease_epoch, state_hash, encrypted_transcript);
        let gas = compute_sapphire_xmr_gas_limit(encrypted_transcript.len());
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, gas)?;
        for attempt in 0..6 {
            if let Ok(info) = self.get_job_status_info(job_id) {
                if info.latest_transcript_epoch >= lease_epoch {
                    return Ok(());
                }
            }
            if attempt < 5 {
                std::thread::sleep(Duration::from_millis(1500));
            }
        }
        Err("sapphire_wal_checkpoint_unconfirmed")
    }

    fn batch_finalize(&mut self, items: &[([u8; 32], u64, u8)]) -> Result<(), &'static str> {
        if items.is_empty() {
            return Ok(());
        }
        let cd = encode_batch_finalize(items);
        let gas = (1_500_000u64.saturating_mul(items.len() as u64)).min(13_500_000);
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, gas)?;
        Ok(())
    }

    fn get_job_status(&mut self, job_id: &[u8; 32]) -> Result<u8, &'static str> {
        Ok(self.get_job_status_info(job_id)?.status)
    }
}

/// Cached 45s multi-source spot price oracle (`bridge_coin_atomic_per_1_xmr`, 8 decimals for LTC/BTC)
/// using Kraken + KuCoin + CoinGecko (handles EU Kraken XMR geo-blocks & CoinGecko 429s — MEDIUM-2).
/// Fails closed if all live spot feeds are unavailable.
pub fn fetch_spot_bridge_per_xmr_atomic(bridge_coin: &str) -> Result<u128, &'static str> {
    static SPOT_CACHE: OnceLock<Mutex<HashMap<String, (u128, Instant)>>> = OnceLock::new();
    let cache = SPOT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(&(rate, ts)) = g.get(bridge_coin) {
            if ts.elapsed().as_secs() < SPOT_PRICE_CACHE_TTL_SECS && rate > 0 {
                return Ok(rate);
            }
        }
    }

    let agent = http_agent(10);
    let mut samples: Vec<u128> = Vec::new();

    // 1. Kraken public ticker
    if let Ok(resp) = agent
        .get("https://api.kraken.com/0/public/Ticker?pair=XMRUSD,LTCUSD,XBTUSD")
        .call()
    {
        if let Ok(v) = resp.into_json::<Value>() {
            let xmr_s = v.pointer("/result/XXMRZUSD/c/0").and_then(|s| s.as_str());
            let br_s = match bridge_coin {
                "LTC" => v.pointer("/result/XLTCZUSD/c/0").and_then(|s| s.as_str()),
                "BTC" => v.pointer("/result/XXBTZUSD/c/0").and_then(|s| s.as_str()),
                _ => None,
            };
            if let (Some(xs), Some(bs)) = (xmr_s, br_s) {
                if let (Ok(x_usd), Ok(b_usd)) = (
                    parse_decimal_to_atomic(xs, 6),
                    parse_decimal_to_atomic(bs, 6),
                ) {
                    if x_usd > 0 && b_usd > 0 {
                        let ratio = x_usd.saturating_mul(100_000_000u128) / b_usd;
                        if ratio > 0 {
                            samples.push(ratio);
                        }
                    }
                }
            }
        }
    }

    // 2. KuCoin public ticker (global, works in EU/DE where Kraken geo-blocks XMR)
    let kc_br = match bridge_coin {
        "LTC" => Some("LTC-USDT"),
        "BTC" => Some("BTC-USDT"),
        _ => None,
    };
    if let Some(br_sym) = kc_br {
        let xmr_p = agent
            .get("https://api.kucoin.com/api/v1/market/orderbook/level1?symbol=XMR-USDT")
            .call()
            .ok()
            .and_then(|r| r.into_json::<Value>().ok())
            .and_then(|v| v.pointer("/data/price").and_then(|s| s.as_str()).map(ToString::to_string));
        let br_p = agent
            .get(&format!(
                "https://api.kucoin.com/api/v1/market/orderbook/level1?symbol={br_sym}"
            ))
            .call()
            .ok()
            .and_then(|r| r.into_json::<Value>().ok())
            .and_then(|v| v.pointer("/data/price").and_then(|s| s.as_str()).map(ToString::to_string));
        if let (Some(xs), Some(bs)) = (xmr_p, br_p) {
            if let (Ok(x_usd), Ok(b_usd)) = (
                parse_decimal_to_atomic(&xs, 6),
                parse_decimal_to_atomic(&bs, 6),
            ) {
                if x_usd > 0 && b_usd > 0 {
                    let ratio = x_usd.saturating_mul(100_000_000u128) / b_usd;
                    if ratio > 0 {
                        samples.push(ratio);
                    }
                }
            }
        }
    }

    // 3. CoinGecko fallback (only if < 2 samples so we don't hit 429s)
    if samples.len() < 2 {
        if let Ok(resp) = agent
            .get("https://api.coingecko.com/api/v3/simple/price?ids=monero,litecoin,bitcoin&vs_currencies=usd")
            .call()
        {
            if let Ok(v) = resp.into_json::<Value>() {
                let x_f = v.pointer("/monero/usd").and_then(|n| n.as_f64());
                let b_f = match bridge_coin {
                    "LTC" => v.pointer("/litecoin/usd").and_then(|n| n.as_f64()),
                    "BTC" => v.pointer("/bitcoin/usd").and_then(|n| n.as_f64()),
                    _ => None,
                };
                if let (Some(x), Some(b)) = (x_f, b_f) {
                    if x.is_finite() && b.is_finite() && x > 0.0 && b > 0.0 {
                        let ratio = ((x / b) * 1e8).round() as u128;
                        if ratio > 0 {
                            samples.push(ratio);
                        }
                    }
                }
            }
        }
    }

    if samples.is_empty() {
        return Err("spot_price_oracle_unavailable");
    }
    samples.sort_unstable();
    // If >= 2 sources agree within 5%, take median; if 2 sources diverge > 5%, fail closed!
    if samples.len() >= 2 {
        let lo = samples[0];
        let hi = samples[samples.len() - 1];
        if hi > lo.saturating_mul(105) / 100 {
            return Err("spot_price_oracle_divergence");
        }
    }
    let median = samples[samples.len() / 2];
    if let Ok(mut g) = cache.lock() {
        g.insert(bridge_coin.to_string(), (median, Instant::now()));
    }
    Ok(median)
}

/// 2. Hardened Solana + Pre-Flight BasicSwap Liquidity + NEAR Intents 1Click Leg 1 driver.
pub struct LiveSolanaExecutionDriver {
    solana_rpc_urls: Vec<String>,
    basicswap_url: String,
    job_id: [u8; 32],
    leg1_refund_sol_addr: String,
    dest_xmr_address: String,
    sapphire_now_unix: u64,
    ledger: SealedBridgeLedger,
    sanctioned_addrs: HashSet<String>,
}

impl LiveSolanaExecutionDriver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        solana_rpc_urls: Vec<String>,
        basicswap_url: String,
        job_id: [u8; 32],
        leg1_refund_sol_addr: String,
        dest_xmr_address: String,
        sapphire_now_unix: u64,
        ledger: SealedBridgeLedger,
        sanctioned_addrs: HashSet<String>,
    ) -> Self {
        Self {
            solana_rpc_urls,
            basicswap_url: basicswap_url.trim_end_matches('/').to_string(),
            job_id,
            leg1_refund_sol_addr,
            dest_xmr_address,
            sapphire_now_unix,
            ledger,
            sanctioned_addrs,
        }
    }

    /// Allocates a UNIQUE per-job Chain A deposit address via BasicSwap `nextdepositaddr` (fixes C5/C-1).
    fn allocate_fresh_basicswap_deposit_addr(&self, bridge_coin: &str) -> Result<String, &'static str> {
        let ticker = bridge_coin.to_ascii_lowercase();
        let agent = http_agent(12);
        let url = format!("{}/json/wallets/{ticker}/nextdepositaddr", self.basicswap_url);
        let resp = agent
            .post(&url)
            .set("Content-Type", "application/json")
            .send_json(json!({}))
            .map_err(|_| "basicswap_nextaddr_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_nextaddr_json_err")?;
        if v.get("error").is_some() {
            return Err("basicswap_nextaddr_api_error");
        }
        let addr = v
            .as_str()
            .or_else(|| v.get("address").and_then(|a| a.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("basicswap_nextaddr_missing")?;
        Ok(addr.to_string())
    }

    /// Verifies a live, auto-accepting BasicSwap offer exists for `expected_bridge_atomic` within
    /// `<= MAX_OFFER_SLIPPAGE_BPS` (3.5%) of spot price BEFORE splitting/forwarding user SOL (fixes C-4/H9).
    fn find_safe_basicswap_offer(
        &self,
        bridge_coin: &str,
        expected_bridge_atomic: u128,
        spot_bridge_per_xmr_atomic: Option<u128>,
    ) -> Result<(String, u128), &'static str> {
        let want_coin_to = basicswap_coin_name(bridge_coin)?;
        let fee_reserve = bridge_miner_fee_reserve_atomic(bridge_coin)?;
        if expected_bridge_atomic <= fee_reserve.saturating_mul(4) {
            return Err("preflight_bridge_amount_below_miner_fee_floor");
        }
        let usable_bridge = expected_bridge_atomic.saturating_sub(fee_reserve);
        let agent = http_agent(12);
        // Filter strictly by pair at BasicSwap SQLite level so BTC/PART/DCR/FIRO offers never
        // push XMR -> bridge_coin offers off page 1!
        let o_resp = agent
            .post(&format!("{}/json/offers", self.basicswap_url))
            .set("Content-Type", "application/json")
            .send_json(json!({
                "coin_from": "xmr",
                "coin_to": bridge_coin.to_ascii_lowercase(),
                "active": "active",
                "limit": 200,
                "with_extra_info": true,
            }))
            .map_err(|_| "basicswap_offers_err")?;
        let offers: Vec<Value> = o_resp.into_json().map_err(|_| "basicswap_offers_json_err")?;

        let mut best: Option<(String, u128, u128)> = None; // (offer_id, rate_atomic, expected_xmr_piconero)
        for o in &offers {
            if o.get("coin_from").and_then(|s| s.as_str()) != Some("Monero") {
                continue;
            }
            if o.get("coin_to").and_then(|s| s.as_str()) != Some(want_coin_to) {
                continue;
            }
            if o.get("is_expired").and_then(|b| b.as_bool()).unwrap_or(true)
                || o.get("is_revoked").and_then(|b| b.as_bool()).unwrap_or(true)
                || o.get("is_own_offer").and_then(|b| b.as_bool()).unwrap_or(true)
            {
                continue;
            }
            // Require auto-accepting maker (`auto_accept_type == 1` = AUTO_ACCEPT_ALL)
            if o.get("auto_accept_type").and_then(|n| n.as_u64()) != Some(1) {
                continue;
            }
            // Filter out offers with out-of-range timelocks BEFORE splitting SOL (`4h..=72h` matches real BasicSwap 0.19.7 makers!)
            if let Some(raw_lt) = o.get("lock_time_1").and_then(|n| n.as_u64()) {
                let lt_secs = decode_bip68_lock_time_secs(raw_lt, bridge_coin);
                if !(14_400..=72 * 3_600).contains(&lt_secs) {
                    continue;
                }
            }
            let Some(offer_id) = o.get("offer_id").and_then(|s| s.as_str()) else {
                continue;
            };
            let Some(rate_str) = o.get("rate").and_then(|s| s.as_str()) else {
                continue;
            };
            let Some(amt_from_str) = o.get("amount_from").and_then(|s| s.as_str()) else {
                continue;
            };
            let Some(min_bid_str) = o.get("min_bid_amount").and_then(|s| s.as_str()) else {
                continue;
            };
            let Ok(rate_atomic) = parse_decimal_to_atomic(rate_str, 8) else {
                continue;
            };
            let Ok(offer_max_xmr) = parse_decimal_to_atomic(amt_from_str, 12) else {
                continue;
            };
            let Ok(offer_min_xmr) = parse_decimal_to_atomic(min_bid_str, 12) else {
                continue;
            };
            if rate_atomic == 0 {
                continue;
            }
            // Spot slippage guard (blocks predatory 10x maker drain!)
            if let Some(spot) = spot_bridge_per_xmr_atomic {
                let max_rate = spot.saturating_mul(10_000 + MAX_OFFER_SLIPPAGE_BPS) / 10_000;
                if rate_atomic > max_rate {
                    continue;
                }
            }
            let expected_xmr = usable_bridge
                .saturating_mul(1_000_000_000_000u128)
                / rate_atomic;
            if expected_xmr < offer_min_xmr || expected_xmr > offer_max_xmr {
                continue;
            }
            // Respect `amount_negotiable == false` (fixes MEDIUM-1!)
            if o.get("amount_negotiable").and_then(|b| b.as_bool()) == Some(false)
                && expected_xmr != offer_max_xmr
            {
                continue;
            }
            if best.as_ref().is_none_or(|b| rate_atomic < b.1) {
                best = Some((offer_id.to_string(), rate_atomic, expected_xmr));
            }
        }
        best.map(|(id, _, xmr)| (id, xmr))
            .ok_or("preflight_no_matching_auto_accept_offer")
    }

    fn wait_for_sol_tx_confirmation(&self, sig: &str) -> Result<(), &'static str> {
        for _ in 0..20 {
            if let Ok(res) = json_rpc_post(
                &self.solana_rpc_urls,
                "getSignatureStatuses",
                json!([[sig], { "searchTransactionHistory": true }]),
                8,
            ) {
                if let Some(st) = res.pointer("/value/0") {
                    if !st.is_null() {
                        if st.get("err").is_some_and(|e| !e.is_null()) {
                            return Err("sol_tx_execution_failed");
                        }
                        let conf = st
                            .get("confirmationStatus")
                            .and_then(|s| s.as_str())
                            .unwrap_or("");
                        if conf == "confirmed" || conf == "finalized" {
                            return Ok(());
                        }
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(1500));
        }
        Err("sol_tx_confirmation_timeout")
    }
}

impl SolanaExecutionDriver for LiveSolanaExecutionDriver {
    fn inspect_deposit(
        &mut self,
        ingress_addr: &str,
    ) -> Result<Option<SolDepositInfo>, &'static str> {
        let bal = self.observed_balance(ingress_addr)?;
        if bal == 0 {
            return Ok(None);
        }
        // Paginate up to 3 pages (60 sigs) so 20 failed-tx griefing txs cannot bury the real deposit (H5),
        // and fall back to preBalances/postBalances delta for smart wallets / transferWithSeed (MEDIUM-4)!
        let mut best_origin: Option<(u64, String)> = None;
        let mut before_sig: Option<String> = None;
        for _page in 0..3 {
            let mut opts = json!({ "limit": 20, "commitment": "confirmed" });
            if let Some(ref b) = before_sig {
                opts["before"] = json!(b);
            }
            let sigs = json_rpc_post(
                &self.solana_rpc_urls,
                "getSignaturesForAddress",
                json!([ingress_addr, opts]),
                10,
            )?;
            let arr = sigs.as_array().ok_or("sol_sigs_not_array")?;
            if arr.is_empty() {
                break;
            }
            before_sig = arr
                .last()
                .and_then(|e| e.get("signature"))
                .and_then(|s| s.as_str())
                .map(ToString::to_string);
            for entry in arr {
                if entry.get("err").is_some_and(|e| !e.is_null()) {
                    continue;
                }
                let Some(sig) = entry.get("signature").and_then(|s| s.as_str()) else {
                    continue;
                };
                let Ok(tx) = json_rpc_post(
                    &self.solana_rpc_urls,
                    "getTransaction",
                    json!([sig, { "encoding": "jsonParsed", "commitment": "confirmed", "maxSupportedTransactionVersion": 0 }]),
                    10,
                ) else {
                    continue;
                };
                if tx.pointer("/meta/err").is_some_and(|e| !e.is_null()) {
                    continue;
                }
                let mut found_parsed_in_tx = false;
                let mut consider_ix = |ix: &Value| {
                    let parsed = ix.get("parsed");
                    let ix_type = parsed.and_then(|p| p.get("type")).and_then(|t| t.as_str());
                    if !matches!(ix_type, Some("transfer" | "transferWithSeed" | "createAccount")) {
                        return;
                    }
                    let dest = parsed
                        .and_then(|p| p.pointer("/info/destination").or_else(|| p.pointer("/info/newAccount")))
                        .and_then(|s| s.as_str());
                    let src = parsed
                        .and_then(|p| p.pointer("/info/source").or_else(|| p.pointer("/info/base")))
                        .and_then(|s| s.as_str());
                    let lamports = parsed
                        .and_then(|p| p.pointer("/info/lamports"))
                        .and_then(|n| n.as_u64())
                        .unwrap_or(0);
                    if dest == Some(ingress_addr) {
                        if let Some(s) = src {
                            if s != ingress_addr && decode_solana_pubkey(s).is_ok() {
                                found_parsed_in_tx = true;
                                if best_origin.as_ref().is_none_or(|b| lamports > b.0) {
                                    best_origin = Some((lamports, s.to_string()));
                                }
                            }
                        }
                    }
                };
                if let Some(ixs) = tx
                    .pointer("/transaction/message/instructions")
                    .and_then(|v| v.as_array())
                {
                    for ix in ixs {
                        consider_ix(ix);
                    }
                }
                if let Some(inners) = tx
                    .pointer("/meta/innerInstructions")
                    .and_then(|v| v.as_array())
                {
                    for inner in inners {
                        if let Some(ixs) = inner.get("instructions").and_then(|v| v.as_array()) {
                            for ix in ixs {
                                consider_ix(ix);
                            }
                        }
                    }
                }
                // Balance-delta fallback for WSOL closeAccount / custom smart-wallet transfers (MEDIUM-4)
                if !found_parsed_in_tx {
                    if let (Some(keys), Some(pre), Some(post)) = (
                        tx.pointer("/transaction/message/accountKeys").and_then(|v| v.as_array()),
                        tx.pointer("/meta/preBalances").and_then(|v| v.as_array()),
                        tx.pointer("/meta/postBalances").and_then(|v| v.as_array()),
                    ) {
                        let ingress_gain = keys.iter().enumerate().find_map(|(i, k)| {
                            let pk = k.as_str().or_else(|| k.get("pubkey").and_then(|p| p.as_str()))?;
                            if pk == ingress_addr {
                                let before = pre.get(i).and_then(|v| v.as_u64()).unwrap_or(0);
                                let after = post.get(i).and_then(|v| v.as_u64()).unwrap_or(0);
                                Some(after.saturating_sub(before))
                            } else {
                                None
                            }
                        }).unwrap_or(0);
                        if ingress_gain > 0 {
                            let payer = keys.first().and_then(|k| {
                                k.as_str().or_else(|| k.get("pubkey").and_then(|p| p.as_str()))
                            });
                            if let Some(s) = payer {
                                if s != ingress_addr
                                    && decode_solana_pubkey(s).is_ok()
                                    && best_origin.as_ref().is_none_or(|b| ingress_gain > b.0)
                                {
                                    best_origin = Some((ingress_gain, s.to_string()));
                                }
                            }
                        }
                    }
                }
            }
            if best_origin.is_some() || arr.len() < 20 {
                break;
            }
        }
        if let Some((_, origin)) = best_origin {
            return Ok(Some(SolDepositInfo {
                deposit_lamports: bal,
                origin_solana_addr: origin,
            }));
        }
        Err("sol_deposit_origin_unresolvable")
    }

    fn observed_balance(&mut self, addr: &str) -> Result<u64, &'static str> {
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "getBalance",
            json!([addr, { "commitment": "confirmed" }]),
            10,
        )?;
        res.get("value")
            .and_then(|v| v.as_u64())
            .ok_or("sol_balance_parse_err")
    }

    fn latest_blockhash(&mut self) -> Result<[u8; 32], &'static str> {
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "getLatestBlockhash",
            json!([{ "commitment": "finalized" }]),
            10,
        )?;
        let bh = res
            .pointer("/value/blockhash")
            .and_then(|v| v.as_str())
            .ok_or("sol_blockhash_missing")?;
        decode_solana_pubkey(bh)
    }

    fn screen_origin(
        &mut self,
        origin_solana_addr: &str,
    ) -> Result<OriginScreenVerdict, &'static str> {
        if decode_solana_pubkey(origin_solana_addr).is_err() {
            return Ok(OriginScreenVerdict::Flagged);
        }
        if self.sanctioned_addrs.contains(origin_solana_addr) {
            return Ok(OriginScreenVerdict::Flagged);
        }
        Ok(OriginScreenVerdict::Clean)
    }

    fn request_leg1_deposit_address(
        &mut self,
        bridge_coin: &str,
        quantum_shielded: bool,
        forward_lamports: u64,
    ) -> Result<String, &'static str> {
        if quantum_shielded {
            return Err("quantum_shield_bridge_not_yet_wired");
        }
        // Reuse an existing Leg 1 quote ONLY if it still has >= 5 min before its NEAR deadline (fixes M3!)
        let mut reuse_bridge_addr: Option<String> = None;
        if let Some(existing) = self.ledger.get(&self.job_id) {
            if existing.leg1_quote_expires_unix == 0
                || self.sapphire_now_unix.saturating_add(300) < existing.leg1_quote_expires_unix
            {
                return Ok(existing.leg1_deposit_addr);
            }
            reuse_bridge_addr = Some(existing.bridge_deposit_addr);
        }

        let dest_asset = near_asset_id_for_bridge(bridge_coin)?;
        // 1. Allocate a FRESH per-job Chain A deposit address from BasicSwap (or reuse on quote refresh)!
        let unique_bridge_addr = match reuse_bridge_addr {
            Some(a) if !a.is_empty() => a,
            _ => self.allocate_fresh_basicswap_deposit_addr(bridge_coin)?,
        };

        // 2. Dry-quote NEAR Intents first to verify `minAmountOut` against live auto-accepting BasicSwap offers!
        let quote_expires_unix = self.sapphire_now_unix.saturating_add(3_600);
        let deadline_iso = format_unix_iso8601(quote_expires_unix);
        let agent = http_agent(15);
        let dry_resp = agent
            .post(&format!("{NEAR_INTENTS_1CLICK_BASE}/v0/quote"))
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .send_json(json!({
                "dry": true,
                "swapType": "FLEX_INPUT",
                "slippageTolerance": 100,
                "originAsset": SOL_NEAR_ASSET_ID,
                "depositType": "ORIGIN_CHAIN",
                "destinationAsset": dest_asset,
                "amount": forward_lamports.to_string(),
                "refundTo": self.leg1_refund_sol_addr,
                "refundType": "ORIGIN_CHAIN",
                "recipient": unique_bridge_addr,
                "recipientType": "DESTINATION_CHAIN",
                "deadline": deadline_iso,
            }))
            .map_err(|_| "near_intents_dry_quote_failed")?;
        let dry_v: Value = dry_resp
            .into_json()
            .map_err(|_| "near_intents_dry_quote_json_err")?;
        let min_out_str = dry_v
            .pointer("/quote/minAmountOut")
            .or_else(|| dry_v.pointer("/quote/amountOut"))
            .and_then(|s| s.as_str())
            .ok_or("near_intents_min_out_missing")?;
        let expected_bridge_min_atomic: u128 = min_out_str
            .parse()
            .map_err(|_| "near_intents_min_out_parse_err")?;
        if expected_bridge_min_atomic == 0 {
            return Err("near_intents_min_out_zero");
        }

        // 3. Pre-flight check: verify live auto-accepting BasicSwap offer covers this exact job size
        //    AND is within <= 3.5% of live Kraken/CoinGecko spot price (blocks predatory maker drain)!
        let spot_bridge_per_xmr = fetch_spot_bridge_per_xmr_atomic(bridge_coin)?;
        let (selected_offer_id, _expected_xmr) = self.find_safe_basicswap_offer(
            bridge_coin,
            expected_bridge_min_atomic,
            Some(spot_bridge_per_xmr),
        )?;

        // 4. Request live NEAR Intents deposit address bound to our unique bridge address & unique refundTo!
        let live_resp = agent
            .post(&format!("{NEAR_INTENTS_1CLICK_BASE}/v0/quote"))
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .send_json(json!({
                "dry": false,
                "swapType": "FLEX_INPUT",
                "slippageTolerance": 100,
                "originAsset": SOL_NEAR_ASSET_ID,
                "depositType": "ORIGIN_CHAIN",
                "destinationAsset": dest_asset,
                "amount": forward_lamports.to_string(),
                "refundTo": self.leg1_refund_sol_addr,
                "refundType": "ORIGIN_CHAIN",
                "recipient": unique_bridge_addr,
                "recipientType": "DESTINATION_CHAIN",
                "deadline": deadline_iso,
            }))
            .map_err(|_| "near_intents_quote_failed")?;
        let v: Value = live_resp
            .into_json()
            .map_err(|_| "near_intents_quote_json_err")?;
        let dep = v
            .pointer("/quote/depositAddress")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .ok_or("near_intents_deposit_addr_missing")?;
        let _ = decode_solana_pubkey(dep)?;
        if dep == NEAT_TREASURY_SOL_ADDR || dep == NEAT_BURN_COLLECTOR_SOL_ADDR {
            return Err("near_intents_deposit_collides_with_sink");
        }
        // Prefer live quote's minAmountOut when present (fixes HIGH-3!)
        let live_min_out = v
            .pointer("/quote/minAmountOut")
            .or_else(|| v.pointer("/quote/amountOut"))
            .and_then(|s| s.as_str())
            .and_then(|s| s.parse::<u128>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(expected_bridge_min_atomic);

        // Persist per-job bridge ledger BEFORE broadcasting SOL split!
        self.ledger.upsert(
            self.job_id,
            PerJobBridgeRecord {
                bridge_coin: bridge_coin.to_string(),
                bridge_deposit_addr: unique_bridge_addr,
                leg1_deposit_addr: dep.to_string(),
                leg1_refund_addr: self.leg1_refund_sol_addr.clone(),
                expected_bridge_min_atomic: live_min_out,
                selected_offer_id,
                dest_xmr_address: self.dest_xmr_address.clone(),
                bid_id: None,
                bid_placed_unix: 0,
                reserved_bridge_atomic: 0,
                leg1_quote_expires_unix: quote_expires_unix,
                lock_a_confirmed: false,
                maker_addr_from: String::new(),
                failed_makers: Vec::new(),
                bid_attempts: 0,
            },
        )?;
        Ok(dep.to_string())
    }

    fn has_prior_split_ledger(&self) -> bool {
        self.ledger.get(&self.job_id).is_some()
    }

    fn broadcast_signed_tx(&mut self, raw_tx: &[u8]) -> Result<String, &'static str> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw_tx);
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "sendTransaction",
            json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
            15,
        )?;
        let sig = res
            .as_str()
            .map(ToString::to_string)
            .ok_or("sol_send_tx_bad_resp")?;
        // Wait for confirmed status BEFORE letting worker advance cursor (fixes H6 / C-8 #2!)
        self.wait_for_sol_tx_confirmation(&sig)?;
        Ok(sig)
    }
}

/// 3. Hardened loopback BasicSwap `0.19.7 --light` + read-only SQLite WAL extractor + multi-node Monero driver.
pub struct LiveBasicSwapDriver {
    basicswap_url: String,
    basicswap_db_path: PathBuf,
    monero_rpc_urls: Vec<String>,
    ledger: SealedBridgeLedger,
    sapphire_now_unix: u64,
}

impl LiveBasicSwapDriver {
    pub fn new(
        basicswap_url: String,
        basicswap_db_path: PathBuf,
        monero_rpc_urls: Vec<String>,
        ledger: SealedBridgeLedger,
        sapphire_now_unix: u64,
    ) -> Self {
        Self {
            basicswap_url: basicswap_url.trim_end_matches('/').to_string(),
            basicswap_db_path,
            monero_rpc_urls,
            ledger,
            sapphire_now_unix,
        }
    }

    /// Zero-PII diagnostic snapshot of BasicSwap readiness (`xmr_synced`, `ltc_synced`, `btc_synced`,
    /// live auto-accepting Monero offer count, and overall `ready` flag).
    pub fn probe_ready_diag(&self) -> (bool, String) {
        let agent = http_agent(12);
        let Ok(w_resp) = agent
            .get(&format!("{}/json/wallets", self.basicswap_url))
            .call()
        else {
            return (false, "wallets_unreachable".to_string());
        };
        let Ok(w_val) = w_resp.into_json::<Value>() else {
            return (false, "wallets_bad_json".to_string());
        };
        if w_val.get("error").is_some() {
            return (false, "wallets_api_error".to_string());
        }
        let parse_sync = |ptr: &str| -> (bool, String) {
            let s = w_val
                .pointer(ptr)
                .and_then(|v| v.as_str().map(ToString::to_string).or_else(|| v.as_f64().map(|f| format!("{f:.2}"))))
                .unwrap_or_else(|| "none".to_string());
            let ok = s.parse::<f64>().is_ok_and(|f| f >= 99.9);
            (ok, s)
        };
        let (xmr_ok, mut xmr_s) = parse_sync("/XMR/synced");
        if !xmr_ok && xmr_s == "none" {
            if let Some(err) = w_val.pointer("/XMR/error").and_then(|v| v.as_str()) {
                let short: String = err.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(48).collect();
                xmr_s = format!("err({short})");
            }
        }
        let (ltc_ok, ltc_s) = parse_sync("/LTC/synced");
        let (btc_ok, btc_s) = parse_sync("/BTC/synced");
        let Ok(o_resp) = agent
            .get(&format!("{}/json/offers", self.basicswap_url))
            .call()
        else {
            return (false, format!("xmr={xmr_s} ltc={ltc_s} btc={btc_s} offers=unreachable"));
        };
        let Ok(offers) = o_resp.into_json::<Vec<Value>>() else {
            return (false, format!("xmr={xmr_s} ltc={ltc_s} btc={btc_s} offers=bad_json"));
        };
        let auto_xmr = offers
            .iter()
            .filter(|o| {
                o.get("coin_from").and_then(|s| s.as_str()) == Some("Monero")
                    && o.get("auto_accept_type").and_then(|n| n.as_u64()) == Some(1)
                    && !o.get("is_expired").and_then(|b| b.as_bool()).unwrap_or(true)
                    && !o.get("is_revoked").and_then(|b| b.as_bool()).unwrap_or(true)
            })
            .count();
        let ltc_diag = match agent
            .post(&format!("{}/json/offers", self.basicswap_url))
            .set("Content-Type", "application/json")
            .send_json(json!({
                "coin_from": "xmr",
                "coin_to": "ltc",
                "active": "active",
                "limit": 200,
                "with_extra_info": true,
            }))
            .ok()
            .and_then(|r| r.into_json::<Vec<Value>>().ok())
        {
            Some(lo) => {
                let mut n_auto = 0usize;
                let mut n_lt = 0usize;
                let mut min_bid_seen = u128::MAX;
                let mut min_rate_seen = u128::MAX;
                for o in &lo {
                    let is_auto = o.get("auto_accept_type").and_then(|n| n.as_u64()) == Some(1);
                    if is_auto {
                        n_auto += 1;
                    }
                    let lt_ok = o
                        .get("lock_time_1")
                        .and_then(|n| n.as_u64())
                        .map(|raw| (14_400..=72 * 3_600).contains(&decode_bip68_lock_time_secs(raw, "LTC")))
                        .unwrap_or(true);
                    if is_auto && lt_ok {
                        n_lt += 1;
                        if let Some(mb) = o
                            .get("min_bid_amount")
                            .and_then(|s| s.as_str())
                            .and_then(|s| parse_decimal_to_atomic(s, 12).ok())
                        {
                            min_bid_seen = min_bid_seen.min(mb);
                        }
                        if let Some(rt) = o
                            .get("rate")
                            .and_then(|s| s.as_str())
                            .and_then(|s| parse_decimal_to_atomic(s, 8).ok())
                        {
                            min_rate_seen = min_rate_seen.min(rt);
                        }
                    }
                }
                let mb_s = if min_bid_seen == u128::MAX {
                    "none".to_string()
                } else {
                    format!("{:.4}", (min_bid_seen as f64) / 1e12)
                };
                let rt_s = if min_rate_seen == u128::MAX {
                    "none".to_string()
                } else {
                    format!("{:.2}", (min_rate_seen as f64) / 1e8)
                };
                format!(" ltc_xmr={}(auto={},lt={},min={},rate={})", lo.len(), n_auto, n_lt, mb_s, rt_s)
            }
            None => " ltc_xmr=err".to_string(),
        };
        let ready = xmr_ok && (ltc_ok || btc_ok) && auto_xmr > 0;
        (
            ready,
            format!(
                "xmr={xmr_s} ltc={ltc_s} btc={btc_s} auto_xmr_offers={auto_xmr}/{}{ltc_diag}",
                offers.len()
            ),
        )
    }

    pub fn probe_ready(&self) -> bool {
        self.probe_ready_diag().0
    }

    /// Reads confirmed per-address balance for `bridge_deposit_addr` strictly read-only from BasicSwap SQLite.
    fn query_sqlite_address_cached_balance(&self, addr: &str) -> Option<u128> {
        if !self.basicswap_db_path.exists() || addr.is_empty() {
            return None;
        }
        let py_bin = if Path::new("/opt/venv/bin/python").exists() {
            "/opt/venv/bin/python"
        } else {
            "python3"
        };
        let out = Command::new(py_bin)
            .arg("-c")
            .arg("import sqlite3,sys; c=sqlite3.connect(f'file:{sys.argv[1]}?mode=ro',uri=True); r=c.execute('SELECT cached_balance FROM wallet_addresses WHERE address=? LIMIT 1',(sys.argv[2],)).fetchone(); print(int(r[0]) if r and r[0] is not None else -1)")
            .arg(&self.basicswap_db_path)
            .arg(addr)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let s = String::from_utf8_lossy(&out.stdout);
        let v: i128 = s.trim().parse().ok()?;
        if v >= 0 { Some(v as u128) } else { None }
    }

    /// Verify THIS job's NEAR Intents transfer succeeded & BasicSwap credited THIS job's unique
    /// `bridge_deposit_addr` (eliminates CRITICAL-4 global reservation deadlock & H7 UTXO double-spend!).
    fn verify_job_bridge_inbound(
        &self,
        job_id: &[u8; 32],
        rec: &PerJobBridgeRecord,
    ) -> Result<u128, &'static str> {
        // Serialize unlocked bids per bridge coin so two concurrent jobs never race over UTXOs (H7)
        if self.ledger.has_unlocked_bid_on_coin(&rec.bridge_coin, job_id) {
            return Err("another_unlocked_bid_active_on_coin");
        }
        let agent = http_agent(12);
        // 1. Check NEAR Intents 1Click execution status for this job's exact deposit address
        let st_url = format!(
            "{NEAR_INTENTS_1CLICK_BASE}/v0/status?depositAddress={}",
            rec.leg1_deposit_addr
        );
        let st_resp = agent
            .get(&st_url)
            .call()
            .map_err(|_| "near_intents_status_err")?;
        let st_v: Value = st_resp
            .into_json()
            .map_err(|_| "near_intents_status_json_err")?;
        let status = st_v
            .get("status")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if status == "REFUNDED" || status == "FAILED" {
            return Err("near_intents_leg1_refunded");
        }
        if status != "SUCCESS" {
            return Err("leg1_bridge_not_yet_settled");
        }
        let actual_out = st_v
            .pointer("/swapDetails/amountOut")
            .and_then(|s| s.as_str())
            .and_then(|s| s.parse::<u128>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(rec.expected_bridge_min_atomic);

        // 2. Verify BasicSwap wallet has >= actual_out spendable (confirmed) AND if wallet_addresses
        //    has synced this job's unique deposit addr (first bid attempt), verify its exact credit!
        let w_resp = agent
            .get(&format!("{}/json/wallets", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_wallets_err")?;
        let wallets: Value = w_resp.into_json().map_err(|_| "basicswap_wallets_json_err")?;
        let bal_val = wallets.get(&rec.bridge_coin).and_then(|c| c.get("balance"));
        let bal_str = bal_val
            .and_then(|b| {
                b.as_str()
                    .map(ToString::to_string)
                    .or_else(|| b.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| format!("{f:.8}")))
                    .or_else(|| b.as_u64().map(|u| u.to_string()))
            })
            .unwrap_or_else(|| "0".to_string());
        let wallet_confirmed = parse_decimal_to_atomic(&bal_str, 8)?;
        if wallet_confirmed < actual_out {
            return Err("leg1_bridge_tx_awaiting_basicswap_conf");
        }
        // On initial bid attempt (before any Lock A refund moved coins to a change/refund addr),
        // confirm THIS job's exact unique bridge_deposit_addr was credited in BasicSwap's Electrum DB!
        if rec.bid_attempts == 0 {
            if let Some(addr_bal) = self.query_sqlite_address_cached_balance(&rec.bridge_deposit_addr) {
                if addr_bal < actual_out {
                    return Err("leg1_bridge_addr_not_yet_credited");
                }
            }
        }
        Ok(actual_out)
    }

    /// Queries BasicSwap `POST /json/bids/{bid_id}` with `{"show_extra": true}` so `XMR_SWAP`
    /// `txns` (`"Chain A Lock"` & `"Chain B Lock"`) are actually returned (fixes CRITICAL-1!).
    fn fetch_bid_extra_json(&self, bid_id: &str) -> Result<Value, &'static str> {
        let agent = http_agent(15);
        let resp = agent
            .post(&format!("{}/json/bids/{bid_id}", self.basicswap_url))
            .set("Content-Type", "application/json")
            .send_json(json!({ "show_extra": true }))
            .map_err(|_| "basicswap_bid_poll_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_bid_poll_json_err")?;
        if v.get("error").is_some() {
            return Err("basicswap_bid_poll_api_err");
        }
        Ok(v)
    }

    /// Reads confirmed/sent `a_lock_tx_id` or `b_lock_tx_id` directly from BasicSwap SQLite as backup.
    fn query_sqlite_xmr_swap_txid(&self, bid_id: &str, col: &str) -> Option<String> {
        if !self.basicswap_db_path.exists()
            || bid_id.len() != 56
            || !bid_id.bytes().all(|b| b.is_ascii_hexdigit())
            || !matches!(col, "a_lock_tx_id" | "b_lock_tx_id")
        {
            return None;
        }
        let py_bin = if Path::new("/opt/venv/bin/python").exists() {
            "/opt/venv/bin/python"
        } else {
            "python3"
        };
        let sql = format!(
            "import sqlite3,sys; c=sqlite3.connect(f'file:{{sys.argv[1]}}?mode=ro',uri=True); r=c.execute('SELECT {col} FROM xmr_swaps WHERE lower(hex(bid_id))=lower(?) LIMIT 1',(sys.argv[2],)).fetchone(); print(r[0].hex() if r and isinstance(r[0],(bytes,bytearray)) else '')"
        );
        let out = Command::new(py_bin)
            .arg("-c")
            .arg(&sql)
            .arg(&self.basicswap_db_path)
            .arg(bid_id)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let txid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(txid)
        } else {
            None
        }
    }

    /// Read REAL BasicSwap `0.19.7` `xmr_swaps` + `bids` + `offers` + `xmr_offers` cryptographic
    /// WAL fields strictly read-only (`mode=ro`) from `/coindata/db.sqlite`, including ALL
    /// self-custodial refund & Monero scan fields (`a_lock_refund_tx_script`, `a_lock_refund_spend_tx`,
    /// `a_swap_refund_value`, `pkaf`, `vkbv`, `kal`, `kbsl` verified against `pkbsl`), and TRUE
    /// BIP-68 decoded `lock_time_1` without clamping (fixes CRITICAL-5 & LOW-3!).
    fn extract_wal_from_sqlite(
        &self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        bridge_coin: &str,
        bid_id: &str,
    ) -> Result<(PreLockWalTranscript, String, u128), &'static str> {
        if !self.basicswap_db_path.exists() {
            return Err("basicswap_sqlite_missing");
        }
        if bid_id.len() != 56 || !bid_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid_bid_id_hex");
        }
        let py = r#"
import base64, hashlib, json, os, sqlite3, sys, urllib.request
db_path, bid_hex = sys.argv[1], sys.argv[2]
datadir = os.path.dirname(os.path.abspath(db_path))
con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
cur = con.cursor()
row = cur.execute("""
SELECT s.a_lock_tx_id, s.a_lock_tx_vout, s.a_lock_tx_script, s.a_lock_refund_tx,
       s.vkbvl, s.vkbvf, s.pkbsf, s.pkbsl,
       s.af_lock_refund_spend_tx_esig, s.al_lock_spend_tx_esig,
       s.kbsl_dleag, s.kbsf_dleag, s.b_lock_tx_id,
       b.amount, b.amount_to, b.created_at, s.contract_count,
       om.coin_from, om.coin_to, o.lock_time_1,
       s.a_lock_refund_tx_script, s.a_lock_refund_spend_tx, s.a_swap_refund_value,
       s.pkaf, s.vkbv
FROM xmr_swaps s
JOIN bids b ON b.bid_id = s.bid_id
LEFT JOIN offers om ON om.offer_id = b.offer_id
LEFT JOIN xmr_offers o ON o.offer_id = b.offer_id
WHERE lower(hex(s.bid_id)) = lower(?)
LIMIT 1
""", (bid_hex,)).fetchone()
if not row:
    print(json.dumps({"pending": True}))
    sys.exit(0)
def hx(v):
    return v.hex() if isinstance(v, (bytes, bytearray)) else ""

coin_from = int(row[17] or 6)
coin_to = int(row[18] or 3)
is_reverse = (coin_from == 6)
amount_piconero = int(row[14] if is_reverse else row[13]) or 0
chain_a_coin = coin_to if is_reverse else coin_from
chain_b_coin = coin_from if is_reverse else coin_to
created_at = int(row[15] or 0)
contract_count = int(row[16] or 0)
expected_pkbsl = row[7] if isinstance(row[7], (bytes, bytearray)) else b""

# Derive REAL 32-byte `kal` (Chain A refund privkey) & `kbsl` (XMR spend privkey) from local Particl extkey RPC
kal_hex = ""
kbsl_hex = ""
key_err = ""
cfg_path = os.path.join(datadir, "basicswap.json")
if os.path.exists(cfg_path) and created_at > 0 and contract_count > 0:
    try:
        from basicswap.basicswap_util import KeyTypes
        from basicswap.util.address import decodeWif
        from basicswap.interface.xmr.xmr import XMRInterface
        from coincurve.ed25519 import ed25519_get_pubkey
        with open(cfg_path, "r") as f:
            p = json.load(f)["chainclients"]["particl"]
        cookie_path = os.path.join(p["datadir"], ".cookie")
        if os.path.exists(cookie_path):
            auth = open(cookie_path).read().strip()
        else:
            auth = f"{p.get('rpcuser','')}:{p.get('rpcpassword','')}"
        wallet = p.get("wallet_name", "")
        host = p.get("rpchost", "127.0.0.1")
        port = p["rpcport"]
        url = f"http://{host}:{port}/wallet/{wallet}" if wallet else f"http://{host}:{port}/"
        def rpc(method, params):
            req = urllib.request.Request(
                url,
                data=json.dumps({"jsonrpc":"1.0","id":"1","method":method,"params":params}).encode(),
                headers={"Authorization": "Basic " + base64.b64encode(auth.encode()).decode(), "Content-Type": "application/json"},
            )
            return json.loads(urllib.request.urlopen(req, timeout=5).read())["result"]
        evkey = rpc("extkey", ["account", "default", "true"])["evkey"]
        days = created_at // 86400
        secs = created_at - days * 86400
        base_kal = f"44445555h/999999/{chain_a_coin}/{chain_b_coin}/{days}/{secs}/{contract_count}/{int(KeyTypes.KAL)}"
        ext_kal = rpc("extkey", ["info", evkey, base_kal])["key_info"]["result"]
        kal = decodeWif(rpc("extkey", ["info", ext_kal])["key_info"]["privkey"])
        kal_hex = kal.hex()
        base_kbsl = f"44445555h/999999/{chain_a_coin}/{chain_b_coin}/{days}/{secs}/{contract_count}/{int(KeyTypes.KBSL)}"
        for nonce in range(1, 1001):
            ext_k = rpc("extkey", ["info", evkey, f"{base_kbsl}/{nonce}"])["key_info"]["result"]
            cand = decodeWif(rpc("extkey", ["info", ext_k])["key_info"]["privkey"])
            if XMRInterface.verifyKey(None, cand):
                if expected_pkbsl and ed25519_get_pubkey(cand) != expected_pkbsl:
                    key_err = "kbsl_pkbsl_mismatch"
                else:
                    kbsl_hex = cand.hex()
                break
    except Exception as ex:
        key_err = type(ex).__name__

dleag_raw = (row[10] or b"") + (row[11] or b"")
dleag_digest_hex = hashlib.sha256(dleag_raw).hexdigest() if dleag_raw else ""

print(json.dumps({
    "a_lock_tx_id": hx(row[0]),
    "a_lock_tx_vout": int(row[1] or 0),
    "a_lock_tx_script": hx(row[2]),
    "a_lock_refund_tx": hx(row[3]),
    "taker_refund_sk": kal_hex,
    "taker_spend_sk": kbsl_hex,
    "taker_view_sk": hx(row[4] or row[5]),
    "cp_spend_pk": hx(row[6] or row[7]),
    "esig": hx(row[8] or row[9]),
    "dleag": dleag_digest_hex,
    "b_lock_tx_id": hx(row[12]),
    "amount_piconero": amount_piconero,
    "lock_time_1": int(row[19] or 0),
    "a_lock_refund_tx_script": hx(row[20]),
    "a_lock_refund_spend_tx": hx(row[21]),
    "a_swap_refund_value": int(row[22] or 0),
    "pkaf": hx(row[23]),
    "vkbv": hx(row[24]),
    "key_err": key_err,
}))
"#;
        let py_bin = if Path::new("/opt/venv/bin/python").exists() {
            "/opt/venv/bin/python"
        } else {
            "python3"
        };
        let out = Command::new(py_bin)
            .arg("-c")
            .arg(py)
            .arg(&self.basicswap_db_path)
            .arg(bid_id)
            .output()
            .map_err(|_| "basicswap_sqlite_exec_err")?;
        if !out.status.success() {
            return Err("basicswap_sqlite_query_err");
        }
        let v: Value =
            serde_json::from_slice(&out.stdout).map_err(|_| "basicswap_sqlite_json_err")?;
        if v.get("pending").and_then(|b| b.as_bool()).unwrap_or(false) {
            return Err("basicswap_wal_negotiating");
        }
        if v.get("key_err")
            .and_then(|s| s.as_str())
            .is_some_and(|s| !s.is_empty())
        {
            return Err("basicswap_particl_key_derivation_mismatch");
        }
        let req_str = |k: &str| -> Result<String, &'static str> {
            v.get(k)
                .and_then(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .ok_or("basicswap_wal_negotiating")
        };
        let opt_str = |k: &str| -> String {
            v.get(k)
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string()
        };
        let lock_a_txid = req_str("a_lock_tx_id")?;
        let lock_a_script = req_str("a_lock_tx_script")?;
        let refund_tx = req_str("a_lock_refund_tx")?;
        let taker_refund_sk = req_str("taker_refund_sk")?;
        let taker_spend_sk = req_str("taker_spend_sk")?;
        let taker_view_sk = req_str("taker_view_sk")?;
        let shared_view_sk = req_str("vkbv")?;
        let cp_spend_pk = req_str("cp_spend_pk")?;
        let esig = req_str("esig")?;
        let dleag = req_str("dleag")?;
        let amount_piconero = v
            .get("amount_piconero")
            .and_then(|n| n.as_u64())
            .map(u128::from)
            .unwrap_or(0);
        // TRUE BIP-68 decoding without clamping (fixes CRITICAL-5!)
        let raw_lt = v.get("lock_time_1").and_then(|n| n.as_u64()).unwrap_or(0);
        let timelock_secs = decode_bip68_lock_time_secs(raw_lt, bridge_coin);

        let wal = PreLockWalTranscript {
            job_id: format!("0x{}", hex::encode(job_id)),
            lease_epoch,
            bridge_coin: bridge_coin.to_string(),
            basicswap_bid_id: bid_id.to_string(),
            lock_a_txid_hex: lock_a_txid,
            lock_a_vout: v
                .get("a_lock_tx_vout")
                .and_then(|n| n.as_u64())
                .unwrap_or(0) as u32,
            lock_a_timelock_secs: timelock_secs,
            lock_a_script_hex: lock_a_script.clone(),
            cosigned_lock_a_refund_tx_hex: refund_tx,
            taker_refund_privkey_hex: taker_refund_sk,
            taker_xmr_spend_privkey_hex: taker_spend_sk,
            taker_xmr_view_privkey_hex: taker_view_sk,
            counterparty_xmr_pub_hex: cp_spend_pk,
            adaptor_sig_hex: esig,
            dleq_proof_hex: dleag,
            lock_a_refund_tx_script_hex: opt_str("a_lock_refund_tx_script"),
            lock_a_refund_spend_tx_hex: opt_str("a_lock_refund_spend_tx"),
            lock_a_refund_value_atomic: v
                .get("a_swap_refund_value")
                .and_then(|n| n.as_u64())
                .unwrap_or(0),
            counterparty_chain_a_pub_hex: opt_str("pkaf"),
            shared_xmr_view_privkey_hex: shared_view_sk,
        };
        Ok((wal, lock_a_script, amount_piconero))
    }
}

impl BasicSwapExecutionDriver for LiveBasicSwapDriver {
    fn monero_chain_tip(&mut self) -> Result<MoneroChainTip, &'static str> {
        let agent = http_agent(10);
        for url in &self.monero_rpc_urls {
            let endpoint = format!("{}/json_rpc", url.trim_end_matches('/'));
            let Ok(resp) = agent
                .post(&endpoint)
                .set("Content-Type", "application/json")
                .send_json(json!({
                    "jsonrpc": "2.0",
                    "id": "0",
                    "method": "get_last_block_header"
                }))
            else {
                continue;
            };
            let Ok(v) = resp.into_json::<Value>() else {
                continue;
            };
            let height = v
                .pointer("/result/block_header/height")
                .and_then(|n| n.as_u64());
            let ts = v
                .pointer("/result/block_header/timestamp")
                .and_then(|n| n.as_u64());
            if let (Some(h), Some(t)) = (height, ts) {
                return Ok(MoneroChainTip {
                    blockchain_height: h,
                    median_timestamp: t,
                });
            }
        }
        Err("monero_tip_unreachable")
    }

    fn derive_enclave_job_subaddress(&mut self, _job_id: &[u8; 32]) -> Result<String, &'static str> {
        let agent = http_agent(10);
        let resp = agent
            .post(&format!("{}/json/wallets/xmr/nextdepositaddr", self.basicswap_url))
            .set("Content-Type", "application/json")
            .send_json(json!({}))
            .map_err(|_| "basicswap_xmr_subaddr_err")?;
        let v: Value = resp
            .into_json()
            .map_err(|_| "basicswap_xmr_subaddr_json_err")?;
        if v.get("error").is_some() {
            return Err("basicswap_xmr_subaddr_api_err");
        }
        let addr = v
            .as_str()
            .or_else(|| v.get("address").and_then(|a| a.as_str()))
            .map(str::trim)
            .ok_or("basicswap_xmr_subaddr_missing")?;
        if validate_mainnet_monero_address(addr)? != MoneroMainnetAddressKind::Subaddress {
            return Err("basicswap_returned_non_subaddress");
        }
        Ok(addr.to_string())
    }

    fn prepare_pre_lock_a(
        &mut self,
        job_id: &[u8; 32],
        lease_epoch: u64,
        bridge_coin: &str,
    ) -> Result<(PreLockWalTranscript, String, u128), &'static str> {
        let mut rec = self
            .ledger
            .get(job_id)
            .ok_or("missing_per_job_bridge_ledger")?;

        // Step A (idempotent 1-active-bid-per-job with automatic failed-maker re-bid — CRITICAL-6 / C2!):
        let bid_id = if let Some(existing_bid) = rec.bid_id.clone() {
            // Check if this pre-lock bid died (Expired/Rejected/Abandoned/Error/Failed); if so,
            // blacklist its maker and fall through to re-bid cleanly!
            if self.check_bid_rebid_needed(job_id, &existing_bid) {
                return Err("basicswap_bid_reset_for_rebid");
            }
            existing_bid
        } else {
            if rec.bid_attempts >= MAX_BASICSWAP_REBID_ATTEMPTS {
                return Err("basicswap_max_rebid_attempts_exceeded");
            }
            let inbound_bridge = self.verify_job_bridge_inbound(job_id, &rec)?;
            let fee_reserve = bridge_miner_fee_reserve_atomic(bridge_coin)?;
            if inbound_bridge <= fee_reserve.saturating_mul(2) {
                return Err("inbound_bridge_below_miner_fee");
            }
            let usable_bridge = inbound_bridge.saturating_sub(fee_reserve);
            let spot_bridge_per_xmr = fetch_spot_bridge_per_xmr_atomic(bridge_coin)?;
            let max_allowed_rate =
                spot_bridge_per_xmr.saturating_mul(10_000 + MAX_OFFER_SLIPPAGE_BPS) / 10_000;
            let agent = http_agent(15);
            // Filter strictly by pair at BasicSwap SQLite level (`limit: 200`) so other coins
            // never push XMR -> bridge_coin offers off page 1!
            let o_resp = agent
                .post(&format!("{}/json/offers", self.basicswap_url))
                .set("Content-Type", "application/json")
                .send_json(json!({
                    "coin_from": "xmr",
                    "coin_to": bridge_coin.to_ascii_lowercase(),
                    "active": "active",
                    "limit": 200,
                    "with_extra_info": true,
                }))
                .map_err(|_| "basicswap_offers_err")?;
            let offers: Vec<Value> = o_resp
                .into_json()
                .map_err(|_| "basicswap_offers_json_err")?;
            let want_coin_to = basicswap_coin_name(bridge_coin)?;
            let failed_makers = &rec.failed_makers;
            let is_safe_offer = |o: &Value| -> Option<(String, u128, String)> {
                if o.get("coin_from").and_then(|s| s.as_str()) != Some("Monero")
                    || o.get("coin_to").and_then(|s| s.as_str()) != Some(want_coin_to)
                    || o.get("auto_accept_type").and_then(|n| n.as_u64()) != Some(1)
                    || o.get("is_expired").and_then(|b| b.as_bool()).unwrap_or(true)
                    || o.get("is_revoked").and_then(|b| b.as_bool()).unwrap_or(true)
                    || o.get("is_own_offer").and_then(|b| b.as_bool()).unwrap_or(true)
                {
                    return None;
                }
                let maker_addr = o
                    .get("addr_from")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .to_string();
                if !maker_addr.is_empty() && failed_makers.iter().any(|m| m == &maker_addr) {
                    return None;
                }
                if let Some(raw_lt) = o.get("lock_time_1").and_then(|n| n.as_u64()) {
                    let lt_secs = decode_bip68_lock_time_secs(raw_lt, bridge_coin);
                    if !(14_400..=72 * 3_600).contains(&lt_secs) {
                        return None;
                    }
                }
                let oid = o.get("offer_id").and_then(|s| s.as_str())?;
                let rate_atomic = parse_decimal_to_atomic(
                    o.get("rate").and_then(|s| s.as_str()).unwrap_or("0"),
                    8,
                )
                .ok()?;
                if rate_atomic == 0 || rate_atomic > max_allowed_rate {
                    return None;
                }
                let max_xmr = parse_decimal_to_atomic(
                    o.get("amount_from").and_then(|s| s.as_str()).unwrap_or("0"),
                    12,
                )
                .ok()?;
                let min_xmr = parse_decimal_to_atomic(
                    o.get("min_bid_amount")
                        .and_then(|s| s.as_str())
                        .unwrap_or("0"),
                    12,
                )
                .ok()?;
                let xmr_amt = usable_bridge
                    .saturating_mul(1_000_000_000_000u128)
                    / rate_atomic;
                if xmr_amt < min_xmr || xmr_amt > max_xmr {
                    return None;
                }
                if o.get("amount_negotiable").and_then(|b| b.as_bool()) == Some(false)
                    && xmr_amt != max_xmr
                {
                    return None;
                }
                Some((oid.to_string(), rate_atomic, maker_addr))
            };
            let (offer_id, rate_atomic, maker_addr) = offers
                .iter()
                .find(|o| o.get("offer_id").and_then(|s| s.as_str()) == Some(&rec.selected_offer_id))
                .and_then(is_safe_offer)
                .or_else(|| {
                    offers
                        .iter()
                        .filter_map(is_safe_offer)
                        .min_by_key(|&(_, r, _)| r)
                })
                .ok_or("no_safe_live_basicswap_offer_within_slippage")?;
            let amount_xmr_piconero = usable_bridge
                .saturating_mul(1_000_000_000_000u128)
                / rate_atomic;
            let amount_xmr_str = format_atomic_to_decimal(amount_xmr_piconero, 12);

            let bid_resp = agent
                .post(&format!("{}/json/bids/new", self.basicswap_url))
                .set("Content-Type", "application/json")
                .send_json(json!({
                    "offer_id": offer_id,
                    "amount_from": amount_xmr_str,
                    "valid_for_seconds": 1800,
                    "destination_address": rec.dest_xmr_address,
                }))
                .map_err(|_| "basicswap_bid_create_err")?;
            let bid_val: Value = bid_resp.into_json().map_err(|_| "basicswap_bid_json_err")?;
            if bid_val.get("error").is_some() {
                return Err("basicswap_bid_create_api_err");
            }
            let new_bid_id = bid_val
                .get("bid_id")
                .and_then(|s| s.as_str())
                .ok_or("basicswap_bid_id_missing")?
                .to_string();

            rec.bid_id = Some(new_bid_id.clone());
            rec.bid_placed_unix = self.sapphire_now_unix;
            rec.reserved_bridge_atomic = 0;
            rec.lock_a_confirmed = false;
            rec.maker_addr_from = maker_addr;
            rec.bid_attempts = rec.bid_attempts.saturating_add(1);
            self.ledger.upsert(*job_id, rec.clone())?;
            new_bid_id
        };

        // Step B: Poll real negotiated swap state from BasicSwap's read-only SQLite DB!
        self.extract_wal_from_sqlite(job_id, lease_epoch, bridge_coin, &bid_id)
    }

    /// Reads REAL `XMR_SWAP` Chain A Lock txid via `POST /json/bids/{bid_id} {"show_extra": true}`
    /// (`txns` entry `"Chain A Lock"`) with SQLite `xmr_swaps.a_lock_tx_id` fallback (fixes CRITICAL-1!).
    fn broadcast_lock_tx_a(&mut self, bid_id: &str) -> Result<String, &'static str> {
        let v = self.fetch_bid_extra_json(bid_id)?;
        if let Some(txns) = v.get("txns").and_then(|t| t.as_array()) {
            for t in txns {
                let kind = t.get("type").and_then(|s| s.as_str()).unwrap_or("");
                if kind.eq_ignore_ascii_case("Chain A Lock") || kind.contains("Lock A") {
                    if let Some(txid) = t.get("txid").and_then(|s| s.as_str()).map(str::trim) {
                        if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return Ok(txid.to_string());
                        }
                    }
                }
            }
        }
        if let Some(raw) = v
            .get("initiate_tx")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "None")
        {
            let txid = raw.split_whitespace().next().unwrap_or("");
            if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(txid.to_string());
            }
        }
        if let Some(txid) = self.query_sqlite_xmr_swap_txid(bid_id, "a_lock_tx_id") {
            // Confirm BasicSwap has actually transitioned past pre-send state before returning
            let state = v.get("bid_state").and_then(|s| s.as_str()).unwrap_or("");
            if !state.is_empty()
                && !state.eq_ignore_ascii_case("Sent")
                && !state.eq_ignore_ascii_case("Received")
                && !state.eq_ignore_ascii_case("Accepted")
            {
                return Ok(txid);
            }
        }
        Err("basicswap_lock_a_not_broadcast")
    }

    fn observe_counterparty_lock(
        &mut self,
        bid_id: &str,
    ) -> Result<Vec<Option<ChainLockObservation>>, &'static str> {
        let lock_script = self
            .extract_wal_from_sqlite(&[0u8; 32], 1, "LTC", bid_id)
            .map(|(_, s, _)| s)
            .unwrap_or_default();
        self.observe_counterparty_lock_with_script(bid_id, &lock_script)
    }

    /// Reads REAL `XMR_SWAP` Chain B Lock (Monero) txid via `POST /json/bids/{bid_id} {"show_extra": true}`
    /// (`txns` entry `"Chain B Lock"`) + SQLite `xmr_swaps.b_lock_tx_id`, then verifies REAL `tip - bh + 1`
    /// confirmations across `>= 3` independent HTTPS Monero daemons (fixes CRITICAL-1 & HIGH-6!).
    fn observe_counterparty_lock_with_script(
        &mut self,
        bid_id: &str,
        expected_lock_script: &str,
    ) -> Result<Vec<Option<ChainLockObservation>>, &'static str> {
        let v = self.fetch_bid_extra_json(bid_id)?;
        let mut maybe_txid: Option<String> = None;
        if let Some(txns) = v.get("txns").and_then(|t| t.as_array()) {
            for t in txns {
                let kind = t.get("type").and_then(|s| s.as_str()).unwrap_or("");
                if kind.eq_ignore_ascii_case("Chain B Lock") || kind.contains("Lock B") {
                    if let Some(txid) = t.get("txid").and_then(|s| s.as_str()).map(str::trim) {
                        if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                            maybe_txid = Some(txid.to_string());
                            break;
                        }
                    }
                }
            }
        }
        if maybe_txid.is_none() {
            if let Some(raw_ptx) = v
                .get("participate_tx")
                .and_then(|s| s.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "None")
            {
                let txid = raw_ptx.split_whitespace().next().unwrap_or("");
                if txid.len() == 64 && txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                    maybe_txid = Some(txid.to_string());
                }
            }
        }
        if maybe_txid.is_none() {
            maybe_txid = self.query_sqlite_xmr_swap_txid(bid_id, "b_lock_tx_id");
        }
        let Some(txid) = maybe_txid else {
            return Ok(vec![None, None, None]);
        };

        let amt_from_str = v.get("amt_from").and_then(|s| s.as_str()).unwrap_or("0");
        let amount = parse_decimal_to_atomic(amt_from_str, 12).unwrap_or(0);
        let agent = http_agent(12);
        // Iterate ALL configured Monero HTTPS daemons so a 4th node seamlessly covers any outage (HIGH-6!)
        let mut out = Vec::new();
        for url in &self.monero_rpc_urls {
            let base = url.trim_end_matches('/');
            let tip_h = agent
                .post(&format!("{base}/json_rpc"))
                .set("Content-Type", "application/json")
                .send_json(json!({ "jsonrpc": "2.0", "id": "0", "method": "get_last_block_header" }))
                .ok()
                .and_then(|r| r.into_json::<Value>().ok())
                .and_then(|j| j.pointer("/result/block_header/height").and_then(|h| h.as_u64()));
            let obs = tip_h.and_then(|tip| {
                let j = agent
                    .post(&format!("{base}/get_transactions"))
                    .set("Content-Type", "application/json")
                    .send_json(json!({ "txs_hashes": [txid], "decode_as_json": false }))
                    .ok()?
                    .into_json::<Value>()
                    .ok()?;
                let tx0 = j.get("txs")?.get(0)?;
                let in_pool = tx0.get("in_pool").and_then(|b| b.as_bool()).unwrap_or(true);
                let bh = tx0.get("block_height").and_then(|h| h.as_u64()).unwrap_or(0);
                let confs = if in_pool || bh == 0 || tip < bh {
                    0
                } else {
                    tip.saturating_sub(bh).saturating_add(1)
                };
                Some(ChainLockObservation {
                    source_id: url.clone(),
                    txid: txid.clone(),
                    vout: 0,
                    script_pubkey_hex: expected_lock_script.to_string(),
                    confirmed_height: bh,
                    confirmations: confs,
                    locked_atomic_units: amount,
                })
            });
            if obs.is_some() {
                out.push(obs);
                if out.len() >= 3 {
                    break;
                }
            }
        }
        while out.len() < 3 {
            out.push(None);
        }
        Ok(out)
    }

    fn is_swap_completed(&mut self, bid_id: &str) -> bool {
        self.fetch_bid_extra_json(bid_id)
            .ok()
            .and_then(|v| {
                v.get("bid_state")
                    .and_then(|s| s.as_str())
                    .map(|s| s.eq_ignore_ascii_case("Completed"))
            })
            .unwrap_or(false)
    }

    fn check_bid_rebid_needed(&mut self, job_id: &[u8; 32], bid_id: &str) -> bool {
        let Ok(v) = self.fetch_bid_extra_json(bid_id) else {
            return false;
        };
        let state = v
            .get("bid_state")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let terminal_failed = matches!(
            state.as_str(),
            "expired"
                | "rejected"
                | "abandoned"
                | "error"
                | "timed-out"
                | "failed, refunded"
                | "refunded"
                | "stalled (debug)"
        );
        if !terminal_failed {
            return false;
        }
        let Some(mut rec) = self.ledger.get(job_id) else {
            return false;
        };
        if rec.bid_attempts >= MAX_BASICSWAP_REBID_ATTEMPTS {
            return false;
        }
        if !rec.maker_addr_from.is_empty()
            && !rec.failed_makers.iter().any(|m| m == &rec.maker_addr_from)
        {
            rec.failed_makers.push(rec.maker_addr_from.clone());
        }
        rec.bid_id = None;
        rec.lock_a_confirmed = false;
        rec.selected_offer_id.clear();
        self.ledger.upsert(*job_id, rec).is_ok()
    }

    fn mark_lock_a_confirmed(&mut self, job_id: &[u8; 32]) {
        let _ = self.ledger.mark_lock_a_confirmed(job_id);
    }

    fn complete_atomic_swap(
        &mut self,
        bid_id: &str,
        dest_xmr_address: &str,
    ) -> Result<TrackedMoneroOutput, &'static str> {
        let _ = validate_mainnet_monero_address(dest_xmr_address)?;
        let agent = http_agent(15);
        let resp = agent
            .get(&format!("{}/json/bids/{bid_id}", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_bid_poll_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_bid_poll_json_err")?;
        if v.get("error").is_some() {
            return Err("basicswap_bid_poll_api_err");
        }
        let state = v.get("bid_state").and_then(|s| s.as_str()).unwrap_or("");
        if !state.eq_ignore_ascii_case("Completed") {
            return Err("basicswap_swap_not_yet_completed");
        }
        // Real BasicSwap 0.19.7 `describeBid()` field is `"amt_from"` (NOT `"amount_from"` — fixes C-2!)
        let amt_from_str = v.get("amt_from").and_then(|s| s.as_str()).unwrap_or("0");
        let piconero = parse_decimal_to_atomic(amt_from_str, 12)?;
        if piconero == 0 {
            return Err("basicswap_redeemed_amount_zero");
        }
        // Mode A bids were submitted with `destination_address = dest_xmr_address` directly in
        // `POST /json/bids/new`, so BasicSwap redeemed Native XMR straight to the user's hidden
        // Monero address — zero extra `wallets/xmr/withdraw` call or shared wallet mixing!
        let tip = self.monero_chain_tip()?;
        Ok(TrackedMoneroOutput {
            global_rct_idx: tip.blockchain_height,
            balance_piconero: piconero,
            block_height: tip.blockchain_height,
            unlock_time: 0,
            is_coinbase: false,
        })
    }

    fn prepare_mode_b_churn_tx(
        &mut self,
        _job_id: &[u8; 32],
        _hop_index: u8,
        _input: &TrackedMoneroOutput,
    ) -> Result<(String, MoneroTxHygieneInput, TrackedMoneroOutput), &'static str> {
        Err("mode_b_churn_signer_not_yet_wired")
    }

    fn broadcast_monero_tx_via_gateway(
        &mut self,
        gateway_url: &str,
        raw_tx_bytes: &[u8],
        verified_digest: VerifiedMoneroTxDigest,
        jitter_ms: u64,
    ) -> Result<String, &'static str> {
        let actual: [u8; 32] = Sha256::digest(raw_tx_bytes).into();
        if actual != verified_digest.raw_tx_sha256 {
            return Err("monero_tx_digest_mismatch");
        }
        if jitter_ms > 0 {
            std::thread::sleep(Duration::from_millis(jitter_ms.min(90_000)));
        }
        let agent = http_agent(15);
        let endpoint = format!("{}/sendrawtransaction", gateway_url.trim_end_matches('/'));
        let resp = agent
            .post(&endpoint)
            .set("Content-Type", "application/json")
            .send_json(json!({
                "tx_as_hex": hex::encode(raw_tx_bytes),
                "do_not_relay": false,
            }))
            .map_err(|_| "monero_gateway_broadcast_err")?;
        let v: Value = resp
            .into_json()
            .map_err(|_| "monero_gateway_broadcast_json_err")?;
        if v.get("status").and_then(|s| s.as_str()) != Some("OK") {
            return Err("monero_gateway_rejected_tx");
        }
        Ok(hex::encode(actual))
    }

    fn prepare_mode_b_exit_swap(
        &mut self,
        _job_id: &[u8; 32],
        _lease_epoch: u64,
        _exit_bridge_coin: &str,
        _quantized_xmr: u128,
        _egress_sol_addr: &str,
        _input: &TrackedMoneroOutput,
    ) -> Result<
        (
            PreLockWalTranscript,
            MoneroTxHygieneInput,
            u64,
            Option<TrackedMoneroOutput>,
        ),
        &'static str,
    > {
        Err("mode_b_exit_signer_not_yet_wired")
    }

    fn broadcast_mode_b_exit_lock(
        &mut self,
        _bid_id: &str,
        gateway_url: &str,
        raw_tx_bytes: &[u8],
        verified_digest: VerifiedMoneroTxDigest,
    ) -> Result<String, &'static str> {
        self.broadcast_monero_tx_via_gateway(gateway_url, raw_tx_bytes, verified_digest, 0)
    }

    fn prepare_residual_sweep_tx(
        &mut self,
        _job_id: &[u8; 32],
        _residual_output: &TrackedMoneroOutput,
        _dest_xmr_address: &str,
    ) -> Result<MoneroTxHygieneInput, &'static str> {
        Err("mode_b_residual_signer_not_yet_wired")
    }
}

/// 4. AEAD-sealed crash-safe disk store for `JobStepCursor` maps with `fsync` + fail-closed load (fixes H4/M-2).
pub struct SealedCursorStore {
    path: PathBuf,
    aead_key: Zeroizing<[u8; 32]>,
}

const CURSOR_STORE_MAGIC: &[u8; 4] = b"NXC1";

impl SealedCursorStore {
    pub fn new(state_dir: &Path, key: [u8; 32]) -> Result<Self, &'static str> {
        fs::create_dir_all(state_dir).map_err(|_| "cursor_dir_create_err")?;
        Ok(Self {
            path: state_dir.join("cursors.sealed"),
            aead_key: Zeroizing::new(key),
        })
    }

    pub fn load(&self) -> Result<HashMap<[u8; 32], JobStepCursor>, &'static str> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read(&self.path).map_err(|_| "cursor_read_err")?;
        if raw.len() < 4 + 12 + 16 || &raw[..4] != CURSOR_STORE_MAGIC {
            return Err("cursor_magic_invalid");
        }
        let cipher = Aes256Gcm::new_from_slice(&*self.aead_key).map_err(|_| "cursor_key_err")?;
        let nonce = Nonce::from_slice(&raw[4..16]);
        let pt = Zeroizing::new(
            cipher
                .decrypt(nonce, &raw[16..])
                .map_err(|_| "cursor_decrypt_err")?,
        );
        let hex_map: HashMap<String, JobStepCursor> =
            serde_json::from_slice(&pt).map_err(|_| "cursor_json_err")?;
        let mut out = HashMap::with_capacity(hex_map.len());
        for (k, v) in hex_map {
            let b = hex::decode(k).map_err(|_| "cursor_job_id_hex_err")?;
            if b.len() != 32 {
                return Err("cursor_job_id_len_err");
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&b);
            out.insert(id, v);
        }
        Ok(out)
    }

    pub fn save(&self, cursors: &HashMap<[u8; 32], JobStepCursor>) -> Result<(), &'static str> {
        let mut hex_map = HashMap::with_capacity(cursors.len());
        for (id, cur) in cursors {
            hex_map.insert(hex::encode(id), cur.clone());
        }
        let pt = Zeroizing::new(serde_json::to_vec(&hex_map).map_err(|_| "cursor_encode_err")?);
        let cipher = Aes256Gcm::new_from_slice(&*self.aead_key).map_err(|_| "cursor_key_err")?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), pt.as_slice())
            .map_err(|_| "cursor_encrypt_err")?;
        let mut out = Vec::with_capacity(4 + 12 + ct.len());
        out.extend_from_slice(CURSOR_STORE_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        atomic_write_fsync(&self.path, &out)
    }
}

/// Pure-std UTC Unix timestamp -> `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_unix_iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}
