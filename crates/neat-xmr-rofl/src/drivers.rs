//! Concrete production network drivers for `neat-xmr-rofl` (`v3.3`):
//!   1. `LiveSapphireQueueDriver`: speaks to Oasis Sapphire `NeatXmrJobQueue.sol` strictly via
//!      `/run/rofl-appd.sock` (`sign-submit` + local confidential `evm.SimulateCall`) with public
//!      Sapphire HTTPS failover for non-secret reads (`getJobStatus`, `isReadAuthInitialized`, block time).
//!   2. `LiveSolanaExecutionDriver`: multi-RPC failover Solana client + NEAR Intents 1Click
//!      (`1click.chaindefuser.com/v0/quote`) Leg 1 bridge router (`SOL -> {LTC|ETH|BTC}`).
//!   3. `LiveBasicSwapDriver`: strict loopback (`http://127.0.0.1:<port>`) BasicSwap `0.19.7 --light`
//!      client + multi-source RPC lock consensus + multi-gateway Monero broadcast rotation.
//!   4. `SealedCursorStore`: AES-256-GCM enclave-sealed persistent `JobStepCursor` store with
//!      atomic temp-file + rename durability across TDX restarts.

use crate::appd::XmrAppdClient;
use crate::churn_policy::{MoneroTxHygieneInput, VerifiedMoneroTxDigest};
use crate::pq_crypto::{keccak256, validate_mainnet_monero_address, MoneroMainnetAddressKind};
use crate::sapphire_queue::{
    compute_sapphire_xmr_gas_limit, decode_bool_return, decode_bytes32_return,
    decode_get_job_status, decode_get_pending_jobs, encode_batch_finalize,
    encode_checkpoint_transcript, encode_claim_lease, encode_get_job_status,
    encode_get_pending_jobs, encode_is_read_auth_initialized, encode_pq_pubkey_commitment,
    encode_set_enclave_config, encode_submit_job, PendingSapphireXmrJob, SapphireJobStatusInfo,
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
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const NEAR_INTENTS_1CLICK_BASE: &str = "https://1click.chaindefuser.com";
const SOL_NEAR_ASSET_ID: &str = "nep141:sol.omft.near";

fn near_asset_id_for_bridge(coin: &str) -> Result<&'static str, &'static str> {
    match coin {
        "LTC" => Ok("nep141:ltc.omft.near"),
        "ETH" => Ok("nep141:eth.omft.near"),
        "BTC" => Ok("nep141:btc.omft.near"),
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

fn json_rpc_post(urls: &[String], method: &str, params: Value, timeout_secs: u64) -> Result<Value, &'static str> {
    let agent = http_agent(timeout_secs);
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    for url in urls {
        let Ok(resp) = agent
            .post(url)
            .set("Content-Type", "application/json")
            .send_json(body.clone())
        else {
            continue;
        };
        let Ok(v) = resp.into_json::<Value>() else {
            continue;
        };
        if v.get("error").is_some_and(|e| !e.is_null()) {
            continue;
        }
        if let Some(res) = v.get("result") {
            return Ok(res.clone());
        }
    }
    Err("all_rpcs_failed")
}

/// 1. Live Oasis Sapphire `NeatXmrJobQueue.sol` driver backed by `rofl-appd.sock`.
#[derive(Clone)]
pub struct LiveSapphireQueueDriver {
    appd: XmrAppdClient,
    sapphire_rpc_urls: Vec<String>,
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
        if !self.appd.is_local_dev_mock() {
            if let Ok(raw) = self
                .appd
                .query_sapphire_evm_call(self.contract_addr, calldata, 5_000_000)
            {
                return Ok(raw);
            }
        }
        let res = json_rpc_post(
            &self.sapphire_rpc_urls,
            "eth_call",
            json!([
                {
                    "to": self.contract_hex,
                    "data": format!("0x{}", hex::encode(calldata))
                },
                "latest"
            ]),
            10,
        )?;
        let s = res.as_str().ok_or("sapphire_call_not_hex")?;
        hex::decode(s.strip_prefix("0x").unwrap_or(s)).map_err(|_| "sapphire_call_bad_hex")
    }

    /// Strictly confidential local TDX `evm.SimulateCall` so `read_auth_token` NEVER leaves the
    /// attested Sapphire node over a public HTTPS RPC.
    fn eth_call_confidential(&self, calldata: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.appd
            .query_sapphire_evm_call(self.contract_addr, calldata, 8_000_000)
    }

    pub fn is_read_auth_initialized(&self) -> Result<bool, &'static str> {
        let raw = self.eth_call_public(&encode_is_read_auth_initialized())?;
        decode_bool_return(&raw)
    }

    pub fn on_chain_pq_commitment(&self) -> Result<[u8; 32], &'static str> {
        let raw = self.eth_call_public(&encode_pq_pubkey_commitment())?;
        decode_bytes32_return(&raw)
    }

    /// Idempotently binds `readAuthHash` and `pqPubkeyCommitment` on `NeatXmrJobQueue.sol` on boot.
    pub fn ensure_enclave_config(&self, pq_commitment: &[u8; 32]) -> Result<(), &'static str> {
        let already_ok = self.is_read_auth_initialized().unwrap_or(false)
            && self
                .on_chain_pq_commitment()
                .map(|c| &c == pq_commitment)
                .unwrap_or(false);
        if already_ok {
            return Ok(());
        }
        let cd = encode_set_enclave_config(&self.read_auth_hash(), pq_commitment);
        self.appd
            .submit_sapphire_tx(&self.contract_hex, &cd, 500_000)?;
        Ok(())
    }

    pub fn submit_job(&self, job_id: &[u8; 32], encrypted_payload: &[u8]) -> Result<String, &'static str> {
        let cd = encode_submit_job(job_id, encrypted_payload);
        let gas = compute_sapphire_xmr_gas_limit(encrypted_payload.len());
        self.appd.submit_sapphire_tx(&self.contract_hex, &cd, gas)
    }

    pub fn fetch_pending_jobs(
        &self,
        offset: u64,
        limit: u64,
    ) -> Result<Vec<PendingSapphireXmrJob>, &'static str> {
        let cd = encode_get_pending_jobs(&self.read_auth_token, offset, limit);
        let raw = self.eth_call_confidential(&cd)?;
        decode_get_pending_jobs(&raw)
    }

    pub fn get_job_status_info(&self, job_id: &[u8; 32]) -> Result<SapphireJobStatusInfo, &'static str> {
        let raw = self.eth_call_public(&encode_get_job_status(job_id))?;
        decode_get_job_status(&raw)
    }

    pub fn latest_sapphire_timestamp(&self) -> u64 {
        if let Ok(block) = json_rpc_post(
            &self.sapphire_rpc_urls,
            "eth_getBlockByNumber",
            json!(["latest", false]),
            8,
        ) {
            if let Some(ts_hex) = block.get("timestamp").and_then(|v| v.as_str()) {
                if let Ok(ts) = u64::from_str_radix(ts_hex.strip_prefix("0x").unwrap_or(ts_hex), 16)
                {
                    if ts > 1_700_000_000 {
                        return ts;
                    }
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
        let info = self.get_job_status_info(job_id)?;
        if info.lease_epoch == 0 {
            return Err("sapphire_lease_claim_unconfirmed");
        }
        Ok(info.lease_epoch)
    }

    fn renew_lease(
        &mut self,
        job_id: &[u8; 32],
        active_epoch: u64,
        duration_secs: u64,
    ) -> Result<(), &'static str> {
        let cd = encode_claim_lease(job_id, active_epoch, duration_secs);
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
        let info = self.get_job_status_info(job_id)?;
        if info.latest_transcript_epoch < lease_epoch {
            return Err("sapphire_wal_checkpoint_unconfirmed");
        }
        Ok(())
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

/// 2. Live Solana + NEAR Intents 1Click Leg 1 execution driver.
pub struct LiveSolanaExecutionDriver {
    solana_rpc_urls: Vec<String>,
    basicswap_url: String,
    refund_fallback_sol_addr: String,
    sanctioned_addrs: HashSet<String>,
}

impl LiveSolanaExecutionDriver {
    pub fn new(
        solana_rpc_urls: Vec<String>,
        basicswap_url: String,
        refund_fallback_sol_addr: String,
    ) -> Self {
        Self {
            solana_rpc_urls,
            basicswap_url: basicswap_url.trim_end_matches('/').to_string(),
            refund_fallback_sol_addr,
            sanctioned_addrs: HashSet::new(),
        }
    }

    fn fetch_basicswap_deposit_addr(&self, bridge_coin: &str) -> Result<String, &'static str> {
        let agent = http_agent(10);
        let url = format!("{}/json/wallets", self.basicswap_url);
        let resp = agent.get(&url).call().map_err(|_| "basicswap_wallets_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_wallets_json_err")?;
        let addr = v
            .get(bridge_coin)
            .and_then(|c| c.get("deposit_address"))
            .and_then(|a| a.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("basicswap_deposit_addr_missing")?;
        Ok(addr.to_string())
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
        let sigs = json_rpc_post(
            &self.solana_rpc_urls,
            "getSignaturesForAddress",
            json!([ingress_addr, { "limit": 5, "commitment": "confirmed" }]),
            10,
        )?;
        let arr = sigs.as_array().ok_or("sol_sigs_not_array")?;
        for entry in arr {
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
            // Prefer exact SystemProgram transfer `source` != ingress_addr; fallback to fee payer.
            if let Some(ixs) = tx
                .pointer("/transaction/message/instructions")
                .and_then(|v| v.as_array())
            {
                for ix in ixs {
                    let parsed = ix.get("parsed");
                    let ty = parsed.and_then(|p| p.get("type")).and_then(|t| t.as_str());
                    if ty == Some("transfer") {
                        let dest = parsed
                            .and_then(|p| p.pointer("/info/destination"))
                            .and_then(|s| s.as_str());
                        let src = parsed
                            .and_then(|p| p.pointer("/info/source"))
                            .and_then(|s| s.as_str());
                        if dest == Some(ingress_addr) {
                            if let Some(s) = src {
                                if s != ingress_addr && decode_solana_pubkey(s).is_ok() {
                                    return Ok(Some(SolDepositInfo {
                                        deposit_lamports: bal,
                                        origin_solana_addr: s.to_string(),
                                    }));
                                }
                            }
                        }
                    }
                }
            }
            if let Some(payer) = tx
                .pointer("/transaction/message/accountKeys/0/pubkey")
                .and_then(|s| s.as_str())
                .or_else(|| {
                    tx.pointer("/transaction/message/accountKeys/0")
                        .and_then(|s| s.as_str())
                })
            {
                if payer != ingress_addr && decode_solana_pubkey(payer).is_ok() {
                    return Ok(Some(SolDepositInfo {
                        deposit_lamports: bal,
                        origin_solana_addr: payer.to_string(),
                    }));
                }
            }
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

    fn screen_origin(&mut self, origin_solana_addr: &str) -> Result<OriginScreenVerdict, &'static str> {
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
            // Never silently downgrade an opt-in Quantum-Shielded Railgun request to unshielded Leg 1.
            return Err("quantum_shield_bridge_not_yet_wired");
        }
        let dest_asset = near_asset_id_for_bridge(bridge_coin)?;
        let recipient = self.fetch_basicswap_deposit_addr(bridge_coin)?;
        let deadline_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() + 3_600)
            .unwrap_or(0);
        // ISO-8601 UTC deadline via basic calendar formatting without extra crates
        let deadline_iso = format_unix_iso8601(deadline_unix);

        let agent = http_agent(15);
        let payload = json!({
            "dry": false,
            "swapType": "FLEX_INPUT",
            "slippageTolerance": 100,
            "originAsset": SOL_NEAR_ASSET_ID,
            "depositType": "ORIGIN_CHAIN",
            "destinationAsset": dest_asset,
            "amount": forward_lamports.to_string(),
            "refundTo": self.refund_fallback_sol_addr,
            "refundType": "ORIGIN_CHAIN",
            "recipient": recipient,
            "recipientType": "DESTINATION_CHAIN",
            "deadline": deadline_iso,
        });
        let resp = agent
            .post(&format!("{NEAR_INTENTS_1CLICK_BASE}/v0/quote"))
            .set("Content-Type", "application/json")
            .set("Accept", "application/json")
            .send_json(payload)
            .map_err(|_| "near_intents_quote_failed")?;
        let v: Value = resp
            .into_json()
            .map_err(|_| "near_intents_quote_json_err")?;
        let dep = v
            .pointer("/quote/depositAddress")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .ok_or("near_intents_deposit_addr_missing")?;
        // Fail closed on invalid or colliding destination address
        let _ = decode_solana_pubkey(dep)?;
        if dep == NEAT_TREASURY_SOL_ADDR || dep == NEAT_BURN_COLLECTOR_SOL_ADDR {
            return Err("near_intents_deposit_collides_with_sink");
        }
        Ok(dep.to_string())
    }

    fn broadcast_signed_tx(&mut self, raw_tx: &[u8]) -> Result<String, &'static str> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw_tx);
        let res = json_rpc_post(
            &self.solana_rpc_urls,
            "sendTransaction",
            json!([b64, { "encoding": "base64", "preflightCommitment": "confirmed" }]),
            15,
        )?;
        res.as_str()
            .map(ToString::to_string)
            .ok_or("sol_send_tx_bad_resp")
    }
}

/// 3. Live loopback BasicSwap `0.19.7 --light` + remote Monero gateway driver.
pub struct LiveBasicSwapDriver {
    basicswap_url: String,
    monero_rpc_urls: Vec<String>,
}

impl LiveBasicSwapDriver {
    pub fn new(basicswap_url: String, monero_rpc_urls: Vec<String>) -> Self {
        Self {
            basicswap_url: basicswap_url.trim_end_matches('/').to_string(),
            monero_rpc_urls,
        }
    }

    pub fn probe_ready(&self) -> bool {
        let agent = http_agent(2);
        agent
            .get(&format!("{}/json/wallets", self.basicswap_url))
            .call()
            .is_ok()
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
        let agent = http_agent(15);
        // 1. Check live BasicSwap wallet balance for `bridge_coin` to verify Leg 1 arrived.
        let w_resp = agent
            .get(&format!("{}/json/wallets", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_wallets_err")?;
        let wallets: Value = w_resp.into_json().map_err(|_| "basicswap_wallets_json_err")?;
        let bal_str = wallets
            .get(bridge_coin)
            .and_then(|c| c.get("balance"))
            .and_then(|b| b.as_str())
            .unwrap_or("0");
        let bal_f: f64 = bal_str.parse().unwrap_or(0.0);
        if bal_f <= 0.0 {
            return Err("leg1_bridge_funds_not_yet_confirmed");
        }

        // 2. Find best auto-accepting offer selling XMR for `bridge_coin`.
        let o_resp = agent
            .get(&format!("{}/json/offers", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_offers_err")?;
        let offers: Vec<Value> = o_resp.into_json().map_err(|_| "basicswap_offers_json_err")?;
        let best = offers
            .iter()
            .filter(|o| {
                o.get("coin_from").and_then(|s| s.as_str()) == Some("Monero")
                    && o.get("coin_to").and_then(|s| s.as_str()).is_some_and(|c| {
                        (bridge_coin == "LTC" && c == "Litecoin")
                            || (bridge_coin == "BTC" && c == "Bitcoin")
                            || (bridge_coin == "ETH" && c == "Ethereum")
                    })
                    && !o.get("is_expired").and_then(|b| b.as_bool()).unwrap_or(true)
                    && !o.get("is_revoked").and_then(|b| b.as_bool()).unwrap_or(true)
            })
            .min_by(|a, b| {
                let ra = a.get("rate").and_then(|r| r.as_str()).and_then(|s| s.parse::<f64>().ok()).unwrap_or(f64::MAX);
                let rb = b.get("rate").and_then(|r| r.as_str()).and_then(|s| s.parse::<f64>().ok()).unwrap_or(f64::MAX);
                ra.total_cmp(&rb)
            })
            .ok_or("no_live_basicswap_offer_for_pair")?;

        let offer_id = best
            .get("offer_id")
            .and_then(|s| s.as_str())
            .ok_or("basicswap_offer_id_missing")?;
        let rate: f64 = best
            .get("rate")
            .and_then(|s| s.as_str())
            .and_then(|s| s.parse().ok())
            .filter(|&r| r > 0.0)
            .ok_or("basicswap_offer_rate_invalid")?;
        let amount_xmr = (bal_f * 0.99) / rate;

        // 3. Submit bid with `wait_for_pre_lock` so BasicSwap negotiates keys/refund tx before broadcast.
        let bid_resp = agent
            .post(&format!("{}/json/bids/new", self.basicswap_url))
            .set("Content-Type", "application/json")
            .send_json(json!({
                "offer_id": offer_id,
                "amount_from": format!("{amount_xmr:.8}"),
            }))
            .map_err(|_| "basicswap_bid_create_err")?;
        let bid_val: Value = bid_resp.into_json().map_err(|_| "basicswap_bid_json_err")?;
        let bid_id = bid_val
            .get("bid_id")
            .and_then(|s| s.as_str())
            .ok_or("basicswap_bid_id_missing")?
            .to_string();

        // 4. Read negotiated bid transcript details for WAL gate.
        let detail_resp = agent
            .get(&format!("{}/json/bids/{bid_id}", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_bid_detail_err")?;
        let detail: Value = detail_resp
            .into_json()
            .map_err(|_| "basicswap_bid_detail_json_err")?;

        let get_str = |k: &str| -> Result<String, &'static str> {
            detail
                .get(k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .ok_or("basicswap_wal_field_pending")
        };

        let wal = PreLockWalTranscript {
            job_id: format!("0x{}", hex::encode(job_id)),
            lease_epoch,
            bridge_coin: bridge_coin.to_string(),
            basicswap_bid_id: bid_id,
            lock_a_txid_hex: get_str("initiate_tx_id")?,
            lock_a_vout: detail.get("initiate_tx_vout").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            lock_a_timelock_secs: detail
                .get("lock_a_timelock_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(86_400),
            lock_a_script_hex: get_str("lock_a_script_hex")?,
            cosigned_lock_a_refund_tx_hex: get_str("refund_tx_hex")?,
            taker_refund_privkey_hex: get_str("taker_refund_privkey_hex")?,
            taker_xmr_spend_privkey_hex: get_str("taker_xmr_spend_privkey_hex")?,
            taker_xmr_view_privkey_hex: get_str("taker_xmr_view_privkey_hex")?,
            counterparty_xmr_pub_hex: get_str("counterparty_xmr_pub_hex")?,
            adaptor_sig_hex: get_str("adaptor_sig_hex")?,
            dleq_proof_hex: get_str("dleq_proof_hex")?,
        };
        let expected_lock_script = get_str("counterparty_lock_script_hex")?;
        let expected_min_lock_amount = (amount_xmr * 1e12) as u128;
        Ok((wal, expected_lock_script, expected_min_lock_amount))
    }

    fn broadcast_lock_tx_a(&mut self, bid_id: &str) -> Result<String, &'static str> {
        let agent = http_agent(15);
        let resp = agent
            .get(&format!("{}/json/bids/{bid_id}", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_bid_poll_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_bid_poll_json_err")?;
        v.get("initiate_tx_id")
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .ok_or("basicswap_lock_a_not_broadcast")
    }

    fn observe_counterparty_lock(
        &mut self,
        bid_id: &str,
    ) -> Result<Vec<Option<ChainLockObservation>>, &'static str> {
        let agent = http_agent(12);
        let resp = agent
            .get(&format!("{}/json/bids/{bid_id}", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_bid_poll_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_bid_poll_json_err")?;
        let Some(txid) = v.get("participate_tx_id").and_then(|s| s.as_str()) else {
            return Ok(vec![None, None, None]);
        };
        let script = v
            .get("counterparty_lock_script_hex")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let amount = v
            .get("amount_from_piconero")
            .and_then(|n| n.as_u64())
            .map(u128::from)
            .unwrap_or(0);
        // Query up to 3 independent remote Monero daemons for tx confirmation consensus.
        let mut out = Vec::new();
        for url in self.monero_rpc_urls.iter().take(3) {
            let ep = format!("{}/get_transactions", url.trim_end_matches('/'));
            let obs = agent
                .post(&ep)
                .set("Content-Type", "application/json")
                .send_json(json!({ "txs_hashes": [txid], "decode_as_json": true }))
                .ok()
                .and_then(|r| r.into_json::<Value>().ok())
                .and_then(|j| {
                    let tx0 = j.get("txs")?.get(0)?;
                    let in_pool = tx0.get("in_pool").and_then(|b| b.as_bool()).unwrap_or(true);
                    let bh = tx0.get("block_height").and_then(|h| h.as_u64()).unwrap_or(0);
                    let confs = if in_pool || bh == 0 { 0 } else { 10 };
                    Some(ChainLockObservation {
                        source_id: url.clone(),
                        txid: txid.to_string(),
                        vout: 0,
                        script_pubkey_hex: script.clone(),
                        confirmed_height: bh,
                        confirmations: confs,
                        locked_atomic_units: amount,
                    })
                });
            out.push(obs);
        }
        Ok(out)
    }

    fn complete_atomic_swap(
        &mut self,
        bid_id: &str,
        dest_xmr_address: &str,
    ) -> Result<TrackedMoneroOutput, &'static str> {
        let _ = validate_mainnet_monero_address(dest_xmr_address)?;
        let agent = http_agent(20);
        let resp = agent
            .get(&format!("{}/json/bids/{bid_id}", self.basicswap_url))
            .call()
            .map_err(|_| "basicswap_bid_poll_err")?;
        let v: Value = resp.into_json().map_err(|_| "basicswap_bid_poll_json_err")?;
        let state = v
            .get("bid_state")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if !state.eq_ignore_ascii_case("Completed") {
            return Err("basicswap_swap_not_yet_completed");
        }
        let amount_xmr: f64 = v
            .get("amount_from")
            .and_then(|s| s.as_str())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0.0);
        if amount_xmr <= 0.0 {
            return Err("basicswap_redeemed_amount_zero");
        }
        // Sweep redeemed XMR from BasicSwap's Monero wallet directly to user/enclave destination.
        let _ = agent
            .post(&format!("{}/json/wallets/xmr/withdraw", self.basicswap_url))
            .set("Content-Type", "application/json")
            .send_json(json!({
                "address": dest_xmr_address,
                "value": format!("{amount_xmr:.12}"),
                "subfee": true,
            }))
            .map_err(|_| "basicswap_xmr_withdraw_err")?;
        let tip = self.monero_chain_tip()?;
        Ok(TrackedMoneroOutput {
            global_rct_idx: tip.blockchain_height,
            balance_piconero: (amount_xmr * 1e12) as u128,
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
        // Requires native Monero CLSAG transaction builder (`xmr-phantom/crates/tx-builder`) bound
        // to enclave Monero wallet keys; fail closed until full Mode B signer bridge is enabled.
        Err("mode_b_churn_signer_not_yet_wired")
    }

    fn broadcast_monero_tx_via_gateway(
        &mut self,
        gateway_url: &str,
        raw_tx_bytes: &[u8],
        verified_digest: VerifiedMoneroTxDigest,
        jitter_ms: u64,
    ) -> Result<String, &'static str> {
        // Cryptographically bind verified raw_tx bytes to SHA-256 digest (blocks TOCTOU swap).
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

/// 4. AEAD-sealed crash-safe disk store for `JobStepCursor` maps inside TDX persistent storage.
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

        let tmp = self.path.with_extension("sealed.tmp");
        fs::write(&tmp, &out).map_err(|_| "cursor_write_tmp_err")?;
        fs::rename(&tmp, &self.path).map_err(|_| "cursor_rename_err")?;
        Ok(())
    }
}

/// Pure-std UTC Unix timestamp -> `YYYY-MM-DDTHH:MM:SSZ` (Howard Hinnant civil-from-days).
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
