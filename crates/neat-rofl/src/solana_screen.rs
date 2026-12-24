//! Enclave-enforced fail-closed Solana origin resolution & multi-layer KYT/sanctions screening.
//!
//! Closes the cross-chain compliance blind spot (Option A — Double Protection):
//! - Before `ShieldForwarderFactory.deployAndShield(...)` is ever broadcast on Arbitrum One or
//!   Ethereum Mainnet, the Intel TDX enclave resolves the **actual on-chain Solana sender(s)**
//!   (0-hop direct funder + 1-hop upstream funder for fresh burner wallets) of the job's
//!   `solana_deposit_address` (supporting both native SOL and SPL USDC deposits).
//! - Every resolved Solana origin address is screened fail-closed across:
//!   1. **Official U.S. Treasury OFAC SDN Solana list** (live daily-synced feed + verified floor).
//!   2. **GoPlus Malicious Address Security API** (live multi-category hack/drainer/phishing/
//!      cybercrime/money-laundering/sanctions check).
//!   3. **Optional external KYT provider** (`SOLANA_KYT_URL` + `SOLANA_KYT_API_KEY`, e.g., Range
//!      Risk API, TRM Labs, Chainalysis, or an HTTPS screening gateway).
//! - If ANY resolved origin address is flagged, the enclave **hard-refuses to shield into Railgun**
//!   (zero mixing, zero privacy, zero payout to Wallet B) and instead executes the immutable
//!   `ShieldForwarderFactory.emergencyRefund(p)` escape hatch once `p.refund_after` elapses,
//!   returning 100% of USDC transparently to `p.recovery_addr` and finalizing Sapphire with
//!   `QUEUE_STATUS_ABORTED_TO_ORIGIN (3)`.
//!
//! Zero-PII invariant: never emits raw Solana addresses or tx signatures into logs.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Official Solana Native USDC SPL mint (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`).
pub const SOLANA_USDC_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

/// Built-in Solana Mainnet RPC fallback list (survives single public RPC outages after admin burn).
pub const SOLANA_MAINNET_RPC_FALLBACKS: &[&str] = &[
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
];

/// Live GoPlus Malicious Address Security API base URL (`{base}/{address}?chain_id=solana`).
pub const DEFAULT_GOPLUS_SOLANA_API_BASE: &str =
    "https://api.gopluslabs.io/api/v1/address_security";

/// Daily-synced U.S. Treasury OFAC SDN Solana sanctioned address JSON feed (`0xB10C`).
pub const DEFAULT_OFAC_SOLANA_FEED_URL: &str =
    "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_SOL.json";

/// Verified baseline U.S. Treasury OFAC SDN Solana addresses (always enforced even if GitHub feed
/// is briefly unreachable; live feed dynamically extends this set).
pub const SEED_OFAC_SOLANA_ADDRESSES: &[&str] = &[
    "42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi", // OFAC SDN (E.O. 14059)
    "6wjqWWra8ombzaw6VHrG5xpQ972jCYF6bbHiFCbWmr4U", // OFAC SDN (SDGT)
    "Fc1EwQUZyTEagaDvA1utHXCcZNyG1x2PLt2DfNu1cJdH", // OFAC SDN (E.O. 13694)
    "FuCC7GoYwt5TsNTjWL23Xx9UKCvC18chjMEFPL3vJDCC", // OFAC SDN (E.O. 13694)
];

/// Well-known Solana system / token programs excluded when identifying human/wallet funders.
const SOLANA_PROGRAM_ALLOWLIST: &[&str] = &[
    "11111111111111111111111111111111",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
    "ComputeBudget111111111111111111111111111111",
    "SysvarRent111111111111111111111111111111111",
    "SysvarC1ock11111111111111111111111111111111",
];

/// GoPlus risk fields that trigger a fail-closed hard block when set to `"1"` or `true`.
pub const GOPLUS_BLOCK_FIELDS: &[&str] = &[
    "sanctioned",
    "cybercrime",
    "money_laundering",
    "financial_crime",
    "stealing_attack",
    "phishing_activities",
    "darkweb_transactions",
    "blackmail_activities",
    "blacklist_doubt",
    "mixer",
    "honeypot_related_address",
    "malicious_mining_activities",
];

const HTTP_TIMEOUT_SECS: u64 = 10;
const OFAC_CACHE_TTL_SECS: u64 = 6 * 3600;
const OFAC_MAX_STALE_SECS: u64 = 24 * 3600;
const MAX_1HOP_INBOUND_TXS_PER_FUNDER: usize = 5;
const MAX_TOTAL_ORIGIN_ADDRESSES: usize = 12;

/// Strict base58 decoder for a 32-byte Solana Ed25519 public key (zero extra crate deps).
pub fn decode_solana_address_bytes32(addr: &str) -> Result<[u8; 32], &'static str> {
    let s = addr.trim();
    if s.len() < 32 || s.len() > 44 {
        return Err("invalid_solana_address");
    }
    let mut bytes = [0u8; 32];
    for ch in s.bytes() {
        let val = match ch {
            b'1'..=b'9' => (ch - b'1') as u32,
            b'A'..=b'H' => (ch - b'A' + 9) as u32,
            b'J'..=b'N' => (ch - b'J' + 17) as u32,
            b'P'..=b'Z' => (ch - b'P' + 22) as u32,
            b'a'..=b'k' => (ch - b'a' + 33) as u32,
            b'm'..=b'z' => (ch - b'm' + 44) as u32,
            _ => return Err("invalid_solana_address"),
        };
        let mut carry = val;
        for b in bytes.iter_mut().rev() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err("invalid_solana_address");
        }
    }
    let leading_ones = s.bytes().take_while(|&b| b == b'1').count();
    let leading_zeros = bytes.iter().take_while(|&&b| b == 0).count();
    if leading_zeros < leading_ones || !bytes.iter().any(|&b| b != 0) {
        return Err("invalid_solana_address");
    }
    Ok(bytes)
}

/// Strict base58 check for a 32-byte Solana Ed25519 public key.
pub fn is_valid_solana_address(addr: &str) -> bool {
    decode_solana_address_bytes32(addr).is_ok()
}

/// Configuration for the enclave's Solana origin resolution & multi-layer KYT/sanctions engine.
#[derive(Debug, Clone)]
pub struct SolanaScreenConfig {
    /// Comma-separated Solana Mainnet RPC URLs (built-in public fallbacks always appended).
    pub solana_rpc_url: String,
    /// GoPlus Malicious Address Security API base URL.
    pub goplus_api_base: String,
    /// Official daily-synced OFAC SDN Solana JSON list URL.
    pub ofac_feed_url: String,
    /// Optional external KYT API URL (e.g., Range Risk API, TRM Labs, Chainalysis, or HTTPS gateway).
    pub external_kyt_url: Option<String>,
    /// Optional `X-API-KEY` header sent to `external_kyt_url`.
    pub external_kyt_api_key: Option<String>,
}

impl Default for SolanaScreenConfig {
    fn default() -> Self {
        Self {
            solana_rpc_url: SOLANA_MAINNET_RPC_FALLBACKS[0].to_string(),
            goplus_api_base: DEFAULT_GOPLUS_SOLANA_API_BASE.to_string(),
            ofac_feed_url: DEFAULT_OFAC_SOLANA_FEED_URL.to_string(),
            external_kyt_url: None,
            external_kyt_api_key: None,
        }
    }
}

/// Canonical screening verdict returned by `GET /v1/screen?chain=solana&address=...` and used
/// internally by the enclave pre-shield gate.
///
/// Strictly matches `apps/web/src/v2/compliance.ts` fail-closed JSON contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressScreenVerdict {
    pub allowed: bool,
    pub sanctioned: bool,
    pub flagged: bool,
    /// `"clean"` when allowed; `"sanctioned"` or `"high"` when blocked; `"unavailable"` on provider error.
    pub risk: String,
    /// Static zero-PII machine-readable reason code (omitted when clean).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl AddressScreenVerdict {
    pub fn clean() -> Self {
        Self {
            allowed: true,
            sanctioned: false,
            flagged: false,
            risk: "clean".to_string(),
            reason: None,
        }
    }

    pub fn sanctioned(reason: &'static str) -> Self {
        Self {
            allowed: false,
            sanctioned: true,
            flagged: true,
            risk: "sanctioned".to_string(),
            reason: Some(reason.to_string()),
        }
    }

    pub fn flagged(reason: &'static str) -> Self {
        Self {
            allowed: false,
            sanctioned: false,
            flagged: true,
            risk: "high".to_string(),
            reason: Some(reason.to_string()),
        }
    }

    pub fn unavailable(reason: &'static str) -> Self {
        Self {
            allowed: false,
            sanctioned: false,
            flagged: false,
            risk: "unavailable".to_string(),
            reason: Some(reason.to_string()),
        }
    }
}

/// Decision returned by the enclave pre-shield Solana origin compliance gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SolanaOriginDecision {
    /// Every resolved 0-hop & 1-hop Solana origin address passed OFAC + GoPlus (+ optional KYT).
    Clean,
    /// One or more resolved Solana origins matched OFAC SDN, hack/drainer, or KYT blocklist.
    /// Enclave MUST refuse to call `deployAndShield`, execute `emergencyRefund` at `refund_after`,
    /// and automatically bridge the refunded USDC straight back to `return_solana_wallet` via
    /// `NeatExitRouter.executeWithAuth` (NEVER to `Wallet B`).
    BlockedFlagged {
        reason_code: &'static str,
        return_solana_wallet: Option<String>,
    },
    /// Fail-closed transient error (Solana RPC / GoPlus / OFAC / KYT temporarily unreachable or
    /// deposit tx not yet indexed on Solana RPC). Enclave MUST NOT shield; retry on next poll tick.
    TransientUnavailable { reason_code: &'static str },
}

#[derive(Debug)]
struct CachedOfacList {
    addresses: HashSet<String>,
    fetched_at: Option<Instant>,
}

/// Thread-safe Solana origin screening engine shared between HTTP `GET /v1/screen` and `daemon.rs`.
#[derive(Clone)]
pub struct SolanaScreeningEngine {
    cfg: SolanaScreenConfig,
    ofac_cache: Arc<Mutex<CachedOfacList>>,
}

impl SolanaScreeningEngine {
    pub fn new(cfg: SolanaScreenConfig) -> Self {
        let mut seed = HashSet::new();
        for &a in SEED_OFAC_SOLANA_ADDRESSES {
            seed.insert(a.to_string());
        }
        Self {
            cfg,
            ofac_cache: Arc::new(Mutex::new(CachedOfacList {
                addresses: seed,
                fetched_at: None,
            })),
        }
    }

    /// Refresh live OFAC SDN Solana list if cache is older than `OFAC_CACHE_TTL_SECS`.
    fn current_ofac_set(&self) -> Result<HashSet<String>, &'static str> {
        let now = Instant::now();
        {
            let guard = self.ofac_cache.lock().expect("ofac cache lock");
            if let Some(ts) = guard.fetched_at {
                if now.duration_since(ts) < Duration::from_secs(OFAC_CACHE_TTL_SECS) {
                    return Ok(guard.addresses.clone());
                }
            }
        }

        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .build();
        match agent
            .get(&self.cfg.ofac_feed_url)
            .set("Accept", "application/json")
            .set("User-Agent", "neat-rofl-enclave/2.4")
            .call()
        {
            Ok(resp) if resp.status() == 200 => {
                if let Ok(parsed) = resp.into_json::<Vec<String>>() {
                    let mut merged: HashSet<String> = SEED_OFAC_SOLANA_ADDRESSES
                        .iter()
                        .map(|s| (*s).to_string())
                        .collect();
                    for addr in parsed {
                        let t = addr.trim();
                        if is_valid_solana_address(t) {
                            merged.insert(t.to_string());
                        }
                    }
                    let mut guard = self.ofac_cache.lock().expect("ofac cache lock");
                    guard.addresses = merged.clone();
                    guard.fetched_at = Some(now);
                    return Ok(merged);
                }
            }
            _ => {}
        }

        // Fallback to recently cached list within 24h max staleness; fail-closed if permanently stale
        let guard = self.ofac_cache.lock().expect("ofac cache lock");
        match guard.fetched_at {
            Some(ts) if now.duration_since(ts) < Duration::from_secs(OFAC_MAX_STALE_SECS) => {
                Ok(guard.addresses.clone())
            }
            None => {
                // First boot transient network blip: still enforce verified seed list while failing
                // closed on the live GoPlus/KYT layers; fail-closed if OFAC feed is empty.
                if guard.addresses.is_empty() {
                    Err("ofac_feed_unavailable")
                } else {
                    Ok(guard.addresses.clone())
                }
            }
            Some(_) => Err("ofac_feed_stale"),
        }
    }

    /// Screen a single Solana address across OFAC SDN + GoPlus + optional external KYT (fail-closed).
    pub fn screen_address(&self, raw_addr: &str) -> AddressScreenVerdict {
        let addr = raw_addr.trim();
        if !is_valid_solana_address(addr) {
            return AddressScreenVerdict::unavailable("invalid_solana_address");
        }

        // Layer 1: Official U.S. Treasury OFAC SDN Solana list
        let ofac_set = match self.current_ofac_set() {
            Ok(s) => s,
            Err(code) => return AddressScreenVerdict::unavailable(code),
        };
        if ofac_set.contains(addr) {
            return AddressScreenVerdict::sanctioned("ofac_sdn_solana");
        }

        // Layer 2: Live GoPlus Malicious Address Security API (fail-closed)
        let goplus_verdict = query_goplus_solana_address(&self.cfg.goplus_api_base, addr);
        if !goplus_verdict.allowed {
            return goplus_verdict;
        }

        // Layer 3: Optional external KYT provider (Range / TRM / Chainalysis / gateway, fail-closed)
        if let Some(ref kyt_url) = self.cfg.external_kyt_url {
            let trimmed = kyt_url.trim();
            if !trimmed.is_empty() {
                let kyt_verdict = query_external_kyt_address(
                    trimmed,
                    self.cfg.external_kyt_api_key.as_deref(),
                    addr,
                );
                if !kyt_verdict.allowed {
                    return kyt_verdict;
                }
            }
        }

        AddressScreenVerdict::clean()
    }

    /// Resolve the actual on-chain 0-hop Solana sender wallet to return compliance-aborted funds to.
    /// Prefers the direct on-chain funder of `solana_deposit_address`; falls back to `solana_source_wallet`.
    pub fn resolve_primary_solana_sender(
        &self,
        solana_deposit_address: Option<&str>,
        solana_source_wallet: Option<&str>,
    ) -> Option<String> {
        if let Some(dep) = solana_deposit_address.map(str::trim).filter(|s| is_valid_solana_address(s)) {
            let mut rpc_urls =
                crate::evm_tx::parse_rpc_urls(&self.cfg.solana_rpc_url, SOLANA_MAINNET_RPC_FALLBACKS);
            if rpc_urls.is_empty() {
                rpc_urls = SOLANA_MAINNET_RPC_FALLBACKS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
            }
            if let Ok((hop0, _)) = fetch_inbound_funders_for_account(&rpc_urls, dep, 10) {
                if let Some(first) = hop0.into_iter().find(|a| is_valid_solana_address(a)) {
                    return Some(first);
                }
            }
        }
        solana_source_wallet
            .map(str::trim)
            .filter(|s| is_valid_solana_address(s))
            .map(|s| s.to_string())
    }

    /// Full enclave pre-shield gate:
    /// 1. Require a valid `solana_deposit_address` (or `solana_source_wallet`) — fail-closed if absent!
    /// 2. Resolve actual on-chain 0-hop & 1-hop Solana funders of `solana_deposit_address` via Solana RPC.
    /// 3. Screen every resolved address (plus `solana_source_wallet` if present) across OFAC + GoPlus + KYT.
    pub fn screen_deposit_origin(
        &self,
        solana_deposit_address: Option<&str>,
        solana_source_wallet: Option<&str>,
    ) -> SolanaOriginDecision {
        let mut to_screen: BTreeSet<String> = BTreeSet::new();
        let mut primary_sender: Option<String> = None;

        if let Some(src) = solana_source_wallet.map(str::trim).filter(|s| !s.is_empty()) {
            if !is_valid_solana_address(src) {
                return SolanaOriginDecision::BlockedFlagged {
                    reason_code: "invalid_solana_source_wallet",
                    return_solana_wallet: None,
                };
            }
            primary_sender = Some(src.to_string());
            to_screen.insert(src.to_string());
        }

        if let Some(dep) = solana_deposit_address.map(str::trim).filter(|s| !s.is_empty()) {
            if !is_valid_solana_address(dep) {
                return SolanaOriginDecision::BlockedFlagged {
                    reason_code: "invalid_solana_deposit_address",
                    return_solana_wallet: primary_sender,
                };
            }
            let (hop0, resolved) = match resolve_solana_origin_addresses_with_hop0(&self.cfg.solana_rpc_url, dep) {
                Ok((h0, addrs)) if !addrs.is_empty() => (h0, addrs),
                Ok(_) => {
                    return SolanaOriginDecision::TransientUnavailable {
                        reason_code: "solana_deposit_origin_not_indexed",
                    };
                }
                Err(code) => {
                    return SolanaOriginDecision::TransientUnavailable { reason_code: code };
                }
            };
            if let Some(direct_funder) = hop0.into_iter().find(|a| is_valid_solana_address(a)) {
                // On-chain 0-hop funder takes precedence as the authoritative return Solana wallet
                primary_sender = Some(direct_funder);
            }
            for a in resolved {
                to_screen.insert(a);
                if to_screen.len() >= MAX_TOTAL_ORIGIN_ADDRESSES {
                    break;
                }
            }
        } else if !to_screen.is_empty() {
            // Wallet Connect mode without a NEAR Intents deposit address (e.g. LI.FI/Across):
            // expand 1-hop upstream funders of the connected source wallet when low-history.
            let direct: Vec<String> = to_screen.iter().cloned().collect();
            let mut rpc_urls =
                crate::evm_tx::parse_rpc_urls(&self.cfg.solana_rpc_url, SOLANA_MAINNET_RPC_FALLBACKS);
            if rpc_urls.is_empty() {
                rpc_urls = SOLANA_MAINNET_RPC_FALLBACKS
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect();
            }
            for src in direct {
                if let Ok((hop1, sig_count)) = fetch_inbound_funders_for_account(
                    &rpc_urls,
                    &src,
                    MAX_1HOP_INBOUND_TXS_PER_FUNDER,
                ) {
                    if sig_count <= MAX_1HOP_INBOUND_TXS_PER_FUNDER {
                        for u in hop1 {
                            to_screen.insert(u);
                            if to_screen.len() >= MAX_TOTAL_ORIGIN_ADDRESSES {
                                break;
                            }
                        }
                    }
                }
            }
        } else {
            // Fail-closed: refuse to shield jobs that omit BOTH a valid Solana deposit address
            // and a valid Solana source wallet so attackers cannot bypass screening.
            return SolanaOriginDecision::BlockedFlagged {
                reason_code: "missing_solana_deposit_address",
                return_solana_wallet: None,
            };
        }

        match evaluate_origin_set_verdicts(&to_screen, |addr| self.screen_address(addr)) {
            SolanaOriginDecision::BlockedFlagged { reason_code, .. } => {
                SolanaOriginDecision::BlockedFlagged {
                    reason_code,
                    return_solana_wallet: primary_sender,
                }
            }
            other => other,
        }
    }
}

/// Pure aggregator over a set of resolved origin addresses:
/// - Any `sanctioned` or `flagged` verdict immediately returns `BlockedFlagged` (fail-closed).
/// - Any `unavailable` verdict returns `TransientUnavailable` (fail-closed; never shields).
/// - Returns `Clean` ONLY when every address is explicitly `allowed == true`.
pub fn evaluate_origin_set_verdicts<F>(
    addresses: &BTreeSet<String>,
    mut screen_fn: F,
) -> SolanaOriginDecision
where
    F: FnMut(&str) -> AddressScreenVerdict,
{
    if addresses.is_empty() {
        return SolanaOriginDecision::TransientUnavailable {
            reason_code: "empty_origin_set",
        };
    }
    let mut transient_err: Option<&'static str> = None;
    for addr in addresses {
        let v = screen_fn(addr);
        if v.sanctioned {
            return SolanaOriginDecision::BlockedFlagged {
                reason_code: "solana_origin_sanctioned",
                return_solana_wallet: None,
            };
        }
        if v.flagged {
            return SolanaOriginDecision::BlockedFlagged {
                reason_code: "solana_origin_malicious",
                return_solana_wallet: None,
            };
        }
        if !v.allowed {
            transient_err = Some("solana_screen_provider_unavailable");
        }
    }
    if let Some(code) = transient_err {
        return SolanaOriginDecision::TransientUnavailable { reason_code: code };
    }
    SolanaOriginDecision::Clean
}

/// Parse GoPlus Malicious Address Security API JSON response strictly fail-closed.
pub fn parse_goplus_solana_response(val: &serde_json::Value) -> AddressScreenVerdict {
    if val.get("code").and_then(|v| v.as_i64()) != Some(1) {
        return AddressScreenVerdict::unavailable("goplus_bad_code");
    }
    let Some(res) = val.get("result").and_then(|v| v.as_object()) else {
        return AddressScreenVerdict::unavailable("goplus_missing_result");
    };
    let is_truthy = |key: &str| -> bool {
        match res.get(key) {
            Some(serde_json::Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
            Some(serde_json::Value::Number(n)) => n.as_i64() == Some(1),
            Some(serde_json::Value::Bool(b)) => *b,
            _ => false,
        }
    };
    if is_truthy("sanctioned") {
        return AddressScreenVerdict::sanctioned("goplus_sanctioned");
    }
    for &field in GOPLUS_BLOCK_FIELDS {
        if field == "sanctioned" {
            continue;
        }
        if is_truthy(field) {
            return AddressScreenVerdict::flagged("goplus_malicious_risk");
        }
    }
    AddressScreenVerdict::clean()
}

fn query_goplus_solana_address(base_url: &str, addr: &str) -> AddressScreenVerdict {
    let url = format!("{}/{}?chain_id=solana", base_url.trim_end_matches('/'), addr);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build();
    let resp = match agent
        .get(&url)
        .set("Accept", "application/json")
        .set("User-Agent", "neat-rofl-enclave/2.4")
        .call()
    {
        Ok(r) => r,
        Err(_) => return AddressScreenVerdict::unavailable("goplus_http_error"),
    };
    if resp.status() != 200 {
        return AddressScreenVerdict::unavailable("goplus_non_200");
    }
    let val: serde_json::Value = match resp.into_json() {
        Ok(v) => v,
        Err(_) => return AddressScreenVerdict::unavailable("goplus_bad_json"),
    };
    parse_goplus_solana_response(&val)
}

/// Parse an external KYT provider JSON response (Range v3 / TRM / custom gateway) strictly fail-closed.
pub fn parse_external_kyt_response(val: &serde_json::Value) -> AddressScreenVerdict {
    let Some(obj) = val.as_object() else {
        return AddressScreenVerdict::unavailable("kyt_bad_json");
    };
    if obj.contains_key("error") {
        return AddressScreenVerdict::unavailable("kyt_error_field");
    }
    // Support Range Risk API `riskScore` (0..10) + `numHops` / `malicious` format when present
    if let Some(score) = obj.get("riskScore").and_then(|v| v.as_f64()) {
        if score >= 8.0 {
            return AddressScreenVerdict::flagged("kyt_high_risk_score");
        }
    }
    if obj.get("sanctioned") == Some(&serde_json::Value::Bool(true)) {
        return AddressScreenVerdict::sanctioned("kyt_sanctioned");
    }
    if obj.get("flagged") == Some(&serde_json::Value::Bool(true))
        || obj.get("malicious") == Some(&serde_json::Value::Bool(true))
        || obj.get("allowed") == Some(&serde_json::Value::Bool(false))
    {
        return AddressScreenVerdict::flagged("kyt_flagged");
    }
    // Require explicit boolean approval (`allowed == true`) OR clean Range `riskScore < 6.0`
    let explicitly_allowed = obj.get("allowed") == Some(&serde_json::Value::Bool(true));
    let clean_range_score = obj
        .get("riskScore")
        .and_then(|v| v.as_f64())
        .map(|s| (0.0..6.0).contains(&s))
        .unwrap_or(false);
    if !explicitly_allowed && !clean_range_score {
        return AddressScreenVerdict::unavailable("kyt_missing_approval");
    }
    if let Some(f) = obj.get("flagged") {
        if f != &serde_json::Value::Bool(false) {
            return AddressScreenVerdict::unavailable("kyt_bad_flagged_type");
        }
    }
    if let Some(s) = obj.get("sanctioned") {
        if s != &serde_json::Value::Bool(false) {
            return AddressScreenVerdict::unavailable("kyt_bad_sanctioned_type");
        }
    }
    if let Some(risk) = obj.get("risk") {
        let ok = risk
            .as_str()
            .map(|r| r == "low" || r == "clean")
            .unwrap_or(false);
        if !ok {
            return AddressScreenVerdict::unavailable("kyt_disallowed_risk_label");
        }
    }
    AddressScreenVerdict::clean()
}

fn query_external_kyt_address(
    kyt_url: &str,
    api_key: Option<&str>,
    addr: &str,
) -> AddressScreenVerdict {
    if !kyt_url.starts_with("https://") {
        return AddressScreenVerdict::unavailable("kyt_requires_https");
    }
    let sep = if kyt_url.contains('?') { '&' } else { '?' };
    let full_url = format!("{kyt_url}{sep}chain=solana&address={addr}");
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build();
    let mut req = agent
        .get(&full_url)
        .set("Accept", "application/json")
        .set("User-Agent", "neat-rofl-enclave/2.4");
    if let Some(k) = api_key.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.set("X-API-KEY", k);
    }
    let resp = match req.call() {
        Ok(r) => r,
        Err(_) => return AddressScreenVerdict::unavailable("kyt_http_error"),
    };
    if resp.status() != 200 {
        return AddressScreenVerdict::unavailable("kyt_non_200");
    }
    let val: serde_json::Value = match resp.into_json() {
        Ok(v) => v,
        Err(_) => return AddressScreenVerdict::unavailable("kyt_bad_json"),
    };
    parse_external_kyt_response(&val)
}

fn solana_rpc_call(rpc_urls: &[String], method: &str, params: serde_json::Value) -> Result<serde_json::Value, &'static str> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    for url in rpc_urls {
        if let Ok(resp) = agent
            .post(url)
            .set("Content-Type", "application/json")
            .set("User-Agent", "neat-rofl-enclave/2.4")
            .send_json(body.clone())
        {
            if let Ok(val) = resp.into_json::<serde_json::Value>() {
                if let Some(res) = val.get("result") {
                    if !res.is_null() {
                        return Ok(res.clone());
                    }
                }
            }
        }
    }
    Err("solana_rpc_failed")
}

fn is_solana_program(addr: &str) -> bool {
    SOLANA_PROGRAM_ALLOWLIST.contains(&addr)
}

/// Extract inbound funding wallet addresses from a parsed Solana `getTransaction` JSON result
/// where `target_owner` received either native SOL or SPL USDC.
pub fn extract_inbound_funders_from_tx(
    tx: &serde_json::Value,
    target_owner: &str,
) -> Vec<String> {
    let mut funders = BTreeSet::new();
    let Some(meta) = tx.get("meta") else {
        return Vec::new();
    };
    if meta.get("err").map(|e| !e.is_null()).unwrap_or(false) {
        return Vec::new();
    }
    let keys: Vec<&str> = tx
        .pointer("/transaction/message/accountKeys")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|k| {
                    k.as_str()
                        .or_else(|| k.get("pubkey").and_then(|p| p.as_str()))
                })
                .collect()
        })
        .unwrap_or_default();

    // 1. Check native SOL inflow to target_owner
    let pre_sol = meta.get("preBalances").and_then(|v| v.as_array());
    let post_sol = meta.get("postBalances").and_then(|v| v.as_array());
    if let (Some(pre), Some(post)) = (pre_sol, post_sol) {
        if let Some(tidx) = keys.iter().position(|&k| k == target_owner) {
            let pre_t = pre.get(tidx).and_then(|v| v.as_u64()).unwrap_or(0);
            let post_t = post.get(tidx).and_then(|v| v.as_u64()).unwrap_or(0);
            if post_t > pre_t {
                if let Some(&fee_payer) = keys.first() {
                    if fee_payer != target_owner && !is_solana_program(fee_payer) {
                        funders.insert(fee_payer.to_string());
                    }
                }
                for (i, &k) in keys.iter().enumerate() {
                    let b0 = pre.get(i).and_then(|v| v.as_u64()).unwrap_or(0);
                    let b1 = post.get(i).and_then(|v| v.as_u64()).unwrap_or(0);
                    if b1 < b0 && k != target_owner && !is_solana_program(k) {
                        funders.insert(k.to_string());
                    }
                }
            }
        }
    }

    // 2. Check SPL USDC inflow to target_owner
    let sum_owner_usdc = |arr_opt: Option<&Vec<serde_json::Value>>| -> std::collections::HashMap<String, u128> {
        let mut map = std::collections::HashMap::new();
        if let Some(arr) = arr_opt {
            for item in arr {
                let mint = item.get("mint").and_then(|v| v.as_str()).unwrap_or("");
                if mint != SOLANA_USDC_MINT {
                    continue;
                }
                let owner = item.get("owner").and_then(|v| v.as_str()).unwrap_or("");
                let amt = item
                    .pointer("/uiTokenAmount/amount")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<u128>().ok())
                    .unwrap_or(0);
                if !owner.is_empty() {
                    *map.entry(owner.to_string()).or_insert(0) += amt;
                }
            }
        }
        map
    };
    let pre_tok = sum_owner_usdc(meta.get("preTokenBalances").and_then(|v| v.as_array()));
    let post_tok = sum_owner_usdc(meta.get("postTokenBalances").and_then(|v| v.as_array()));
    let target_pre = *pre_tok.get(target_owner).unwrap_or(&0);
    let target_post = *post_tok.get(target_owner).unwrap_or(&0);
    if target_post > target_pre {
        if let Some(&fee_payer) = keys.first() {
            if fee_payer != target_owner && !is_solana_program(fee_payer) {
                funders.insert(fee_payer.to_string());
            }
        }
        for (owner, &pre_amt) in &pre_tok {
            let post_amt = *post_tok.get(owner).unwrap_or(&0);
            if post_amt < pre_amt && owner != target_owner && !is_solana_program(owner) {
                funders.insert(owner.clone());
            }
        }
    }

    funders.into_iter().collect()
}

fn fetch_inbound_funders_for_account(
    rpc_urls: &[String],
    target_owner: &str,
    sig_limit: usize,
) -> Result<(Vec<String>, usize), &'static str> {
    let mut query_addrs = vec![target_owner.to_string()];

    // Also inspect target's USDC Associated Token Account(s) so SPL USDC deposits are always found
    if let Ok(tok_res) = solana_rpc_call(
        rpc_urls,
        "getTokenAccountsByOwner",
        serde_json::json!([
            target_owner,
            { "mint": SOLANA_USDC_MINT },
            { "encoding": "jsonParsed" }
        ]),
    ) {
        if let Some(arr) = tok_res.get("value").and_then(|v| v.as_array()) {
            for item in arr.iter().take(2) {
                if let Some(pk) = item.get("pubkey").and_then(|v| v.as_str()) {
                    if !query_addrs.iter().any(|x| x == pk) {
                        query_addrs.push(pk.to_string());
                    }
                }
            }
        }
    }

    let mut seen_sigs = HashSet::new();
    let mut sigs_to_fetch = Vec::new();
    let mut total_sigs = 0usize;
    for qa in &query_addrs {
        let res = solana_rpc_call(
            rpc_urls,
            "getSignaturesForAddress",
            serde_json::json!([qa, { "limit": sig_limit }]),
        )?;
        if let Some(arr) = res.as_array() {
            total_sigs = total_sigs.max(arr.len());
            for item in arr {
                if item.get("err").map(|e| !e.is_null()).unwrap_or(false) {
                    continue;
                }
                if let Some(sig) = item.get("signature").and_then(|v| v.as_str()) {
                    if seen_sigs.insert(sig.to_string()) {
                        sigs_to_fetch.push(sig.to_string());
                    }
                }
            }
        }
    }

    let mut funders = BTreeSet::new();
    for sig in sigs_to_fetch.into_iter().take(sig_limit) {
        if let Ok(tx) = solana_rpc_call(
            rpc_urls,
            "getTransaction",
            serde_json::json!([sig, { "encoding": "jsonParsed", "maxSupportedTransactionVersion": 0 }]),
        ) {
            for f in extract_inbound_funders_from_tx(&tx, target_owner) {
                funders.insert(f);
            }
        }
    }

    Ok((funders.into_iter().collect(), total_sigs))
}

/// Resolve `(hop0_direct_funders, all_0hop_and_1hop_addresses)` for a Solana deposit address.
pub fn resolve_solana_origin_addresses_with_hop0(
    configured_rpc_url: &str,
    deposit_address: &str,
) -> Result<(Vec<String>, Vec<String>), &'static str> {
    let mut rpc_urls = crate::evm_tx::parse_rpc_urls(configured_rpc_url, SOLANA_MAINNET_RPC_FALLBACKS);
    if rpc_urls.is_empty() {
        rpc_urls = SOLANA_MAINNET_RPC_FALLBACKS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }

    let (hop0, _) = fetch_inbound_funders_for_account(&rpc_urls, deposit_address, 10)?;
    if hop0.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let mut all = BTreeSet::new();
    for f in &hop0 {
        all.insert(f.clone());
    }

    // 1-hop expansion: trace upstream funders of fresh/low-activity wallets (catches 1-hop hacker
    // burner wallets without choking on massive CEX hot wallets).
    for f in hop0.iter().take(3) {
        if all.len() >= MAX_TOTAL_ORIGIN_ADDRESSES {
            break;
        }
        if let Ok((hop1, sig_count)) =
            fetch_inbound_funders_for_account(&rpc_urls, f, MAX_1HOP_INBOUND_TXS_PER_FUNDER)
        {
            // Only expand 1-hop when the direct wallet has low history (not a CEX hot wallet)
            if sig_count <= MAX_1HOP_INBOUND_TXS_PER_FUNDER {
                for u in hop1 {
                    if u != deposit_address {
                        all.insert(u);
                        if all.len() >= MAX_TOTAL_ORIGIN_ADDRESSES {
                            break;
                        }
                    }
                }
            }
        }
    }

    Ok((hop0, all.into_iter().collect()))
}

/// Resolve 0-hop (direct deposit funders) + 1-hop (upstream funders of low-history/burner wallets)
/// for a Solana one-time deposit address.
pub fn resolve_solana_origin_addresses(
    configured_rpc_url: &str,
    deposit_address: &str,
) -> Result<Vec<String>, &'static str> {
    resolve_solana_origin_addresses_with_hop0(configured_rpc_url, deposit_address)
        .map(|(_, all)| all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_solana_address_validation_and_parsers_fail_closed() {
        assert!(is_valid_solana_address("2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg"));
        assert!(is_valid_solana_address("42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi"));
        assert!(!is_valid_solana_address(""));
        assert!(!is_valid_solana_address("0x1234567890abcdef"));
        assert!(!is_valid_solana_address("not-a-valid-base58-0OIl"));

        // GoPlus clean vs hack/drainer/sanctioned vs malformed
        let clean = serde_json::json!({
            "code": 1, "message": "ok",
            "result": { "cybercrime": "0", "blacklist_doubt": "0", "sanctioned": "0", "stealing_attack": "0" }
        });
        assert_eq!(parse_goplus_solana_response(&clean), AddressScreenVerdict::clean());

        let slope_hack = serde_json::json!({
            "code": 1, "message": "ok",
            "result": { "cybercrime": "0", "blacklist_doubt": "1", "sanctioned": "0" }
        });
        let v_hack = parse_goplus_solana_response(&slope_hack);
        assert!(!v_hack.allowed && v_hack.flagged && !v_hack.sanctioned);

        let drainer = serde_json::json!({
            "code": 1, "message": "ok",
            "result": { "stealing_attack": "1", "phishing_activities": "1" }
        });
        let v_drain = parse_goplus_solana_response(&drainer);
        assert!(!v_drain.allowed && v_drain.flagged);

        let sanctioned = serde_json::json!({
            "code": 1, "message": "ok",
            "result": { "sanctioned": "1" }
        });
        let v_sanc = parse_goplus_solana_response(&sanctioned);
        assert!(!v_sanc.allowed && v_sanc.sanctioned && v_sanc.flagged);

        // Malformed GoPlus response MUST fail closed
        assert!(!parse_goplus_solana_response(&serde_json::json!({"code": 0})).allowed);
        assert!(!parse_goplus_solana_response(&serde_json::json!({"code": 1})).allowed);

        // External KYT (Range / TRM / custom) strict fail-closed validation
        assert!(parse_external_kyt_response(&serde_json::json!({"allowed": true, "flagged": false, "sanctioned": false, "risk": "clean"})).allowed);
        assert!(parse_external_kyt_response(&serde_json::json!({"riskScore": 1.0})).allowed);
        assert!(!parse_external_kyt_response(&serde_json::json!({"riskScore": 9.0})).allowed);
        assert!(!parse_external_kyt_response(&serde_json::json!({"allowed": "true"})).allowed);
        assert!(!parse_external_kyt_response(&serde_json::json!({"allowed": true, "error": "down"})).allowed);
        assert!(!parse_external_kyt_response(&serde_json::json!({"allowed": true, "risk": "high"})).allowed);
    }

    #[test]
    fn test_inbound_funder_extraction_sol_and_usdc_and_1hop_propagation() {
        let dep = "9kjCs9CvU8vAsLHXAp3HVA7B5LqUhEXad8iKE4z8tq7a";
        let burner = "HnJXjo5orRVq9Nn89EJjmanbLyvPwQprg6vwaoovEMDo";
        let hacker = "Htp9MGP8Tig923ZFY7Qf2zzbMUmYneFRAhSp7vSg4wxV";

        // Native SOL deposit extraction
        let sol_tx = serde_json::json!({
            "transaction": { "message": { "accountKeys": [burner, dep, "11111111111111111111111111111111"] } },
            "meta": { "err": null, "preBalances": [500_000_000u64, 0u64, 1u64], "postBalances": [86_295_000u64, 413_700_000u64, 1u64] }
        });
        assert_eq!(extract_inbound_funders_from_tx(&sol_tx, dep), vec![burner.to_string()]);

        // SPL USDC deposit extraction
        let usdc_tx = serde_json::json!({
            "transaction": { "message": { "accountKeys": [burner, dep] } },
            "meta": {
                "err": null,
                "preBalances": [10_000_000u64, 0u64],
                "postBalances": [9_995_000u64, 0u64],
                "preTokenBalances": [
                    { "mint": SOLANA_USDC_MINT, "owner": hacker, "uiTokenAmount": { "amount": "50000000" } },
                    { "mint": SOLANA_USDC_MINT, "owner": dep, "uiTokenAmount": { "amount": "0" } }
                ],
                "postTokenBalances": [
                    { "mint": SOLANA_USDC_MINT, "owner": hacker, "uiTokenAmount": { "amount": "25000000" } },
                    { "mint": SOLANA_USDC_MINT, "owner": dep, "uiTokenAmount": { "amount": "25000000" } }
                ]
            }
        });
        let usdc_funders = extract_inbound_funders_from_tx(&usdc_tx, dep);
        assert!(usdc_funders.contains(&burner.to_string()));
        assert!(usdc_funders.contains(&hacker.to_string()));

        // 1-hop propagation: even if 0-hop burner is clean, 1-hop hacker MUST block the entire deposit!
        let mut origin_set = BTreeSet::new();
        origin_set.insert(burner.to_string());
        origin_set.insert(hacker.to_string());
        let decision = evaluate_origin_set_verdicts(&origin_set, |a| {
            if a == hacker {
                AddressScreenVerdict::flagged("goplus_malicious_risk")
            } else {
                AddressScreenVerdict::clean()
            }
        });
        assert_eq!(
            decision,
            SolanaOriginDecision::BlockedFlagged {
                reason_code: "solana_origin_malicious",
                return_solana_wallet: None,
            }
        );

        // Missing solana_deposit_address MUST hard-block (prevents raw payload bypass)
        let eng = SolanaScreeningEngine::new(SolanaScreenConfig::default());
        assert_eq!(
            eng.screen_deposit_origin(None, None),
            SolanaOriginDecision::BlockedFlagged {
                reason_code: "missing_solana_deposit_address",
                return_solana_wallet: None,
            }
        );
    }
}
