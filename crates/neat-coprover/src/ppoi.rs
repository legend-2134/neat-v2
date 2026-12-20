//! Hard-Coded Mandatory Railgun PPOI Clean-Set Compliance Gate.
//!
//! Per the Neat v2 Architecture Constitution:
//! - Every `neat-coprover` node MUST verify that a job's secret-shared `leaf_index` belongs to the
//!   active Railgun PPOI clean-set (attested by configured list providers such as Elliptic / Chainalysis)
//!   inside Rep3 MPC before signing or proving any exit to `exitEOA` / `Wallet B`.
//! - If the deposit is flagged OR remains absent from the clean-set after `ppoi_grace_window_secs`,
//!   all 3 nodes HARD-ABORT exit to `exitEOA` and generate ONLY an `unshieldToOrigin` proof back to
//!   `unshield_to_origin_addr`.

use crate::merkle::MAX_LEAVES;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Active PPOI clean-set snapshot for a specific `(chain_id, tree_number)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PpoiCleanSetSnapshot {
    pub chain_id: u64,
    pub tree_number: u16,
    /// Active PPOI clean-set Merkle root published by the Railgun PPOI list provider(s).
    pub clean_set_root_hex: String,
    /// Providers that attested this snapshot (e.g. `["Elliptic", "Chainalysis"]`).
    pub providers: Vec<String>,
    /// Unix timestamp when this snapshot was fetched/signed.
    pub fetched_at_unix: u64,
    /// Public set of `leaf_index` values attested CLEAN (past 1h standby and NOT flagged).
    pub clean_leaf_indices: HashSet<u32>,
    /// Explicitly flagged / restricted leaf indices (for immediate hard-abort without waiting grace window).
    pub flagged_leaf_indices: HashSet<u32>,
}

impl PpoiCleanSetSnapshot {
    /// Materialize the public 65,536-entry boolean clean-set vector (`1` = attested clean, `0` = not clean)
    /// for oblivious 1-round in-MPC membership lookup via the 2D `256×256` one-hot tensor.
    pub fn to_clean_bitmask(&self) -> Vec<u8> {
        let mut mask = vec![0u8; MAX_LEAVES];
        for &idx in &self.clean_leaf_indices {
            if (idx as usize) < MAX_LEAVES && !self.flagged_leaf_indices.contains(&idx) {
                mask[idx as usize] = 1;
            }
        }
        mask
    }

    /// Materialize the public 65,536-entry flagged bitmask (`1` = explicitly sanctioned/flagged, `0` = not flagged).
    pub fn to_flagged_bitmask(&self) -> Vec<u8> {
        let mut mask = vec![0u8; MAX_LEAVES];
        for &idx in &self.flagged_leaf_indices {
            if (idx as usize) < MAX_LEAVES {
                mask[idx as usize] = 1;
            }
        }
        mask
    }
}

/// Outcome of the mandatory in-MPC PPOI compliance gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PpoiGateDecision {
    /// Verified clean in active Railgun PPOI clean-set: Mode B exit to `exit_eoa` is PERMITTED.
    CleanProceedExit,
    /// Not yet in clean-set and not explicitly flagged, still within grace window: retry later.
    PendingWithinGraceWindow,
    /// HARD COMPLIANCE ABORT: deposit is explicitly flagged OR missing from clean-set past grace window.
    /// Exit to `exit_eoa` / `Wallet B` is FORBIDDEN; ONLY `unshieldToOrigin` back to `unshield_to_origin_addr` is allowed.
    HardAbortUnshieldToOrigin,
}

/// Evaluate the mandatory compliance gate from the 2 opened 1-bit MPC flags `(is_clean, is_flagged)`.
/// Neither bit reveals `leaf_index`; both are computed obliviously over all 65,536 leaves.
pub fn evaluate_ppoi_gate(
    is_clean: bool,
    is_flagged: bool,
    now_unix: u64,
    target_dwell_unix: u64,
    grace_window_secs: u64,
) -> PpoiGateDecision {
    // Explicit flag ALWAYS triggers immediate hard-abort, even if somehow also marked clean.
    if is_flagged {
        return PpoiGateDecision::HardAbortUnshieldToOrigin;
    }
    if is_clean {
        return PpoiGateDecision::CleanProceedExit;
    }
    if now_unix >= target_dwell_unix.saturating_add(grace_window_secs) {
        PpoiGateDecision::HardAbortUnshieldToOrigin
    } else {
        PpoiGateDecision::PendingWithinGraceWindow
    }
}

/// Fetch live PPOI aggregator metadata (clean-set root & list keys) from configured Railgun PPOI endpoints.
/// Fails closed (returns Err) if no configured PPOI aggregator is reachable so nodes can never bypass compliance.
pub fn fetch_live_ppoi_root(
    aggregator_urls: &[String],
    chain_id: u64,
    tree_number: u16,
) -> Result<(String, Vec<String>), String> {
    if aggregator_urls.is_empty() {
        return Err("no PPOI aggregator URLs configured (fail-closed)".to_string());
    }
    let mut last_err = String::new();
    for base in aggregator_urls {
        let url = format!("{}/", base.trim_end_matches('/'));
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "ppoi_list_keys",
            "params": { "chainId": chain_id, "treeNumber": tree_number }
        });
        match ureq::post(&url).send_json(payload) {
            Ok(resp) => {
                if let Ok(val) = resp.into_json::<serde_json::Value>() {
                    if let Some(root) = val.pointer("/result/cleanSetRoot").and_then(|v| v.as_str())
                    {
                        let providers = val
                            .pointer("/result/providers")
                            .and_then(|v| v.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_else(|| vec!["RailgunPPOI".to_string()]);
                        return Ok((root.to_string(), providers));
                    }
                }
                last_err = format!("unexpected PPOI response from {url}");
            }
            Err(e) => {
                last_err = format!("PPOI endpoint {url} unreachable: {e}");
            }
        }
    }
    Err(format!("all PPOI aggregators failed (fail-closed): {last_err}"))
}
