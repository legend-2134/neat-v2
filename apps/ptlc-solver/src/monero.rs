//! Monero node lock verification (`get_transactions` + `get_outs` + `>= 10` confs)
//! and on-chain XMR sweep via `monero-oxide` (`xmr-signer-wasm` / `monero-wallet`).

use curve25519_dalek::scalar::Scalar;
use maker_daemon::monero::parse_tx;
use rand_core::OsRng;
use serde_json::{json, Value};
use xmr_core::crypto::{decode_point, key_image};
use xmr_core::l1::{scan_output, ScannedOutput, TxOutput};
use xmr_core::lws::HttpTransport;
use xmr_core::monero::{MoneroKeys, Network};
use xmr_core::node_rpc::{LockInclusion, MoneroNodeRpc, TxEntry};
use xmr_core::swap::SharedSwap;
use xmr_signer_wasm::decoys::{DecoyRequest, OutputDistribution};
use xmr_signer_wasm::fee::{parse_fee_estimate, DEFAULT_MAX_FEE_PER_WEIGHT};
use xmr_signer_wasm::tx::{build_and_sign_sweep, OwnedInput};
use zeroize::Zeroizing;

use crate::store::StoredLockOutput;
use crate::Error;

#[derive(Debug, Clone)]
pub enum LockVerifyStatus {
    Pending {
        confirmations: u64,
        reason: String,
    },
    Final {
        scanned: Box<ScannedOutput>,
        global_index: u64,
        inclusion: LockInclusion,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SweepOutcome {
    Broadcast {
        tx_hash: String,
        fee: u64,
        received_piconeros: u64,
    },
    AlreadySpentOnChain,
    PendingInMempool,
}

fn node_err(s: impl Into<String>) -> Error {
    Error::Node(s.into())
}

fn check_node_status(v: &Value, ctx: &str) -> Result<(), Error> {
    let status = v.get("status").and_then(Value::as_str).unwrap_or("");
    if status != "OK" {
        return Err(node_err(format!("{ctx}: status {status:?}")));
    }
    if v.get("untrusted").and_then(Value::as_bool).unwrap_or(false) {
        return Err(node_err(format!("{ctx}: untrusted response")));
    }
    Ok(())
}

/// Fetches `/get_transactions` returning BOTH the `TxEntry` and `output_indices` (global RCT indices).
fn fetch_tx_with_indices<T: HttpTransport>(
    node: &MoneroNodeRpc<T>,
    tx_hash: &[u8; 32],
) -> Result<Option<(TxEntry, Vec<u64>)>, Error> {
    let url = format!("{}/get_transactions", node.endpoint_url());
    let body = json!({
        "txs_hashes": [hex::encode(tx_hash)],
        "decode_as_json": true,
    })
    .to_string();
    let raw = node
        .transport
        .post_json(&url, &body)
        .map_err(|e| node_err(format!("get_transactions: {e}")))?;
    let v: Value =
        serde_json::from_str(&raw).map_err(|e| node_err(format!("get_transactions json: {e}")))?;
    check_node_status(&v, "get_transactions")?;

    let txs = v.get("txs").and_then(Value::as_array).cloned().unwrap_or_default();
    let target_hex = hex::encode(tx_hash);
    for t in txs {
        if t.get("tx_hash").and_then(Value::as_str) != Some(target_hex.as_str()) {
            continue;
        }
        let entry = TxEntry {
            tx_hash: *tx_hash,
            in_pool: t.get("in_pool").and_then(Value::as_bool).unwrap_or(true),
            block_height: t.get("block_height").and_then(Value::as_u64).unwrap_or(0),
            confirmations: t.get("confirmations").and_then(Value::as_u64),
            double_spend_seen: t.get("double_spend_seen").and_then(Value::as_bool).unwrap_or(false),
            as_json: t.get("as_json").and_then(Value::as_str).unwrap_or("").to_string(),
        };
        let indices = t
            .get("output_indices")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_u64).collect::<Vec<_>>())
            .unwrap_or_default();
        return Ok(Some((entry, indices)));
    }
    Ok(None)
}

/// Cross-verifies the mined lock output via `/get_outs` (`key`, `mask`, `height`, `unlocked`).
fn verify_output_via_get_outs<T: HttpTransport>(
    node: &MoneroNodeRpc<T>,
    global_index: u64,
    expected_key: &[u8; 32],
    expected_commitment: &[u8; 32],
    expected_height: u64,
    require_unlocked: bool,
) -> Result<bool, Error> {
    let url = format!("{}/get_outs", node.endpoint_url());
    let body = json!({
        "outputs": [{"amount": 0, "index": global_index}],
        "get_txid": false,
    })
    .to_string();
    let raw = node
        .transport
        .post_json(&url, &body)
        .map_err(|e| node_err(format!("get_outs: {e}")))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| node_err(format!("get_outs json: {e}")))?;
    check_node_status(&v, "get_outs")?;
    let outs = v
        .get("outs")
        .and_then(Value::as_array)
        .ok_or_else(|| node_err("get_outs: missing outs array"))?;
    if outs.len() != 1 {
        return Err(node_err(format!("get_outs: expected 1 entry, got {}", outs.len())));
    }
    let out = &outs[0];
    let key = out.get("key").and_then(Value::as_str).unwrap_or("");
    let mask = out.get("mask").and_then(Value::as_str).unwrap_or("");
    let height = out.get("height").and_then(Value::as_u64).unwrap_or(0);
    let unlocked = out.get("unlocked").and_then(Value::as_bool).unwrap_or(false);

    if key != hex::encode(expected_key) {
        return Err(node_err("get_outs key mismatch for lock output"));
    }
    if mask != hex::encode(expected_commitment) {
        return Err(node_err("get_outs commitment mask mismatch for lock output"));
    }
    if height != expected_height {
        return Err(node_err(format!(
            "get_outs height {height} != block_height {expected_height}"
        )));
    }
    if require_unlocked && !unlocked {
        return Ok(false);
    }
    Ok(true)
}

/// Full independent Monero lock verification before co-signing `lock_claim`:
/// - `unlock_time == 0`
/// - shared view-key scan (`xmr_core::l1::scan_output`) with exact Pedersen commitment & `amount >= min_piconero`
/// - mined in non-orphan block of a synced, trusted node on `network` with `confirmations >= required_confs`
/// - `/get_outs` cross-check confirming global RCT index `(key, mask, height, unlocked)`.
pub fn verify_xmr_lock_full<T: HttpTransport>(
    node: &MoneroNodeRpc<T>,
    network: Network,
    tx_hash: &[u8; 32],
    shared: &SharedSwap,
    min_piconero: u64,
    required_confs: u64,
) -> Result<LockVerifyStatus, Error> {
    let Some((entry, output_indices)) = fetch_tx_with_indices(node, tx_hash)? else {
        return Ok(LockVerifyStatus::Pending {
            confirmations: 0,
            reason: "transaction not found yet".into(),
        });
    };
    let parsed = parse_tx(&entry)?;
    if parsed.unlock_time != 0 {
        return Err(node_err("lock transaction has non-zero unlock_time"));
    }
    let mut found: Option<ScannedOutput> = None;
    for (i, o) in parsed.outputs.iter().enumerate() {
        let candidates = parsed
            .tx_pubkey
            .into_iter()
            .chain(parsed.additional_pubkeys.get(i).copied());
        for r in candidates {
            let out = TxOutput {
                tx_pubkey: r,
                index: i as u64,
                one_time_key: o.one_time_key,
                amount_xor: o.amount_xor,
                commitment: o.commitment,
                height: entry.block_height,
                view_tag: o.view_tag,
            };
            if let Ok(s) = scan_output(&shared.v_swap, &shared.p_swap, &out) {
                if s.amount >= min_piconero && found.as_ref().is_none_or(|f| s.amount > f.amount) {
                    found = Some(s);
                }
            }
        }
    }
    let Some(scanned) = found else {
        return Err(node_err(
            "no output to the shared swap address with at least the agreed amount",
        ));
    };
    if entry.in_pool {
        return Ok(LockVerifyStatus::Pending {
            confirmations: 0,
            reason: "in mempool".into(),
        });
    }
    let inclusion = match node.verify_lock_inclusion(
        network,
        tx_hash,
        &scanned.output.one_time_key,
        scanned.output.view_tag,
    ) {
        Ok(inc) => inc,
        Err(e) => {
            return Ok(LockVerifyStatus::Pending {
                confirmations: 0,
                reason: e.to_string(),
            })
        }
    };
    if inclusion.confirmations < required_confs {
        return Ok(LockVerifyStatus::Pending {
            confirmations: inclusion.confirmations,
            reason: format!("{} of {required_confs} confirmations", inclusion.confirmations),
        });
    }
    let out_idx = scanned.output.index as usize;
    let Some(&global_index) = output_indices.get(out_idx) else {
        return Ok(LockVerifyStatus::Pending {
            confirmations: inclusion.confirmations,
            reason: "waiting for monerod output_indices for mined tx".into(),
        });
    };
    let require_unlocked = required_confs >= 10;
    let unlocked_ok = verify_output_via_get_outs(
        node,
        global_index,
        &scanned.output.one_time_key,
        &scanned.output.commitment,
        inclusion.block_height,
        require_unlocked,
    )?;
    if !unlocked_ok {
        return Ok(LockVerifyStatus::Pending {
            confirmations: inclusion.confirmations,
            reason: "get_outs reports lock output not yet unlocked".into(),
        });
    }
    Ok(LockVerifyStatus::Final {
        scanned: Box::new(scanned),
        global_index,
        inclusion,
    })
}

/// Checks `/is_key_image_spent` on the configured Monero node.
/// Returns `0` (unspent), `1` (spent in blockchain), or `2` (spent in mempool).
pub fn key_image_spent_status<T: HttpTransport>(
    node: &MoneroNodeRpc<T>,
    ki: &[u8; 32],
) -> Result<u64, Error> {
    let url = format!("{}/is_key_image_spent", node.endpoint_url());
    let body = json!({ "key_images": [hex::encode(ki)] }).to_string();
    let raw = node
        .transport
        .post_json(&url, &body)
        .map_err(|e| node_err(format!("is_key_image_spent: {e}")))?;
    let v: Value = serde_json::from_str(&raw)
        .map_err(|e| node_err(format!("is_key_image_spent json: {e}")))?;
    check_node_status(&v, "is_key_image_spent")?;
    let status = v
        .get("spent_status")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_u64)
        .ok_or_else(|| node_err("is_key_image_spent: missing spent_status[0]"))?;
    Ok(status)
}

/// Sweeps a claimed PTLC XMR output on-chain via `monero-oxide` (`xmr-signer-wasm::tx::build_and_sign_sweep`)
/// directly to the solver's dedicated isolated Monero wallet (`ptlc-solver-xmr.json`).
///
/// Crash-safe: checks `/is_key_image_spent` first so restarting after broadcast never double-sweeps.
pub fn sweep_claimed_xmr<T: HttpTransport>(
    node: &MoneroNodeRpc<T>,
    network: Network,
    shared_spend_x: &Scalar,
    shared_view_v: &Scalar,
    lock: &StoredLockOutput,
    solver_xmr_keys: &MoneroKeys,
    dry_run: bool,
) -> Result<SweepOutcome, Error> {
    let shared_keys = MoneroKeys {
        spend: Zeroizing::new(*shared_spend_x),
        view: Zeroizing::new(*shared_view_v),
    };
    let tx_out = lock.to_tx_output();
    let scanned = scan_output(&shared_keys.view, &shared_keys.spend_pub(), &tx_out)
        .map_err(|e| Error::Sweep(format!("rescanning lock output: {e}")))?;
    let x_out = scanned
        .one_time_spend_key(&shared_keys.spend)
        .map_err(|e| Error::Sweep(format!("deriving one-time spend key: {e}")))?;
    let p_out = decode_point(&tx_out.one_time_key)
        .ok_or_else(|| Error::Sweep("invalid lock one_time_key".into()))?;
    let ki = key_image(&x_out, &p_out).compress().to_bytes();

    match key_image_spent_status(node, &ki)? {
        1 => return Ok(SweepOutcome::AlreadySpentOnChain),
        2 => return Ok(SweepOutcome::PendingInMempool),
        0 => {}
        other => return Err(node_err(format!("unexpected spent_status {other}"))),
    }

    if dry_run {
        return Err(Error::DryRun("refusing to build/broadcast Monero sweep in dry-run mode".into()));
    }

    // 1. Fetch cumulative output distribution (RCT amount=0)
    let rpc_url = format!("{}/json_rpc", node.endpoint_url());
    let dist_req = json!({
        "jsonrpc": "2.0",
        "id": "0",
        "method": "get_output_distribution",
        "params": {
            "amounts": [0],
            "cumulative": true,
            "from_height": 0,
            "to_height": 0,
            "binary": false
        }
    })
    .to_string();
    let dist_resp = node
        .transport
        .post_json(&rpc_url, &dist_req)
        .map_err(|e| Error::Sweep(format!("get_output_distribution: {e}")))?;
    let dist = OutputDistribution::from_rpc_json(&dist_resp)
        .map_err(|e| Error::Sweep(format!("output distribution: {e}")))?;

    // 2. Single-shot sorted decoy request (fail-closed, 0 retries)
    let owned_input = OwnedInput {
        output: tx_out,
        global_index: lock.global_index,
        subaddress_index: None,
    };
    let decoy_req = DecoyRequest::new(&mut OsRng, &dist, vec![owned_input.real()])
        .map_err(|e| Error::Sweep(format!("decoy plan: {e}")))?;
    let get_outs_url = format!("{}/get_outs", node.endpoint_url());
    let get_outs_resp = node
        .transport
        .post_json(&get_outs_url, &decoy_req.get_outs_body())
        .map_err(|e| Error::Sweep(format!("get_outs: {e}")))?;
    let rings = decoy_req
        .select(&get_outs_resp)
        .map_err(|e| Error::Sweep(format!("decoy select: {e}")))?;

    // 3. Fee estimate
    let fee_req = json!({
        "jsonrpc": "2.0",
        "id": "0",
        "method": "get_fee_estimate",
        "params": { "grace_blocks": 10 }
    })
    .to_string();
    let fee_resp = node
        .transport
        .post_json(&rpc_url, &fee_req)
        .map_err(|e| Error::Sweep(format!("get_fee_estimate: {e}")))?;
    let fee_rate = parse_fee_estimate(&fee_resp, 2, DEFAULT_MAX_FEE_PER_WEIGHT)
        .map_err(|e| Error::Sweep(format!("fee estimate: {e}")))?;

    // 4. Build, sign, and self-verify CLSAG + Bulletproofs+ sweep tx via monero-oxide
    let signed = build_and_sign_sweep(
        &mut OsRng,
        &shared_keys,
        &[owned_input],
        &rings,
        solver_xmr_keys,
        network,
        fee_rate,
    )
    .map_err(|e| Error::Sweep(format!("monero-oxide sign_sweep: {e}")))?;

    // 5. Broadcast via /send_raw_transaction
    let send_url = format!("{}/send_raw_transaction", node.endpoint_url());
    let send_body = json!({
        "tx_as_hex": hex::encode(&signed.tx),
        "do_not_relay": false
    })
    .to_string();
    let send_raw = node
        .transport
        .post_json(&send_url, &send_body)
        .map_err(|e| Error::Sweep(format!("send_raw_transaction: {e}")))?;
    let send_v: Value = serde_json::from_str(&send_raw)
        .map_err(|e| Error::Sweep(format!("send_raw_transaction json: {e}")))?;

    if send_v.get("status").and_then(Value::as_str) == Some("OK") {
        return Ok(SweepOutcome::Broadcast {
            tx_hash: hex::encode(signed.tx_hash),
            fee: signed.fee,
            received_piconeros: signed.change,
        });
    }

    // Double-spend recovery: if rejected as double spend, re-check on-chain spent status.
    if send_v.get("double_spend").and_then(Value::as_bool).unwrap_or(false)
        && key_image_spent_status(node, &ki)? == 1
    {
        return Ok(SweepOutcome::AlreadySpentOnChain);
    }

    let reason = send_v
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("rejected by monerod");
    Err(Error::Sweep(format!("send_raw_transaction rejected: {reason}")))
}
