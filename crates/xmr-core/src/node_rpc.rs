//! monerod RPC client (JSON-RPC 2.0 on `/json_rpc`, plus the plain `/get_transactions` path).
//!
//! This is the independent check required before Bob co-signs `lock_claim`: an LWS holds the
//! view key and can fabricate outputs (see [`crate::lws::verify_unspent_outs`]), so the lock
//! transaction's inclusion and depth must come from a node Bob chose, never from the LWS.

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::lws::HttpTransport;
use crate::monero::Network;
use crate::{Error, Result};

fn node_err(msg: impl Into<String>) -> Error {
    Error::Node(msg.into())
}

fn hex32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| node_err("bad hex"))?;
    v.try_into().map_err(|_| node_err("bad hash length"))
}

/// Every monerod response carries `status` and `untrusted`; both are enforced.
fn check_status(status: &str, untrusted: bool) -> Result<()> {
    if status != "OK" {
        return Err(node_err(format!("status {status}")));
    }
    if untrusted {
        return Err(node_err("untrusted (bootstrap daemon) response"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct RpcError {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct Envelope<R> {
    result: Option<R>,
    error: Option<RpcError>,
}

#[derive(Deserialize)]
struct RawInfo {
    status: String,
    #[serde(default)]
    untrusted: bool,
    height: u64,
    target_height: u64,
    mainnet: bool,
    testnet: bool,
    stagenet: bool,
    nettype: String,
    synchronized: bool,
    #[serde(default)]
    busy_syncing: bool,
    top_block_hash: String,
}

/// Parsed `get_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// Chain length: the top block is at `height - 1`.
    pub height: u64,
    pub target_height: u64,
    pub network: Network,
    pub synchronized: bool,
    pub busy_syncing: bool,
    pub top_block_hash: [u8; 32],
}

#[derive(Deserialize)]
struct RawHeader {
    hash: String,
    height: u64,
    prev_hash: String,
    timestamp: u64,
    num_txes: u64,
    depth: u64,
    orphan_status: bool,
    major_version: u8,
}

#[derive(Deserialize)]
struct RawHeaderResult {
    block_header: RawHeader,
    status: String,
    #[serde(default)]
    untrusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockHeader {
    pub hash: [u8; 32],
    pub height: u64,
    pub prev_hash: [u8; 32],
    pub timestamp: u64,
    pub num_txes: u64,
    pub depth: u64,
    pub orphan_status: bool,
    pub major_version: u8,
}

#[derive(Deserialize)]
struct RawTx {
    tx_hash: String,
    #[serde(default)]
    as_json: String,
    in_pool: bool,
    #[serde(default)]
    block_height: u64,
    #[serde(default)]
    confirmations: Option<u64>,
    #[serde(default)]
    double_spend_seen: bool,
}

#[derive(Deserialize)]
struct RawTxs {
    status: String,
    #[serde(default)]
    untrusted: bool,
    #[serde(default)]
    txs: Vec<RawTx>,
    #[serde(default)]
    missed_tx: Vec<String>,
}

/// One `/get_transactions` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxEntry {
    pub tx_hash: [u8; 32],
    pub in_pool: bool,
    pub block_height: u64,
    pub confirmations: Option<u64>,
    pub double_spend_seen: bool,
    /// The decoded transaction (`decode_as_json`), itself a JSON string.
    pub as_json: String,
}

/// An output key as printed in `as_json` (`target.key` or `target.tagged_key`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeTxOut {
    pub key: [u8; 32],
    pub view_tag: Option<u8>,
}

impl TxEntry {
    pub fn outputs(&self) -> Result<Vec<NodeTxOut>> {
        let tx: Value = serde_json::from_str(&self.as_json).map_err(|e| node_err(format!("bad as_json: {e}")))?;
        let vout = tx.get("vout").and_then(Value::as_array).ok_or_else(|| node_err("as_json has no vout"))?;
        vout.iter()
            .map(|o| {
                let target = o.get("target").ok_or_else(|| node_err("vout without target"))?;
                let (key, tag) = if let Some(t) = target.get("tagged_key") {
                    (t.get("key"), t.get("view_tag"))
                } else {
                    (target.get("key"), None)
                };
                let key = hex32(key.and_then(Value::as_str).ok_or_else(|| node_err("vout without key"))?)?;
                let view_tag = match tag {
                    None => None,
                    Some(t) => {
                        let b = hex::decode(t.as_str().unwrap_or_default()).map_err(|_| node_err("bad view tag"))?;
                        match b.as_slice() {
                            [b] => Some(*b),
                            _ => return Err(node_err("bad view tag length")),
                        }
                    }
                };
                Ok(NodeTxOut { key, view_tag })
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transactions {
    pub txs: Vec<TxEntry>,
    pub missed: Vec<[u8; 32]>,
}

/// Result of [`MoneroNodeRpc::verify_lock_inclusion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockInclusion {
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub output_index: u64,
    /// Blocks on top of and including the containing block.
    pub confirmations: u64,
}

/// monerod client over any [`HttpTransport`].
pub struct MoneroNodeRpc<T: HttpTransport> {
    endpoint_url: String,
    pub transport: T,
}

impl<T: HttpTransport> MoneroNodeRpc<T> {
    /// `endpoint_url` is the daemon root, e.g. `http://127.0.0.1:18081`.
    pub fn new(endpoint_url: &str, transport: T) -> Result<Self> {
        let ep = endpoint_url.trim().trim_end_matches('/');
        if !(ep.starts_with("http://") || ep.starts_with("https://")) {
            return Err(node_err("endpoint must be an http(s) URL"));
        }
        Ok(Self { endpoint_url: ep.to_string(), transport })
    }

    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    fn post<R: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<R> {
        let resp = self.transport.post_json(&format!("{}/{path}", self.endpoint_url), &body.to_string())?;
        serde_json::from_str(&resp).map_err(|e| node_err(format!("bad response: {e}")))
    }

    fn json_rpc<R: DeserializeOwned>(&self, method: &str, params: Value) -> Result<R> {
        let body = json!({ "jsonrpc": "2.0", "id": "0", "method": method, "params": params });
        let env: Envelope<R> = self.post("json_rpc", &body)?;
        if let Some(e) = env.error {
            return Err(node_err(format!("rpc error {}: {}", e.code, e.message)));
        }
        env.result.ok_or_else(|| node_err("missing result"))
    }

    pub fn get_info(&self) -> Result<NodeInfo> {
        let r: RawInfo = self.json_rpc("get_info", json!({}))?;
        check_status(&r.status, r.untrusted)?;
        let network = match (r.mainnet, r.testnet, r.stagenet, r.nettype.as_str()) {
            (true, false, false, "mainnet") => Network::Mainnet,
            (false, true, false, "testnet") => Network::Testnet,
            (false, false, true, "stagenet") => Network::Stagenet,
            _ => return Err(node_err("inconsistent nettype flags")),
        };
        Ok(NodeInfo {
            height: r.height,
            target_height: r.target_height,
            network,
            synchronized: r.synchronized,
            busy_syncing: r.busy_syncing,
            top_block_hash: hex32(&r.top_block_hash)?,
        })
    }

    pub fn get_block_header_by_height(&self, height: u64) -> Result<BlockHeader> {
        let r: RawHeaderResult = self.json_rpc("get_block_header_by_height", json!({ "height": height }))?;
        check_status(&r.status, r.untrusted)?;
        let h = r.block_header;
        if h.height != height {
            return Err(node_err("header height mismatch"));
        }
        Ok(BlockHeader {
            hash: hex32(&h.hash)?,
            height: h.height,
            prev_hash: hex32(&h.prev_hash)?,
            timestamp: h.timestamp,
            num_txes: h.num_txes,
            depth: h.depth,
            orphan_status: h.orphan_status,
            major_version: h.major_version,
        })
    }

    /// `/get_transactions` with `decode_as_json`.
    pub fn get_transactions(&self, hashes: &[[u8; 32]]) -> Result<Transactions> {
        let body = json!({
            "txs_hashes": hashes.iter().map(hex::encode).collect::<Vec<_>>(),
            "decode_as_json": true,
        });
        let r: RawTxs = self.post("get_transactions", &body)?;
        check_status(&r.status, r.untrusted)?;
        let txs = r
            .txs
            .into_iter()
            .map(|t| {
                Ok(TxEntry {
                    tx_hash: hex32(&t.tx_hash)?,
                    in_pool: t.in_pool,
                    block_height: t.block_height,
                    confirmations: t.confirmations,
                    double_spend_seen: t.double_spend_seen,
                    as_json: t.as_json,
                })
            })
            .collect::<Result<_>>()?;
        let missed = r.missed_tx.iter().map(|h| hex32(h)).collect::<Result<_>>()?;
        Ok(Transactions { txs, missed })
    }

    /// Independent-node check of Alice's XMR lock: `tx_hash` must be mined (not in the pool)
    /// on `network` in a non-orphan block of a synced, trusted node, and must contain an
    /// output with `one_time_key` (and `view_tag`, if given). Returns the confirmation depth;
    /// compare it with [`crate::l1::Confirmations`] before approving the claim path.
    pub fn verify_lock_inclusion(
        &self,
        network: Network,
        tx_hash: &[u8; 32],
        one_time_key: &[u8; 32],
        view_tag: Option<u8>,
    ) -> Result<LockInclusion> {
        let info = self.get_info()?;
        if info.network != network {
            return Err(node_err("node is on a different network"));
        }
        if !info.synchronized || info.busy_syncing {
            return Err(node_err("node is not synchronized"));
        }
        let txs = self.get_transactions(&[*tx_hash])?;
        if txs.missed.contains(tx_hash) {
            return Err(node_err("transaction not found"));
        }
        let tx = match txs.txs.as_slice() {
            [t] if t.tx_hash == *tx_hash => t,
            [] => return Err(node_err("transaction not found")),
            _ => return Err(node_err("unexpected transactions in response")),
        };
        if tx.in_pool {
            return Err(node_err("transaction is in the pool, not mined"));
        }
        if tx.double_spend_seen {
            return Err(node_err("double spend seen"));
        }
        if tx.block_height == 0 || tx.block_height >= info.height {
            return Err(node_err("transaction height outside the node's chain"));
        }
        let outputs = tx.outputs()?;
        let output_index = outputs
            .iter()
            .position(|o| o.key == *one_time_key)
            .ok_or_else(|| node_err("lock output not in transaction"))?;
        if view_tag.is_some() && outputs[output_index].view_tag != view_tag {
            return Err(node_err("view tag mismatch"));
        }
        let header = self.get_block_header_by_height(tx.block_height)?;
        if header.orphan_status {
            return Err(node_err("containing block is orphaned"));
        }
        // A block may be mined between calls; never report more depth than either view shows.
        let mut confirmations = info.height - tx.block_height;
        if let Some(c) = tx.confirmations {
            confirmations = confirmations.min(c);
        }
        Ok(LockInclusion {
            block_height: tx.block_height,
            block_hash: header.hash,
            output_index: output_index as u64,
            confirmations,
        })
    }
}
