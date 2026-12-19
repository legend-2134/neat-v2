//! XMR lock verification against the maker's OWN monerod.
//!
//! The lock transaction is fetched from our node, its outputs are scanned with the
//! shared view key (`xmr_core::l1::scan_output`: ownership + exact Pedersen amount), and
//! inclusion/depth come from `MoneroNodeRpc::verify_lock_inclusion`. Nothing reported by
//! the taker or the board is trusted beyond the transaction hash.

use std::time::Duration;

use serde_json::Value;
use xmr_core::l1::{scan_output, ScannedOutput, TxOutput};
use xmr_core::lws::HttpTransport;
use xmr_core::monero::Network;
use xmr_core::node_rpc::{LockInclusion, MoneroNodeRpc, TxEntry};
use xmr_core::swap::SharedSwap;

use crate::Error;

/// Blocking HTTP transport for monerod.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new() -> Self {
        UreqTransport { agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(30)).build() }
    }
}

impl Default for UreqTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpTransport for UreqTransport {
    fn post_json(&self, url: &str, body: &str) -> xmr_core::Result<String> {
        self.agent
            .post(url)
            .set("content-type", "application/json")
            .send_string(body)
            .map_err(|e| xmr_core::Error::Transport(e.to_string()))?
            .into_string()
            .map_err(|e| xmr_core::Error::Transport(e.to_string()))
    }
}

/// Output fields recovered from monerod's `decode_as_json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTx {
    pub unlock_time: u64,
    pub tx_pubkey: Option<[u8; 32]>,
    pub additional_pubkeys: Vec<[u8; 32]>,
    pub outputs: Vec<RawOutput>,
}

/// One output as printed by monerod (not yet scanned).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawOutput {
    pub one_time_key: [u8; 32],
    pub view_tag: Option<u8>,
    pub amount_xor: [u8; 8],
    pub commitment: [u8; 32],
}

fn node(msg: impl Into<String>) -> Error {
    Error::Node(msg.into())
}

fn hex_n<const N: usize>(s: &str) -> Result<[u8; N], Error> {
    hex::decode(s).ok().and_then(|v| v.try_into().ok()).ok_or_else(|| node("bad hex field in as_json"))
}

fn read_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Parses `tx_extra`: 0x01 tx pubkey, 0x02 nonce, 0x04 additional pubkeys, 0x00 padding.
pub fn parse_extra(extra: &[u8]) -> (Option<[u8; 32]>, Vec<[u8; 32]>) {
    let (mut main, mut add) = (None, Vec::new());
    let mut i = 0;
    while i < extra.len() {
        let tag = extra[i];
        i += 1;
        match tag {
            0x00 => break,
            0x01 => {
                let Some(k) = extra.get(i..i + 32) else { break };
                if main.is_none() {
                    main = Some(k.try_into().expect("32"));
                }
                i += 32;
            }
            0x02 => {
                let Some(n) = read_varint(extra, &mut i) else { break };
                i = i.saturating_add(n as usize);
            }
            0x04 => {
                let Some(n) = read_varint(extra, &mut i) else { break };
                for _ in 0..n {
                    let Some(k) = extra.get(i..i + 32) else { return (main, add) };
                    add.push(k.try_into().expect("32"));
                    i += 32;
                }
            }
            _ => break,
        }
    }
    (main, add)
}

pub fn parse_tx(entry: &TxEntry) -> Result<ParsedTx, Error> {
    let tx: Value = serde_json::from_str(&entry.as_json).map_err(|e| node(format!("bad as_json: {e}")))?;
    let unlock_time = tx.get("unlock_time").and_then(Value::as_u64).ok_or_else(|| node("as_json: no unlock_time"))?;
    let extra: Vec<u8> = tx
        .get("extra")
        .and_then(Value::as_array)
        .ok_or_else(|| node("as_json: no extra"))?
        .iter()
        .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()).ok_or_else(|| node("as_json: bad extra byte")))
        .collect::<Result<_, _>>()?;
    let (tx_pubkey, additional_pubkeys) = parse_extra(&extra);
    let keys = entry.outputs().map_err(|e| node(e.to_string()))?;
    let rct = tx.get("rct_signatures").ok_or_else(|| node("as_json: no rct_signatures"))?;
    let ecdh = rct.get("ecdhInfo").and_then(Value::as_array).ok_or_else(|| node("as_json: no ecdhInfo"))?;
    let out_pk = rct.get("outPk").and_then(Value::as_array).ok_or_else(|| node("as_json: no outPk"))?;
    if ecdh.len() != keys.len() || out_pk.len() != keys.len() {
        return Err(node("as_json: output arrays disagree"));
    }
    let outputs = keys
        .iter()
        .zip(ecdh.iter().zip(out_pk))
        .map(|(k, (e, c))| {
            let amt = hex_n::<8>(e.get("amount").and_then(Value::as_str).ok_or_else(|| node("ecdhInfo: no amount"))?)?;
            let commitment = hex_n::<32>(c.as_str().ok_or_else(|| node("outPk: not a string"))?)?;
            Ok(RawOutput { one_time_key: k.key, view_tag: k.view_tag, amount_xor: amt, commitment })
        })
        .collect::<Result<_, Error>>()?;
    Ok(ParsedTx { unlock_time, tx_pubkey, additional_pubkeys, outputs })
}

#[derive(Debug, Clone)]
pub enum LockStatus {
    /// Seen (or not yet), not deep enough. Try again later.
    Pending { confirmations: u64, reason: String },
    /// Verified: ours, amount >= expected, mined with >= required confirmations.
    Final { scanned: Box<ScannedOutput>, inclusion: LockInclusion },
}

/// Full lock check. `Err` means the lock is invalid for good (wrong amount, time-locked,
/// not ours); `Ok(Pending)` means wait.
pub fn verify_xmr_lock<T: HttpTransport>(
    node_rpc: &MoneroNodeRpc<T>,
    network: Network,
    tx_hash: &[u8; 32],
    shared: &SharedSwap,
    min_piconero: u64,
    required_confs: u64,
) -> Result<LockStatus, Error> {
    let txs = node_rpc.get_transactions(&[*tx_hash]).map_err(|e| node(e.to_string()))?;
    let Some(entry) = txs.txs.iter().find(|t| t.tx_hash == *tx_hash) else {
        return Ok(LockStatus::Pending { confirmations: 0, reason: "transaction not found yet".into() });
    };
    let parsed = parse_tx(entry)?;
    // A non-zero unlock_time would let Alice claim the SOL while Bob's XMR stays
    // unspendable until some future height/time.
    if parsed.unlock_time != 0 {
        return Err(node("lock transaction has a non-zero unlock_time"));
    }
    let mut found: Option<ScannedOutput> = None;
    for (i, o) in parsed.outputs.iter().enumerate() {
        let candidates = parsed.tx_pubkey.into_iter().chain(parsed.additional_pubkeys.get(i).copied());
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
        return Err(node("no output to the shared swap address with at least the agreed amount"));
    };
    if entry.in_pool {
        return Ok(LockStatus::Pending { confirmations: 0, reason: "in mempool".into() });
    }
    let inclusion = match node_rpc.verify_lock_inclusion(network, tx_hash, &scanned.output.one_time_key, scanned.output.view_tag) {
        Ok(i) => i,
        Err(e) => return Ok(LockStatus::Pending { confirmations: 0, reason: e.to_string() }),
    };
    if inclusion.confirmations < required_confs {
        return Ok(LockStatus::Pending {
            confirmations: inclusion.confirmations,
            reason: format!("{} of {required_confs} confirmations", inclusion.confirmations),
        });
    }
    Ok(LockStatus::Final { scanned: Box::new(scanned), inclusion })
}
