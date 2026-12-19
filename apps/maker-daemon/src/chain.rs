//! Solana access for the daemon. [`JsonRpcChain`] refuses to broadcast in dry-run mode.

use std::time::Duration;

use base64::Engine as _;
use serde_json::{json, Value};
use solana_address::Address;
use solana_hash::Hash;
use solana_transaction::Transaction;

use crate::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub owner: [u8; 32],
    pub lamports: u64,
    pub data: Vec<u8>,
}

pub trait SolanaChain {
    fn slot(&self) -> Result<u64, Error>;
    fn latest_blockhash(&self) -> Result<Hash, Error>;
    /// Broadcasts a fully signed transaction; returns its base58 signature.
    fn send_transaction(&self, tx: &Transaction) -> Result<String, Error>;
    fn account(&self, addr: &Address) -> Result<Option<AccountInfo>, Error>;
}

/// JSON-RPC implementation. With `dry_run` it never broadcasts.
pub struct JsonRpcChain {
    url: String,
    agent: ureq::Agent,
    pub dry_run: bool,
}

impl JsonRpcChain {
    pub fn new(url: &str, dry_run: bool) -> Self {
        JsonRpcChain { url: url.to_string(), agent: ureq::AgentBuilder::new().timeout(Duration::from_secs(20)).build(), dry_run }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, Error> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp: Value = self
            .agent
            .post(&self.url)
            .send_json(body)
            .map_err(|e| Error::Chain(format!("{method}: {e}")))?
            .into_json()
            .map_err(|e| Error::Chain(format!("{method}: {e}")))?;
        if let Some(e) = resp.get("error") {
            return Err(Error::Chain(format!("{method}: {e}")));
        }
        resp.get("result").cloned().ok_or_else(|| Error::Chain(format!("{method}: missing result")))
    }
}

impl SolanaChain for JsonRpcChain {
    fn slot(&self) -> Result<u64, Error> {
        self.call("getSlot", json!([{"commitment": "confirmed"}]))?
            .as_u64()
            .ok_or_else(|| Error::Chain("getSlot: not a number".into()))
    }

    fn latest_blockhash(&self) -> Result<Hash, Error> {
        let r = self.call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        let s = r["value"]["blockhash"].as_str().ok_or_else(|| Error::Chain("getLatestBlockhash: no blockhash".into()))?;
        let b: [u8; 32] = bs58::decode(s)
            .into_vec()
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| Error::Chain("bad blockhash".into()))?;
        Ok(Hash::new_from_array(b))
    }

    fn send_transaction(&self, tx: &Transaction) -> Result<String, Error> {
        if self.dry_run {
            return Err(Error::DryRun(format!("would broadcast {}", crate::escrow::tx_sig_b58(tx))));
        }
        let raw = bincode::serialize(tx).map_err(|e| Error::Chain(e.to_string()))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        let r = self.call("sendTransaction", json!([b64, {"encoding": "base64", "preflightCommitment": "confirmed"}]))?;
        r.as_str().map(str::to_string).ok_or_else(|| Error::Chain("sendTransaction: no signature".into()))
    }

    fn account(&self, addr: &Address) -> Result<Option<AccountInfo>, Error> {
        let r = self.call("getAccountInfo", json!([addr.to_string(), {"encoding": "base64", "commitment": "confirmed"}]))?;
        let v = &r["value"];
        if v.is_null() {
            return Ok(None);
        }
        let data_b64 = v["data"][0].as_str().ok_or_else(|| Error::Chain("getAccountInfo: no data".into()))?;
        let data = base64::engine::general_purpose::STANDARD.decode(data_b64).map_err(|e| Error::Chain(e.to_string()))?;
        let owner: [u8; 32] = bs58::decode(v["owner"].as_str().unwrap_or_default())
            .into_vec()
            .ok()
            .and_then(|x| x.try_into().ok())
            .ok_or_else(|| Error::Chain("getAccountInfo: bad owner".into()))?;
        Ok(Some(AccountInfo { owner, lamports: v["lamports"].as_u64().unwrap_or(0), data }))
    }
}
