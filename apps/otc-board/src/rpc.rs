//! Read-only Solana RPC used for anti-spam balance checks and slot-based room expiry.
//! The board never sends transactions.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};

pub trait SolanaRpc: Send + Sync {
    /// Lamports held by `pubkey` (0 for a missing account).
    fn get_balance(&self, pubkey: &[u8; 32]) -> Result<u64, String>;
    /// Current slot (commitment `confirmed`).
    fn get_slot(&self) -> Result<u64, String>;
}

/// `getBalance` / `getSlot` over JSON-RPC (blocking; call from a blocking context).
pub struct JsonRpcSolana {
    url: String,
    agent: ureq::Agent,
}

impl JsonRpcSolana {
    pub fn new(url: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
        JsonRpcSolana { url: url.to_string(), agent }
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp: Value = self
            .agent
            .post(&self.url)
            .send_json(body)
            .map_err(|e| format!("{method}: {e}"))?
            .into_json()
            .map_err(|e| format!("{method}: bad json: {e}"))?;
        if let Some(e) = resp.get("error") {
            return Err(format!("{method}: rpc error {e}"));
        }
        resp.get("result").cloned().ok_or_else(|| format!("{method}: missing result"))
    }
}

impl SolanaRpc for JsonRpcSolana {
    fn get_balance(&self, pubkey: &[u8; 32]) -> Result<u64, String> {
        let r = self.call("getBalance", json!([bs58::encode(pubkey).into_string(), {"commitment": "confirmed"}]))?;
        r.get("value").and_then(Value::as_u64).ok_or_else(|| "getBalance: no value".into())
    }

    fn get_slot(&self) -> Result<u64, String> {
        let r = self.call("getSlot", json!([{"commitment": "confirmed"}]))?;
        r.as_u64().ok_or_else(|| "getSlot: not a number".into())
    }
}

/// In-memory RPC for tests.
#[derive(Default)]
pub struct MockRpc {
    balances: Mutex<HashMap<[u8; 32], u64>>,
    slot: AtomicU64,
    fail: AtomicBool,
}

impl MockRpc {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_balance(&self, who: &[u8; 32], lamports: u64) {
        self.balances.lock().unwrap().insert(*who, lamports);
    }
    pub fn set_slot(&self, slot: u64) {
        self.slot.store(slot, Ordering::SeqCst);
    }
    pub fn set_failing(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }
}

impl SolanaRpc for MockRpc {
    fn get_balance(&self, pubkey: &[u8; 32]) -> Result<u64, String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("mock rpc down".into());
        }
        Ok(self.balances.lock().unwrap().get(pubkey).copied().unwrap_or(0))
    }
    fn get_slot(&self) -> Result<u64, String> {
        if self.fail.load(Ordering::SeqCst) {
            return Err("mock rpc down".into());
        }
        Ok(self.slot.load(Ordering::SeqCst))
    }
}
