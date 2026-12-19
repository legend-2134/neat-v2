//! Synthetic chain + mock monerod shared by the integration tests. No network: the "node" is an
//! in-process function that counts every request it receives.

#![allow(dead_code)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use serde_json::{json, Value};
use xmr_core::l1::{self, TxOutput};
use xmr_core::monero::{hash_to_scalar_parts, MoneroKeys};
use xmr_signer_wasm::decoys::OutputDistribution;
use xmr_signer_wasm::tx::OwnedInput;

pub const OUTPUTS_PER_BLOCK: u64 = 100;
/// More than a year of blocks so the average-output-time window is the full wallet2 year.
pub const BLOCKS: u64 = 300_000;

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

pub fn cumulative() -> Vec<u64> {
    (1..=BLOCKS).map(|k| k * OUTPUTS_PER_BLOCK).collect()
}

pub fn distribution() -> OutputDistribution {
    OutputDistribution::new(0, 0, cumulative()).unwrap()
}

/// `get_output_distribution` JSON-RPC response for the synthetic chain.
pub fn distribution_response() -> Value {
    json!({
        "id": "0", "jsonrpc": "2.0",
        "result": {
            "distributions": [{"amount": 0, "base": 0, "binary": false, "compress": false,
                               "distribution": cumulative(), "start_height": 0}],
            "status": "OK", "untrusted": false, "credits": 0, "top_hash": ""
        }
    })
}

pub fn fee_response() -> String {
    json!({"id":"0","jsonrpc":"2.0","result":{"credits":0,"fee":20000,"fees":[20000,80000,320000,4000000],
           "quantization_mask":10000,"status":"OK","top_hash":"","untrusted":false}})
    .to_string()
}

pub fn random_keys(rng: &mut ChaCha20Rng) -> MoneroKeys {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    MoneroKeys::from_seed(&seed)
}

/// A realistic (prime-order) decoy member for global index `i`.
pub fn decoy_member(i: u64) -> ([u8; 32], [u8; 32]) {
    let k = hash_to_scalar_parts(&[b"decoy-key", &i.to_le_bytes()]);
    let m = hash_to_scalar_parts(&[b"decoy-mask", &i.to_le_bytes()]);
    let key = EdwardsPoint::mul_base(&k).compress().to_bytes();
    let commitment = l1::commit(&m, 1_000_000 + i).compress().to_bytes();
    (key, commitment)
}

/// An output paying `amount` to `keys`, created with xmr-core's L1 sender code, placed at a
/// global index whose block matches the synthetic distribution.
pub fn owned_output(rng: &mut ChaCha20Rng, keys: &MoneroKeys, amount: u64, global_index: u64) -> OwnedInput {
    let mut r = [0u8; 64];
    rng.fill_bytes(&mut r);
    let tx_secret = Scalar::from_bytes_mod_order_wide(&r);
    let height = distribution().height_of(global_index).unwrap();
    let output: TxOutput = l1::create_output(&tx_secret, &keys.spend_pub(), &keys.view_pub(), 1, amount, height);
    OwnedInput { output, global_index, subaddress_index: None }
}

/// In-process monerod `/get_outs` that answers honestly unless `tamper` rewrites the reply.
pub struct MockNode {
    pub requests: Cell<usize>,
    pub reals: HashMap<u64, ([u8; 32], [u8; 32])>,
    pub last_indices: RefCell<Vec<u64>>,
}

impl MockNode {
    pub fn new(inputs: &[OwnedInput]) -> Self {
        Self {
            requests: Cell::new(0),
            reals: inputs.iter().map(|i| (i.global_index, (i.output.one_time_key, i.output.commitment))).collect(),
            last_indices: RefCell::new(Vec::new()),
        }
    }

    pub fn get_outs(&self, body: &str, tamper: impl FnOnce(&mut Vec<Value>, &mut Value)) -> String {
        self.requests.set(self.requests.get() + 1);
        let req: Value = serde_json::from_str(body).unwrap();
        let dist = distribution();
        let indices: Vec<u64> = req["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| {
                assert_eq!(o["amount"], 0);
                o["index"].as_u64().unwrap()
            })
            .collect();
        *self.last_indices.borrow_mut() = indices.clone();
        let mut outs: Vec<Value> = indices
            .iter()
            .map(|&i| {
                let (key, mask) = self.reals.get(&i).copied().unwrap_or_else(|| decoy_member(i));
                json!({"height": dist.height_of(i).unwrap(), "key": hex::encode(key), "mask": hex::encode(mask),
                       "txid": "", "unlocked": true})
            })
            .collect();
        let mut envelope = json!({"credits": 0, "status": "OK", "top_hash": "", "untrusted": false});
        tamper(&mut outs, &mut envelope);
        envelope["outs"] = Value::Array(outs);
        envelope.to_string()
    }
}
