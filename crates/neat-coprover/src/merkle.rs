//! Live Railgun `V2_PoseidonMerkle` (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`) 16-level
//! Poseidon Merkle tree, `Shield`/`Nullified` JSON-RPC event sync, and Solidity-exact `hashBoundParams`.

use crate::config::{parse_evm_address, SupportedChain, RAILGUN_SMART_WALLET_HEX};
use crate::poseidon::{poseidon2, poseidon3};
use ark_bn254::Fr as Bn254Fr;
use ark_ff::PrimeField;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use tiny_keccak::{Hasher, Keccak};

pub const MERKLE_DEPTH: usize = 16;
pub const MAX_LEAVES: usize = 1 << MERKLE_DEPTH; // 65,536

/// Topic0 of `Shield(uint256,uint256,(bytes32,(uint8,address,uint256),uint120)[],(bytes32[3],bytes32)[],uint256[])`.
pub const SHIELD_EVENT_TOPIC0: &str =
    "0x3a5b9dc26075a3801a6ddccf95fec485bb7500a91b44cec1add984c21ee6db3b";
/// Topic0 of `Nullified(uint16,bytes32[])`.
pub const NULLIFIED_EVENT_TOPIC0: &str =
    "0x781745c57904dc2f66f092c1793531845692b3056f519a6b3946403373717843";

/// Compute `keccak256(data)`.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// Convert a 32-byte big-endian unsigned integer into `Bn254Fr` modulo `SNARK_SCALAR_FIELD`.
pub fn be_bytes_to_fr_mod_order(bytes: &[u8; 32]) -> Bn254Fr {
    Bn254Fr::from_be_bytes_mod_order(bytes)
}

/// Convert a 20-byte EVM address into its Railgun `Bn254Fr` representation (`uint256(uint160(addr))`).
pub fn evm_address_to_fr(addr: &[u8; 20]) -> Bn254Fr {
    let mut be = [0u8; 32];
    be[12..32].copy_from_slice(addr);
    Bn254Fr::from_be_bytes_mod_order(&be)
}

/// Convert `Bn254Fr` to big-endian 32-byte array (EVM `bytes32` / `uint256` format).
pub fn fr_to_be_bytes(x: Bn254Fr) -> [u8; 32] {
    let mut be = [0u8; 32];
    let limbs = x.into_bigint().0;
    // limbs are little-endian u64[4]
    for i in 0..4 {
        let bytes = limbs[3 - i].to_be_bytes();
        be[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
    }
    be
}

/// Railgun `ZERO_VALUE = uint256(keccak256("Railgun")) % SNARK_SCALAR_FIELD`.
pub fn railgun_zero_leaf() -> Bn254Fr {
    be_bytes_to_fr_mod_order(&keccak256(b"Railgun"))
}

/// Precompute Railgun's 16 zero-level hashes `zeros[0..16]`.
pub fn railgun_zero_levels() -> [Bn254Fr; MERKLE_DEPTH] {
    let mut zeros = [Bn254Fr::from(0u64); MERKLE_DEPTH];
    zeros[0] = railgun_zero_leaf();
    for d in 1..MERKLE_DEPTH {
        zeros[d] = poseidon2(zeros[d - 1], zeros[d - 1]);
    }
    zeros
}

/// A public `Shield` commitment observed from `V2_PoseidonMerkle`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldRecord {
    pub block_number: u64,
    pub tx_hash: String,
    pub tree_number: u16,
    pub leaf_index: u32,
    pub npk: Bn254Fr,
    pub token_address: [u8; 20],
    pub value: u128,
    pub commitment_hash: Bn254Fr,
}

/// Full 16-level (`65,536`-leaf) Railgun `V2_PoseidonMerkle` tree state for a single `tree_number`.
#[derive(Debug, Clone)]
pub struct PoseidonMerkleTree {
    pub tree_number: u16,
    pub zeros: [Bn254Fr; MERKLE_DEPTH],
    /// Sparse map of non-zero nodes per level `0..16` (level `0` = leaves, level `15` = root children).
    pub levels: [HashMap<u32, Bn254Fr>; MERKLE_DEPTH],
    pub root: Bn254Fr,
    pub next_leaf_index: u32,
    pub shields: Vec<ShieldRecord>,
    pub nullifiers: HashSet<[u8; 32]>,
}

impl PoseidonMerkleTree {
    pub fn new(tree_number: u16) -> Self {
        let zeros = railgun_zero_levels();
        let root = poseidon2(zeros[MERKLE_DEPTH - 1], zeros[MERKLE_DEPTH - 1]);
        Self {
            tree_number,
            zeros,
            levels: std::array::from_fn(|_| HashMap::new()),
            root,
            next_leaf_index: 0,
            shields: Vec::new(),
            nullifiers: HashSet::new(),
        }
    }

    /// Read node at `(level, index)`, falling back to Railgun's canonical `zeros[level]`.
    pub fn get_node(&self, level: usize, index: u32) -> Bn254Fr {
        self.levels[level]
            .get(&index)
            .copied()
            .unwrap_or(self.zeros[level])
    }

    /// Insert a leaf commitment at `leaf_index` and update all 16 ancestors + `root`.
    pub fn insert_leaf(&mut self, leaf_index: u32, commitment: Bn254Fr) {
        assert!((leaf_index as usize) < MAX_LEAVES, "leaf_index out of 16-bit tree range");
        let mut cur_idx = leaf_index;
        let mut cur_val = commitment;
        for d in 0..MERKLE_DEPTH {
            self.levels[d].insert(cur_idx, cur_val);
            let sib = self.get_node(d, cur_idx ^ 1);
            cur_val = if cur_idx & 1 == 0 {
                poseidon2(cur_val, sib)
            } else {
                poseidon2(sib, cur_val)
            };
            cur_idx >>= 1;
        }
        self.root = cur_val;
        if leaf_index + 1 > self.next_leaf_index {
            self.next_leaf_index = leaf_index + 1;
        }
    }

    /// Insert a decoded `ShieldRecord`, computing `commitment_hash = Poseidon3(npk, token, value)`.
    pub fn insert_shield(&mut self, mut rec: ShieldRecord) {
        let token_fr = evm_address_to_fr(&rec.token_address);
        let commit = poseidon3(rec.npk, token_fr, Bn254Fr::from(rec.value));
        rec.commitment_hash = commit;
        self.insert_leaf(rec.leaf_index, commit);
        self.shields.push(rec);
    }

    /// Record a spent nullifier from `Nullified(uint16,bytes32[])`.
    pub fn insert_nullifier(&mut self, nullifier: [u8; 32]) {
        self.nullifiers.insert(nullifier);
    }

    /// Plaintext 16-level Merkle path (used for verification & tests; MPC uses oblivious 2D tensor).
    pub fn merkle_path(&self, leaf_index: u32) -> [Bn254Fr; MERKLE_DEPTH] {
        let mut path = [Bn254Fr::from(0u64); MERKLE_DEPTH];
        for (d, slot) in path.iter_mut().enumerate() {
            *slot = self.get_node(d, (leaf_index >> d) ^ 1);
        }
        path
    }

    /// Materialize the dense 16-level public tree (`65,536 + 32,768 + ... + 2 = 131,070` nodes)
    /// for Stage 2A-2 oblivious 2D `256×256` tensor Merkle witness extraction.
    pub fn to_dense_levels(&self) -> Vec<Vec<Bn254Fr>> {
        let mut dense = Vec::with_capacity(MERKLE_DEPTH);
        for d in 0..MERKLE_DEPTH {
            let len = 1usize << (MERKLE_DEPTH - d);
            let mut lvl = vec![self.zeros[d]; len];
            for (&idx, &val) in &self.levels[d] {
                if (idx as usize) < len {
                    lvl[idx as usize] = val;
                }
            }
            dense.push(lvl);
        }
        dense
    }

    /// Return all shields in `[start_leaf, end_leaf]` (inclusive), or all known shields if `end_leaf == 0`.
    pub fn shields_in_window(&self, start_leaf: u32, end_leaf: u32) -> Vec<ShieldRecord> {
        if end_leaf == 0 {
            return self.shields.clone();
        }
        self.shields
            .iter()
            .filter(|s| s.leaf_index >= start_leaf && s.leaf_index <= end_leaf)
            .cloned()
            .collect()
    }
}

/// Sync `Shield` and `Nullified` events from a live or forked EVM RPC into `PoseidonMerkleTree`.
pub fn sync_events_from_rpc(
    rpc_url: &str,
    from_block: u64,
    to_block: u64,
    tree: &mut PoseidonMerkleTree,
) -> Result<(usize, usize), String> {
    let shield_logs = eth_get_logs(
        rpc_url,
        RAILGUN_SMART_WALLET_HEX,
        SHIELD_EVENT_TOPIC0,
        from_block,
        to_block,
    )?;
    let mut added_shields = 0usize;
    for log in &shield_logs {
        let parsed = decode_shield_log(log)?;
        for rec in parsed {
            if rec.tree_number == tree.tree_number {
                tree.insert_shield(rec);
                added_shields += 1;
            }
        }
    }

    let null_logs = eth_get_logs(
        rpc_url,
        RAILGUN_SMART_WALLET_HEX,
        NULLIFIED_EVENT_TOPIC0,
        from_block,
        to_block,
    )?;
    let mut added_nulls = 0usize;
    for log in &null_logs {
        if let Some((tnum, nulls)) = decode_nullified_log(log)? {
            if tnum == tree.tree_number {
                for n in nulls {
                    tree.insert_nullifier(n);
                    added_nulls += 1;
                }
            }
        }
    }

    Ok((added_shields, added_nulls))
}

/// Query live `RailgunSmartWallet.unshieldFee()` (returns basis points, e.g. `25`).
pub fn fetch_live_unshield_fee_bps(rpc_url: &str) -> Result<u64, String> {
    // selector("unshieldFee()") = 0x5c38a391? Wait: compute dynamically via keccak256!
    let sel = &keccak256(b"unshieldFee()")[..4];
    let data_hex = format!("0x{}", hex::encode(sel));
    let out = eth_call_raw(rpc_url, RAILGUN_SMART_WALLET_HEX, &data_hex)?;
    let raw = hex::decode(out.strip_prefix("0x").unwrap_or(&out))
        .map_err(|e| format!("invalid unshieldFee hex: {e}"))?;
    if raw.len() < 32 {
        return Err(format!("short unshieldFee response: {} bytes", raw.len()));
    }
    let mut last8 = [0u8; 8];
    last8.copy_from_slice(&raw[24..32]);
    Ok(u64::from_be_bytes(last8))
}

/// Raw `eth_call` JSON-RPC helper.
pub fn eth_call_raw(rpc_url: &str, to: &str, data_hex: &str) -> Result<String, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{ "to": to, "data": data_hex }, "latest"]
    });
    let resp: serde_json::Value = ureq::post(rpc_url)
        .send_json(body)
        .map_err(|e| format!("eth_call transport error: {e}"))?
        .into_json()
        .map_err(|e| format!("eth_call json parse error: {e}"))?;
    if let Some(err) = resp.get("error") {
        return Err(format!("eth_call rpc error: {err}"));
    }
    resp.get("result")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| "missing eth_call result".to_string())
}

#[derive(Debug, Deserialize)]
struct RpcLog {
    #[serde(rename = "blockNumber")]
    block_number: String,
    #[serde(rename = "transactionHash")]
    transaction_hash: String,
    data: String,
}

fn eth_get_logs(
    rpc_url: &str,
    address: &str,
    topic0: &str,
    from_block: u64,
    to_block: u64,
) -> Result<Vec<RpcLog>, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getLogs",
        "params": [{
            "address": address,
            "topics": [topic0],
            "fromBlock": format!("0x{from_block:x}"),
            "toBlock": format!("0x{to_block:x}"),
        }]
    });
    let resp: serde_json::Value = ureq::post(rpc_url)
        .send_json(body)
        .map_err(|e| format!("eth_getLogs transport error: {e}"))?
        .into_json()
        .map_err(|e| format!("eth_getLogs json parse error: {e}"))?;
    if let Some(err) = resp.get("error") {
        return Err(format!("eth_getLogs rpc error: {err}"));
    }
    let result = resp
        .get("result")
        .cloned()
        .ok_or_else(|| "missing eth_getLogs result".to_string())?;
    serde_json::from_value(result).map_err(|e| format!("decode logs: {e}"))
}

fn read_u64_word(data: &[u8], word_idx: usize) -> Result<u64, String> {
    let start = word_idx * 32;
    if start + 32 > data.len() {
        return Err("ABI word out of bounds".to_string());
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&data[start + 24..start + 32]);
    Ok(u64::from_be_bytes(b))
}

fn read_u128_word(data: &[u8], word_idx: usize) -> Result<u128, String> {
    let start = word_idx * 32;
    if start + 32 > data.len() {
        return Err("ABI word out of bounds".to_string());
    }
    let mut b = [0u8; 16];
    b.copy_from_slice(&data[start + 16..start + 32]);
    Ok(u128::from_be_bytes(b))
}

fn decode_shield_log(log: &RpcLog) -> Result<Vec<ShieldRecord>, String> {
    let raw = hex::decode(log.data.strip_prefix("0x").unwrap_or(&log.data))
        .map_err(|e| format!("shield log hex: {e}"))?;
    let block_number = u64::from_str_radix(
        log.block_number.strip_prefix("0x").unwrap_or(&log.block_number),
        16,
    )
    .unwrap_or(0);
    let tree_number = read_u64_word(&raw, 0)? as u16;
    let start_pos = read_u64_word(&raw, 1)? as u32;
    let comm_offset_words = (read_u64_word(&raw, 2)? / 32) as usize;
    let comm_len = read_u64_word(&raw, comm_offset_words)? as usize;

    let mut out = Vec::with_capacity(comm_len);
    for i in 0..comm_len {
        let base = comm_offset_words + 1 + i * 5;
        if (base + 5) * 32 > raw.len() {
            return Err("truncated Shield commitment preimage".to_string());
        }
        let mut npk_be = [0u8; 32];
        npk_be.copy_from_slice(&raw[base * 32..(base + 1) * 32]);
        let npk = be_bytes_to_fr_mod_order(&npk_be);
        let mut token_addr = [0u8; 20];
        token_addr.copy_from_slice(&raw[(base + 2) * 32 + 12..(base + 3) * 32]);
        let value = read_u128_word(&raw, base + 4)?;
        let token_fr = evm_address_to_fr(&token_addr);
        let commitment_hash = poseidon3(npk, token_fr, Bn254Fr::from(value));
        out.push(ShieldRecord {
            block_number,
            tx_hash: log.transaction_hash.clone(),
            tree_number,
            leaf_index: start_pos + i as u32,
            npk,
            token_address: token_addr,
            value,
            commitment_hash,
        });
    }
    Ok(out)
}

type DecodedNullified = (u16, Vec<[u8; 32]>);

fn decode_nullified_log(log: &RpcLog) -> Result<Option<DecodedNullified>, String> {
    let raw = hex::decode(log.data.strip_prefix("0x").unwrap_or(&log.data))
        .map_err(|e| format!("nullified log hex: {e}"))?;
    if raw.len() < 96 {
        return Ok(None);
    }
    let tree_number = read_u64_word(&raw, 0)? as u16;
    let offset_words = (read_u64_word(&raw, 1)? / 32) as usize;
    let len = read_u64_word(&raw, offset_words)? as usize;
    let mut nulls = Vec::with_capacity(len);
    for i in 0..len {
        let w = offset_words + 1 + i;
        if (w + 1) * 32 > raw.len() {
            break;
        }
        let mut n = [0u8; 32];
        n.copy_from_slice(&raw[w * 32..(w + 1) * 32]);
        nulls.push(n);
    }
    Ok(Some((tree_number, nulls)))
}

/// Railgun `UnshieldType` enum (`Globals.sol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum UnshieldType {
    None = 0,
    Normal = 1,
    Redirect = 2,
}

/// Railgun `CommitmentCiphertext` struct for `BoundParams`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitmentCiphertext {
    pub ciphertext: [[u8; 32]; 4],
    pub blinded_sender_viewing_key: [u8; 32],
    pub blinded_receiver_viewing_key: [u8; 32],
    pub annotation_data: Vec<u8>,
    pub memo: Vec<u8>,
}

/// Railgun `BoundParams` struct (`Globals.sol`).
/// For Mode B Stealth Exit, `adapt_contract = [0u8; 20]` (`address(0)`), `adapt_params = [0u8; 32]`,
/// and `unshield = UnshieldType::Normal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundParams {
    pub tree_number: u16,
    pub min_gas_price: u128,
    pub unshield: UnshieldType,
    pub chain_id: u64,
    pub adapt_contract: [u8; 20],
    pub adapt_params: [u8; 32],
    pub commitment_ciphertext: Vec<CommitmentCiphertext>,
}

impl BoundParams {
    /// Construct a Mode B vanilla stealth exit `BoundParams` (`adaptContract = address(0)`).
    pub fn mode_b_vanilla(
        chain: SupportedChain,
        tree_number: u16,
        min_gas_price: u128,
        change_ciphertext: CommitmentCiphertext,
    ) -> Self {
        Self {
            tree_number,
            min_gas_price,
            unshield: UnshieldType::Normal,
            chain_id: chain.chain_id(),
            adapt_contract: [0u8; 20],
            adapt_params: [0u8; 32],
            commitment_ciphertext: vec![change_ciphertext],
        }
    }

    /// Encode `abi.encode(BoundParams)` matching Solidity's exact `Verifier.hashBoundParams`.
    pub fn abi_encode(&self) -> Vec<u8> {
        let tuple_body = self.abi_encode_tuple_body();
        // Top-level abi.encode(struct) for a dynamic struct prepends 32-byte offset = 0x20
        let mut out = Vec::with_capacity(32 + tuple_body.len());
        push_u256_u64(&mut out, 32);
        out.extend_from_slice(&tuple_body);
        out
    }

    /// Encode the body of a `BoundParams` tuple (7 head words + dynamic `commitmentCiphertext[]` tail).
    pub fn abi_encode_tuple_body(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // Head: 7 words (224 bytes)
        push_u256_u64(&mut out, self.tree_number as u64);
        push_u256_u128(&mut out, self.min_gas_price);
        push_u256_u64(&mut out, self.unshield as u64);
        push_u256_u64(&mut out, self.chain_id);
        push_address(&mut out, &self.adapt_contract);
        out.extend_from_slice(&self.adapt_params);
        // Offset to commitmentCiphertext[] = 7 * 32 = 224
        push_u256_u64(&mut out, 224);

        // Dynamic array commitmentCiphertext[]
        push_u256_u64(&mut out, self.commitment_ciphertext.len() as u64);
        let elem_bodies: Vec<Vec<u8>> = self
            .commitment_ciphertext
            .iter()
            .map(encode_commitment_ciphertext_body)
            .collect();
        // Offsets table relative to start of elements (after array length word)
        let mut cur_offset = (elem_bodies.len() * 32) as u64;
        for body in &elem_bodies {
            push_u256_u64(&mut out, cur_offset);
            cur_offset += body.len() as u64;
        }
        for body in elem_bodies {
            out.extend_from_slice(&body);
        }
        out
    }

    /// Exact Solidity `hashBoundParams(_boundParams) = uint256(keccak256(abi.encode(_boundParams))) % SNARK_SCALAR_FIELD`.
    pub fn hash_bound_params(&self) -> Bn254Fr {
        let encoded = self.abi_encode();
        let digest = keccak256(&encoded);
        be_bytes_to_fr_mod_order(&digest)
    }
}

fn encode_commitment_ciphertext_body(ct: &CommitmentCiphertext) -> Vec<u8> {
    // Head: 4 words ciphertext + 1 word blindedSender + 1 word blindedReceiver + 2 dynamic offsets = 8 words (256 bytes)
    let mut out = Vec::new();
    for w in &ct.ciphertext {
        out.extend_from_slice(w);
    }
    out.extend_from_slice(&ct.blinded_sender_viewing_key);
    out.extend_from_slice(&ct.blinded_receiver_viewing_key);

    let ann_encoded = encode_bytes_tail(&ct.annotation_data);
    let memo_encoded = encode_bytes_tail(&ct.memo);

    let ann_offset = 8 * 32u64;
    let memo_offset = ann_offset + ann_encoded.len() as u64;
    push_u256_u64(&mut out, ann_offset);
    push_u256_u64(&mut out, memo_offset);
    out.extend_from_slice(&ann_encoded);
    out.extend_from_slice(&memo_encoded);
    out
}

fn encode_bytes_tail(data: &[u8]) -> Vec<u8> {
    let padded_len = data.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(32 + padded_len);
    push_u256_u64(&mut out, data.len() as u64);
    out.extend_from_slice(data);
    out.resize(32 + padded_len, 0u8);
    out
}

pub fn push_u256_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&v.to_be_bytes());
}

pub fn push_u256_u128(buf: &mut Vec<u8>, v: u128) {
    buf.extend_from_slice(&[0u8; 16]);
    buf.extend_from_slice(&v.to_be_bytes());
}

pub fn push_address(buf: &mut Vec<u8>, addr: &[u8; 20]) {
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(addr);
}

/// Helper to parse an address string into `Bn254Fr` (for unshield `npkOut[1]`).
pub fn evm_address_hex_to_fr(addr_hex: &str) -> Result<Bn254Fr, String> {
    let bytes = parse_evm_address(addr_hex)?;
    Ok(evm_address_to_fr(&bytes))
}
