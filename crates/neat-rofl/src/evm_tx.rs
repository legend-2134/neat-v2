//! Minimal, zero-extra-bloat EIP-1559 (Type-2) EVM transaction RLP encoder, secp256k1 signer,
//! and JSON-RPC broadcaster for `neat-rofl` enclave gas submission on Arbitrum One / Ethereum.

use k256::ecdsa::SigningKey;
use neat_coprover::merkle::keccak256;
use std::time::Duration;

fn rlp_encode_length(len: usize, offset: u8) -> Vec<u8> {
    if len < 56 {
        vec![offset + len as u8]
    } else {
        let len_bytes = u64_to_min_be(len as u64);
        let mut out = Vec::with_capacity(1 + len_bytes.len());
        out.push(offset + 55 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out
    }
}

fn u64_to_min_be(v: u64) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn u128_to_min_be(v: u128) -> Vec<u8> {
    if v == 0 {
        return Vec::new();
    }
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[first..].to_vec()
}

fn strip_leading_zeros(b: &[u8]) -> &[u8] {
    let first = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[first..]
}

/// RLP-encode a byte string.
pub fn rlp_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        vec![data[0]]
    } else {
        let mut out = rlp_encode_length(data.len(), 0x80);
        out.extend_from_slice(data);
        out
    }
}

/// RLP-encode a list of already RLP-encoded items.
pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut out = rlp_encode_length(total, 0xc0);
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

/// Unsigned EIP-1559 (Type-2) EVM transaction.
#[derive(Debug, Clone)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
}

impl Eip1559Tx {
    fn base_fields(&self) -> Vec<Vec<u8>> {
        vec![
            rlp_bytes(&u64_to_min_be(self.chain_id)),
            rlp_bytes(&u64_to_min_be(self.nonce)),
            rlp_bytes(&u128_to_min_be(self.max_priority_fee_per_gas)),
            rlp_bytes(&u128_to_min_be(self.max_fee_per_gas)),
            rlp_bytes(&u64_to_min_be(self.gas_limit)),
            rlp_bytes(&self.to),
            rlp_bytes(&u128_to_min_be(self.value)),
            rlp_bytes(&self.data),
            rlp_list(&[]), // empty accessList
        ]
    }

    /// Compute the EIP-1559 signing hash: `keccak256(0x02 || rlp(unsigned_fields))`.
    pub fn signing_hash(&self) -> [u8; 32] {
        let rlp = rlp_list(&self.base_fields());
        let mut preimage = Vec::with_capacity(1 + rlp.len());
        preimage.push(0x02);
        preimage.extend_from_slice(&rlp);
        keccak256(&preimage)
    }

    /// Sign with `sk` (EIP-2 low-S normalized) and return raw `0x02 || rlp(...)` bytes.
    pub fn sign_raw(&self, sk: &SigningKey) -> Result<Vec<u8>, String> {
        let digest = self.signing_hash();
        let (sig, rec_id) = sk
            .sign_prehash_recoverable(&digest)
            .map_err(|_| "eip1559_sign_failed".to_string())?;
        let (sig, rec_id) = match sig.normalize_s() {
            Some(norm) => (
                norm,
                k256::ecdsa::RecoveryId::new(!rec_id.is_y_odd(), rec_id.is_x_reduced()),
            ),
            None => (sig, rec_id),
        };
        let y_parity = u64::from(rec_id.to_byte() & 1);
        let raw = sig.to_bytes();
        let r = strip_leading_zeros(&raw[0..32]);
        let s = strip_leading_zeros(&raw[32..64]);

        let mut fields = self.base_fields();
        fields.push(rlp_bytes(&u64_to_min_be(y_parity)));
        fields.push(rlp_bytes(r));
        fields.push(rlp_bytes(s));

        let rlp = rlp_list(&fields);
        let mut out = Vec::with_capacity(1 + rlp.len());
        out.push(0x02);
        out.extend_from_slice(&rlp);
        Ok(out)
    }
}

/// Parse a comma- or whitespace-separated list of RPC URLs, deduplicating in order
/// and appending any built-in fallback URLs.
pub fn parse_rpc_urls(raw: &str, extra_fallbacks: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let clean = part.trim();
        if !clean.is_empty() && !out.iter().any(|existing: &String| existing == clean) {
            out.push(clean.to_string());
        }
    }
    for fb in extra_fallbacks {
        let clean = fb.trim();
        if !clean.is_empty() && !out.iter().any(|existing: &String| existing == clean) {
            out.push(clean.to_string());
        }
    }
    out
}

/// Probe candidate RPC URLs in order with `eth_blockNumber` (5s timeout) and return the first
/// live single URL (suitable for single-URL callers such as `neat_coprover::merkle::eth_call_raw`).
pub fn select_healthy_rpc_url(raw: &str, extra_fallbacks: &[&str]) -> String {
    let candidates = parse_rpc_urls(raw, extra_fallbacks);
    if candidates.len() <= 1 {
        return candidates.into_iter().next().unwrap_or_default();
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let probe = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_blockNumber",
        "params": []
    });
    for url in &candidates {
        if let Ok(resp) = agent
            .post(url)
            .set("content-type", "application/json")
            .send_json(probe.clone())
        {
            if let Ok(val) = resp.into_json::<serde_json::Value>() {
                if val.get("error").is_none() && val.get("result").and_then(|v| v.as_str()).is_some()
                {
                    return url.clone();
                }
            }
        }
    }
    candidates[0].clone()
}

/// Execute a JSON-RPC call against an EVM node (or comma-separated list of fallback URLs),
/// automatically failing over on network/timeout/RPC error and returning sanitized error codes.
pub fn evm_rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let candidates = parse_rpc_urls(rpc_url, &[]);
    if candidates.is_empty() {
        return Err(format!("evm_rpc_empty_{method}"));
    }
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(15))
        .build();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params
    });
    let mut last_err = format!("evm_rpc_net_{method}");
    for url in candidates {
        match agent
            .post(&url)
            .set("content-type", "application/json")
            .send_json(body.clone())
        {
            Ok(resp) => match resp.into_json::<serde_json::Value>() {
                Ok(val) => {
                    if val.get("error").is_some() {
                        last_err = format!("evm_rpc_err_{method}");
                        continue;
                    }
                    return Ok(val["result"].clone());
                }
                Err(_) => {
                    last_err = format!("evm_rpc_json_{method}");
                }
            },
            Err(_) => {
                last_err = format!("evm_rpc_net_{method}");
            }
        }
    }
    Err(last_err)
}

fn parse_hex_u128(v: &serde_json::Value) -> Result<u128, String> {
    let s = v.as_str().ok_or_else(|| "hex_not_string".to_string())?;
    let clean = s.strip_prefix("0x").unwrap_or(s);
    if clean.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(clean, 16).map_err(|_| "hex_u128_invalid".to_string())
}

/// Sign and broadcast an EIP-1559 transaction using separate read & broadcast RPC URLs
/// (e.g., public Ethereum L1 RPC for nonce/gas/estimate/receipt + Flashbots Protect for `eth_sendRawTransaction`)
/// and wait for its confirmed receipt (`status == 0x1`).
#[allow(clippy::too_many_arguments)]
pub fn send_signed_eip1559_tx_split_rpc(
    read_rpc_url: &str,
    submit_rpc_url: &str,
    chain_id: u64,
    sk: &SigningKey,
    sender: [u8; 20],
    to: [u8; 20],
    data: Vec<u8>,
    gas_limit_floor: u64,
) -> Result<serde_json::Value, String> {
    let sender_hex = format!("0x{}", hex::encode(sender));
    let to_hex = format!("0x{}", hex::encode(to));
    let data_hex = format!("0x{}", hex::encode(&data));

    let nonce_val = evm_rpc_call(
        read_rpc_url,
        "eth_getTransactionCount",
        serde_json::json!([sender_hex, "pending"]),
    )?;
    let nonce = parse_hex_u128(&nonce_val)? as u64;

    let gas_price = parse_hex_u128(&evm_rpc_call(read_rpc_url, "eth_gasPrice", serde_json::json!([]))?)?;
    let priority_fee = evm_rpc_call(read_rpc_url, "eth_maxPriorityFeePerGas", serde_json::json!([]))
        .ok()
        .and_then(|v| parse_hex_u128(&v).ok())
        .unwrap_or(10_000_000); // 0.01 gwei fallback (Arbitrum floor)
    let max_priority_fee_per_gas = priority_fee.max(10_000_000);
    let max_fee_per_gas = (gas_price.saturating_mul(2)).max(max_priority_fee_per_gas.saturating_mul(2));

    let est_gas = evm_rpc_call(
        read_rpc_url,
        "eth_estimateGas",
        serde_json::json!([{
            "from": sender_hex,
            "to": to_hex,
            "data": data_hex
        }]),
    )
    .ok()
    .and_then(|v| parse_hex_u128(&v).ok())
    .map(|g| (g as u64).saturating_mul(130) / 100)
    .unwrap_or(gas_limit_floor);
    let gas_limit = est_gas.max(gas_limit_floor);

    let tx = Eip1559Tx {
        chain_id,
        nonce,
        max_priority_fee_per_gas,
        max_fee_per_gas,
        gas_limit,
        to,
        value: 0,
        data,
    };
    let raw_bytes = tx.sign_raw(sk)?;
    let raw_hex = format!("0x{}", hex::encode(&raw_bytes));

    let tx_hash = evm_rpc_call(
        submit_rpc_url,
        "eth_sendRawTransaction",
        serde_json::json!([raw_hex]),
    )?
    .as_str()
    .ok_or_else(|| "missing_tx_hash".to_string())?
    .to_string();

    for _ in 0..90 {
        let rcpt = evm_rpc_call(
            read_rpc_url,
            "eth_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        )?;
        if !rcpt.is_null() {
            let status = rcpt["status"].as_str().unwrap_or("0x0");
            if status != "0x1" {
                return Err("evm_tx_reverted".to_string());
            }
            return Ok(rcpt);
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err("evm_tx_receipt_timeout".to_string())
}

/// Sign and broadcast an EIP-1559 transaction on a single RPC URL and wait for its confirmed receipt (`status == 0x1`).
pub fn send_signed_eip1559_tx(
    rpc_url: &str,
    chain_id: u64,
    sk: &SigningKey,
    sender: [u8; 20],
    to: [u8; 20],
    data: Vec<u8>,
    gas_limit_floor: u64,
) -> Result<serde_json::Value, String> {
    send_signed_eip1559_tx_split_rpc(
        rpc_url,
        rpc_url,
        chain_id,
        sk,
        sender,
        to,
        data,
        gas_limit_floor,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::ecdsa::VerifyingKey;

    #[test]
    fn test_eip1559_rlp_and_signature_recovery() {
        let sk_bytes = [0x11u8; 32];
        let sk = SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let tx = Eip1559Tx {
            chain_id: 42161,
            nonce: 7,
            max_priority_fee_per_gas: 10_000_000,
            max_fee_per_gas: 100_000_000,
            gas_limit: 250_000,
            to: [0x22u8; 20],
            value: 0,
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };
        let raw = tx.sign_raw(&sk).expect("sign_raw");
        assert_eq!(raw[0], 0x02);
        // Verify deterministic signing hash recovers the expected pubkey
        let digest = tx.signing_hash();
        let (sig, rec_id) = sk.sign_prehash_recoverable(&digest).unwrap();
        let recovered = VerifyingKey::recover_from_prehash(&digest, &sig, rec_id).unwrap();
        assert_eq!(&recovered, sk.verifying_key());
    }

    #[test]
    fn test_multi_rpc_parse_and_automatic_failover() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let list = parse_rpc_urls(
            "https://a.example, https://b.example , https://a.example",
            &["https://b.example", "https://c.example"],
        );
        assert_eq!(list, vec!["https://a.example", "https://b.example", "https://c.example"]);

        // Bind a tiny local mock JSON-RPC server as the fallback behind a dead primary port
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let body = r#"{"jsonrpc":"2.0","id":1,"result":"0x1234"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        });

        let dead_plus_live = format!("http://127.0.0.1:1,http://{addr}");
        let picked = select_healthy_rpc_url(&dead_plus_live, &[]);
        assert_eq!(picked, format!("http://{addr}"));
        let res = evm_rpc_call(&dead_plus_live, "eth_blockNumber", serde_json::json!([]))
            .expect("must fail over to live fallback RPC");
        assert_eq!(res.as_str(), Some("0x1234"));
        srv.join().unwrap();
    }

    #[test]
    fn test_eip1559_live_anvil_broadcast_when_enabled() {
        let Ok(rpc) = std::env::var("NEAT_ANVIL_RPC") else {
            return;
        };
        // Standard Foundry Anvil account #0 (dev-only test key)
        let sk_bytes =
            hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap();
        let sk = SigningKey::from_bytes(sk_bytes.as_slice().into()).unwrap();
        let vk = sk.verifying_key().to_encoded_point(false);
        let h = keccak256(&vk.as_bytes()[1..65]);
        let mut sender = [0u8; 20];
        sender.copy_from_slice(&h[12..32]);
        let rcpt = send_signed_eip1559_tx(&rpc, 31337, &sk, sender, sender, Vec::new(), 21_000)
            .expect("Anvil EIP-1559 tx must confirm with status 0x1");
        assert_eq!(rcpt["status"].as_str(), Some("0x1"));
    }
}
