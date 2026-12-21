//! Oasis ROFL `appd` Unix Domain Socket client (`/run/rofl-appd.sock`) with `--local-dev-mock` fallback.
//!
//! Derives deterministic enclave keys:
//! - `("neat-x25519-v2", "raw-256")` -> X25519 static decryption keypair
//! - `("neat-submitter-evm-v2", "secp256k1")` -> Arbitrum/Ethereum gas submitter EOA
//!
//! Publishes `neat_x25519_pubkey` & `neat_submitter_addr` to Sapphire on-chain app metadata on boot,
//! and dispatches ROFL-authenticated `NeatJobQueue.claimAndComplete(...)` subcalls.

use k256::ecdsa::SigningKey;
use neat_coprover::merkle::keccak256;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_APPD_SOCKET: &str = "/run/rofl-appd.sock";
pub const KEY_ID_X25519: &str = "neat-x25519-v2";
pub const KEY_KIND_RAW_256: &str = "raw-256";
pub const KEY_ID_SUBMITTER_EVM: &str = "neat-submitter-evm-v2";
pub const KEY_KIND_SECP256K1: &str = "secp256k1";

/// Deterministic enclave key material held strictly in TDX RAM (`ZeroizeOnDrop`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct EnclaveKeys {
    x25519_secret_bytes: [u8; 32],
    submitter_sk_bytes: [u8; 32],
    #[zeroize(skip)]
    pub x25519_pubkey_bytes: [u8; 32],
    #[zeroize(skip)]
    pub submitter_evm_address: [u8; 20],
}

impl EnclaveKeys {
    pub fn from_raw(x25519_raw: [u8; 32], secp256k1_raw: [u8; 32]) -> Result<Self, String> {
        let x_sec = X25519StaticSecret::from(x25519_raw);
        let x_pub = X25519PublicKey::from(&x_sec);
        let signing = SigningKey::from_bytes((&secp256k1_raw).into())
            .map_err(|_| "invalid_secp256k1_key".to_string())?;
        let verifying = signing.verifying_key();
        let uncompressed = verifying.to_encoded_point(false);
        let pub_bytes = uncompressed.as_bytes(); // 65 bytes: 0x04 || X || Y
        let hash = keccak256(&pub_bytes[1..65]);
        let mut evm_addr = [0u8; 20];
        evm_addr.copy_from_slice(&hash[12..32]);

        Ok(Self {
            x25519_secret_bytes: x25519_raw,
            submitter_sk_bytes: secp256k1_raw,
            x25519_pubkey_bytes: *x_pub.as_bytes(),
            submitter_evm_address: evm_addr,
        })
    }

    pub fn x25519_secret(&self) -> X25519StaticSecret {
        X25519StaticSecret::from(self.x25519_secret_bytes)
    }

    pub fn submitter_signing_key(&self) -> Result<SigningKey, String> {
        SigningKey::from_bytes((&self.submitter_sk_bytes).into())
            .map_err(|_| "invalid_secp256k1_key".to_string())
    }

    pub fn x25519_pubkey_hex(&self) -> String {
        format!("0x{}", hex::encode(self.x25519_pubkey_bytes))
    }

    pub fn submitter_address_hex(&self) -> String {
        format!("0x{}", hex::encode(self.submitter_evm_address))
    }
}

#[derive(Debug, Clone)]
pub enum AppdMode {
    /// Production Oasis ROFL Unix Domain Socket (`/run/rofl-appd.sock`).
    UnixSocket(PathBuf),
    /// Deterministic local dev mock (NEVER used inside TDX production compose).
    LocalDevMock { seed_tag: String },
}

#[derive(Debug, Clone)]
pub struct RoflAppdClient {
    mode: AppdMode,
}

#[derive(Serialize)]
struct KeyGenerateReq<'a> {
    key_id: &'a str,
    kind: &'a str,
}

#[derive(Deserialize)]
struct KeyGenerateResp {
    key: String,
}

#[derive(Serialize)]
struct SignSubmitTxReq<'a> {
    tx: SapphireCallTx<'a>,
    encrypt: bool,
}

#[derive(Serialize)]
struct SapphireCallTx<'a> {
    kind: &'static str,
    data: SapphireEthTx<'a>,
}

#[derive(Serialize)]
struct SapphireEthTx<'a> {
    gas_limit: u64,
    to: &'a str,
    value: u64,
    data: &'a str,
}

#[derive(Serialize)]
struct RoflQueryReq<'a> {
    method: &'a str,
    args: String,
}

#[derive(Deserialize)]
struct RoflQueryResp {
    data: String,
}

fn cbor_encode_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if n < 24 {
        out.push(m | (n as u8));
    } else if n <= 0xff {
        out.push(m | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

fn cbor_encode_text(s: &str, out: &mut Vec<u8>) {
    cbor_encode_head(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn cbor_encode_bytes(b: &[u8], out: &mut Vec<u8>) {
    cbor_encode_head(2, b.len() as u64, out);
    out.extend_from_slice(b);
}

/// Encode `oasis_runtime_sdk_evm::types::SimulateCallQuery` in canonical CBOR (keys ordered by length, then lexicographically).
pub fn encode_sapphire_simulate_call_cbor(to_addr: [u8; 20], calldata: &[u8], gas_limit: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + calldata.len());
    // 6-entry CBOR map: "data"(4), "value"(5), "caller"(6), "address"(7), "gas_limit"(9), "gas_price"(9)
    cbor_encode_head(5, 6, &mut out);
    cbor_encode_text("data", &mut out);
    cbor_encode_bytes(calldata, &mut out);
    cbor_encode_text("value", &mut out);
    cbor_encode_bytes(&[0u8; 32], &mut out);
    cbor_encode_text("caller", &mut out);
    cbor_encode_bytes(&[0u8; 20], &mut out);
    cbor_encode_text("address", &mut out);
    cbor_encode_bytes(&to_addr, &mut out);
    cbor_encode_text("gas_limit", &mut out);
    cbor_encode_head(0, gas_limit, &mut out);
    cbor_encode_text("gas_price", &mut out);
    cbor_encode_bytes(&[0u8; 32], &mut out);
    out
}

/// Decode a CBOR byte string returned by `evm.SimulateCall` into raw EVM return bytes.
pub fn decode_cbor_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err("cbor_empty".to_string());
    }
    let major = raw[0] >> 5;
    let info = raw[0] & 0x1f;
    if major != 2 {
        return Err("cbor_not_bstr".to_string());
    }
    let (len, offset) = match info {
        0..=23 => (info as usize, 1usize),
        24 if raw.len() >= 2 => (raw[1] as usize, 2),
        25 if raw.len() >= 3 => (u16::from_be_bytes([raw[1], raw[2]]) as usize, 3),
        26 if raw.len() >= 5 => (
            u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize,
            5,
        ),
        _ => return Err("cbor_bstr_header_bad".to_string()),
    };
    if raw.len() < offset + len {
        return Err("cbor_bstr_truncated".to_string());
    }
    Ok(raw[offset..offset + len].to_vec())
}

impl RoflAppdClient {
    pub fn unix(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            mode: AppdMode::UnixSocket(socket_path.into()),
        }
    }

    pub fn local_dev_mock(seed_tag: impl Into<String>) -> Self {
        Self {
            mode: AppdMode::LocalDevMock {
                seed_tag: seed_tag.into(),
            },
        }
    }

    /// Derive both enclave keys (`neat-x25519-v2` + `neat-submitter-evm-v2`) via `POST /rofl/v1/keys/generate`.
    pub async fn derive_enclave_keys(&self) -> Result<EnclaveKeys, String> {
        let mut x25519_raw = self.generate_key(KEY_ID_X25519, KEY_KIND_RAW_256).await?;
        let mut evm_raw = self
            .generate_key(KEY_ID_SUBMITTER_EVM, KEY_KIND_SECP256K1)
            .await?;
        let keys = EnclaveKeys::from_raw(x25519_raw, evm_raw);
        x25519_raw.zeroize();
        evm_raw.zeroize();
        keys
    }

    async fn generate_key(&self, key_id: &str, kind: &str) -> Result<[u8; 32], String> {
        match &self.mode {
            AppdMode::LocalDevMock { seed_tag } => {
                let mut h = Sha256::new();
                h.update(b"neat-rofl-local-dev-mock:");
                h.update(seed_tag.as_bytes());
                h.update(b":");
                h.update(key_id.as_bytes());
                h.update(b":");
                h.update(kind.as_bytes());
                let digest = h.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&digest);
                Ok(out)
            }
            AppdMode::UnixSocket(sock) => {
                let body = serde_json::to_vec(&KeyGenerateReq { key_id, kind })
                    .map_err(|_| "appd_encode_error".to_string())?;
                let resp_bytes =
                    http_post_unix(sock, "/rofl/v1/keys/generate", &body).await?;
                let resp: KeyGenerateResp = serde_json::from_slice(&resp_bytes)
                    .map_err(|_| "appd_key_resp_invalid".to_string())?;
                let raw = hex::decode(resp.key.strip_prefix("0x").unwrap_or(&resp.key))
                    .map_err(|_| "appd_key_hex_invalid".to_string())?;
                if raw.len() != 32 {
                    return Err("appd_key_length_invalid".to_string());
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(&raw);
                Ok(out)
            }
        }
    }

    /// Publish `neat_x25519_pubkey` & `neat_submitter_addr` directly to Sapphire on-chain ROFL app metadata.
    pub async fn publish_boot_metadata(
        &self,
        keys: &EnclaveKeys,
        vkey_ipfs_hash: &str,
    ) -> Result<BTreeMap<String, String>, String> {
        let mut metadata = BTreeMap::new();
        metadata.insert("neat_x25519_pubkey".to_string(), keys.x25519_pubkey_hex());
        metadata.insert(
            "neat_submitter_addr".to_string(),
            keys.submitter_address_hex(),
        );
        metadata.insert("neat_01x02_vkey_ipfs".to_string(), vkey_ipfs_hash.to_string());

        match &self.mode {
            AppdMode::LocalDevMock { .. } => Ok(metadata),
            AppdMode::UnixSocket(sock) => {
                // `rofl-appd` POST /rofl/v1/metadata expects a flat JSON object (`BTreeMap<String, String>`).
                let body = serde_json::to_vec(&metadata)
                    .map_err(|_| "appd_metadata_encode_error".to_string())?;
                let _ = http_post_unix(sock, "/rofl/v1/metadata", &body).await?;
                Ok(metadata)
            }
        }
    }

    /// Submit a ROFL-authenticated Sapphire EVM transaction (e.g., `NeatJobQueue.claimAndComplete`).
    pub async fn submit_authenticated_sapphire_tx(
        &self,
        contract_hex: &str,
        calldata_hex: &str,
        gas_limit: u64,
    ) -> Result<String, String> {
        match &self.mode {
            AppdMode::LocalDevMock { .. } => {
                let digest = keccak256(calldata_hex.as_bytes());
                Ok(format!("0x{}", hex::encode(digest)))
            }
            AppdMode::UnixSocket(sock) => {
                let req = SignSubmitTxReq {
                    tx: SapphireCallTx {
                        kind: "eth",
                        data: SapphireEthTx {
                            gas_limit,
                            to: contract_hex.strip_prefix("0x").unwrap_or(contract_hex),
                            value: 0,
                            data: calldata_hex.strip_prefix("0x").unwrap_or(calldata_hex),
                        },
                    },
                    encrypt: true,
                };
                let body = serde_json::to_vec(&req)
                    .map_err(|_| "appd_tx_encode_error".to_string())?;
                let resp = http_post_unix(sock, "/rofl/v1/tx/sign-submit", &body).await?;
                Ok(String::from_utf8_lossy(&resp).trim().to_string())
            }
        }
    }

    /// Execute a read-only Sapphire `evm.SimulateCall` directly through the local `rofl-appd` TDX host node
    /// (zero public Web3 Gateway dependency).
    pub async fn query_sapphire_evm_call(
        &self,
        to_addr: [u8; 20],
        calldata: &[u8],
        gas_limit: u64,
    ) -> Result<Vec<u8>, String> {
        match &self.mode {
            AppdMode::LocalDevMock { .. } => Err("appd_query_mock_unavailable".to_string()),
            AppdMode::UnixSocket(sock) => {
                let cbor_args = encode_sapphire_simulate_call_cbor(to_addr, calldata, gas_limit);
                let req = RoflQueryReq {
                    method: "evm.SimulateCall",
                    args: hex::encode(&cbor_args),
                };
                let body = serde_json::to_vec(&req)
                    .map_err(|_| "appd_query_encode_error".to_string())?;
                let resp_bytes = http_post_unix(sock, "/rofl/v1/query", &body).await?;
                let resp: RoflQueryResp = serde_json::from_slice(&resp_bytes)
                    .map_err(|_| "appd_query_resp_invalid".to_string())?;
                let cbor_out = hex::decode(resp.data.strip_prefix("0x").unwrap_or(&resp.data))
                    .map_err(|_| "appd_query_hex_invalid".to_string())?;
                decode_cbor_bytes(&cbor_out)
            }
        }
    }
}

/// Minimal HTTP/1.1 POST over Unix Domain Socket (zero extra HTTP/UDS crate bloat).
async fn http_post_unix(sock: &PathBuf, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = UnixStream::connect(sock).await.map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => "appd_socket_permission_denied".to_string(),
        std::io::ErrorKind::NotFound => "appd_socket_not_found".to_string(),
        std::io::ErrorKind::ConnectionRefused => "appd_socket_conn_refused".to_string(),
        _ => "appd_socket_connect_failed".to_string(),
    })?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|_| "appd_socket_write_failed".to_string())?;
    stream
        .write_all(body)
        .await
        .map_err(|_| "appd_socket_write_failed".to_string())?;
    stream
        .flush()
        .await
        .map_err(|_| "appd_socket_flush_failed".to_string())?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|_| "appd_socket_read_failed".to_string())?;

    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "appd_http_malformed".to_string())?;
    let header_str = String::from_utf8_lossy(&resp[..split]);
    let status_line = header_str.lines().next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        return Err(format!("appd_http_status_{status_code}"));
    }
    let raw_body = &resp[split + 4..];
    let is_chunked = header_str.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if is_chunked {
        decode_http_chunked(raw_body)
    } else {
        Ok(raw_body.to_vec())
    }
}

fn decode_http_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "appd_http_chunk_malformed".to_string())?;
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "appd_http_chunk_malformed".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| "appd_http_chunk_malformed".to_string())?;
        data = &data[crlf + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            return Err("appd_http_chunk_truncated".to_string());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn test_unix_socket_keys_and_metadata_roundtrip() {
        let sock_path = std::env::temp_dir().join(format!(
            "neat-rofl-mock-appd-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind mock appd socket");

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.expect("read req");
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("POST /rofl/v1/keys/generate ") {
                    let body = format!(r#"{{"key":"{}"}}"#, "11".repeat(32));
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else if req.starts_with("POST /rofl/v1/metadata ") {
                    // Verify flat JSON map (no outer `{"metadata": ...}` wrapper)
                    assert!(req.contains("\"neat_x25519_pubkey\""), "missing pubkey");
                    assert!(!req.contains("\"metadata\":"), "must be flat map");
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                };
                stream.write_all(resp.as_bytes()).await.expect("write resp");
            }
        });

        let client = RoflAppdClient::unix(&sock_path);
        let keys = client.derive_enclave_keys().await.expect("derive keys");
        let md = client
            .publish_boot_metadata(&keys, "QmTestVkey")
            .await
            .expect("publish metadata");
        assert!(md.contains_key("neat_x25519_pubkey"));
        assert!(md.contains_key("neat_submitter_addr"));

        server.await.expect("mock server join");
        let _ = std::fs::remove_file(&sock_path);
    }
}
