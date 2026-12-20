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
struct SetMetadataReq {
    metadata: BTreeMap<String, String>,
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
                let body = serde_json::to_vec(&SetMetadataReq {
                    metadata: metadata.clone(),
                })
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
}

/// Minimal HTTP/1.1 POST over Unix Domain Socket (zero extra HTTP/UDS crate bloat).
async fn http_post_unix(sock: &PathBuf, path: &str, body: &[u8]) -> Result<Vec<u8>, String> {
    let mut stream = UnixStream::connect(sock)
        .await
        .map_err(|_| "appd_socket_connect_failed".to_string())?;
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
    if !status_line.contains(" 200 ") && !status_line.contains(" 201 ") {
        return Err("appd_http_non_200".to_string());
    }
    Ok(resp[split + 4..].to_vec())
}
