//! Oasis ROFL `rofl-appd` Unix Domain Socket client for `neat-xmr-rofl`.
//! Supports deterministic KMS key derivation (`/rofl/v1/keys/generate`), on-chain metadata
//! publication (`/rofl/v1/metadata`), encrypted ROFL-authenticated Sapphire EVM subcalls
//! (`/rofl/v1/tx/sign-submit`), and confidential local `evm.SimulateCall` queries (`/rofl/v1/query`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroize;

pub const DEFAULT_APPD_SOCKET: &str = "/run/rofl-appd.sock";

#[derive(Debug, Clone)]
pub enum XmrAppdMode {
    UnixSocket(PathBuf),
    LocalDevMock,
}

#[derive(Debug, Clone)]
pub struct XmrAppdClient {
    mode: XmrAppdMode,
}

#[derive(Serialize)]
struct KeyGenReq<'a> {
    key_id: &'a str,
    kind: &'a str,
}

#[derive(Deserialize)]
struct KeyGenResp {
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

/// Canonical CBOR encoding of `oasis_runtime_sdk_evm::types::SimulateCallQuery`.
pub fn encode_sapphire_simulate_call_cbor(
    to_addr: [u8; 20],
    calldata: &[u8],
    gas_limit: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + calldata.len());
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

pub fn decode_cbor_bytes(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    if raw.is_empty() {
        return Err("cbor_empty");
    }
    let major = raw[0] >> 5;
    let info = raw[0] & 0x1f;
    if major != 2 {
        return Err("cbor_not_bstr");
    }
    let (len, offset) = match info {
        0..=23 => (info as usize, 1usize),
        24 if raw.len() >= 2 => (raw[1] as usize, 2),
        25 if raw.len() >= 3 => (u16::from_be_bytes([raw[1], raw[2]]) as usize, 3),
        26 if raw.len() >= 5 => (
            u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize,
            5,
        ),
        _ => return Err("cbor_bstr_header_bad"),
    };
    if raw.len() < offset + len {
        return Err("cbor_bstr_truncated");
    }
    Ok(raw[offset..offset + len].to_vec())
}

pub fn parse_sign_and_submit_response(raw_body: &str) -> Result<String, &'static str> {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        // Fail closed on empty response from /rofl/v1/tx/sign-submit (fixes Claude H2 / Neon L-1)
        return Err("sapphire_tx_empty_resp");
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(obj) = val.as_object() {
            if obj.get("error").is_some_and(|v| !v.is_null())
                || obj.get("fail").is_some_and(|v| !v.is_null())
            {
                return Err("sapphire_tx_reverted");
            }
            if let Some(status) = obj.get("status") {
                let reverted = match status {
                    serde_json::Value::Number(n) => n.as_u64() == Some(0),
                    serde_json::Value::Bool(b) => !*b,
                    serde_json::Value::String(s) => {
                        let low = s.trim().to_ascii_lowercase();
                        low == "0" || low == "0x0" || low == "failed" || low == "reverted"
                    }
                    _ => false,
                };
                if reverted {
                    return Err("sapphire_tx_reverted");
                }
            }
            if let Some(data_hex) = obj.get("data").and_then(|v| v.as_str()) {
                let clean = data_hex.strip_prefix("0x").unwrap_or(data_hex);
                if let Ok(cbor) = hex::decode(clean) {
                    if cbor.starts_with(&[0xa1, 0x64, b'f', b'a', b'i', b'l']) {
                        return Err("sapphire_tx_reverted");
                    }
                }
            }
        }
    }
    Ok(trimmed.to_string())
}

fn decode_http_chunked(mut data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    loop {
        let crlf = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("appd_http_chunk_malformed")?;
        let size_str = std::str::from_utf8(&data[..crlf])
            .map_err(|_| "appd_http_chunk_malformed")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "appd_http_chunk_malformed")?;
        data = &data[crlf + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            return Err("appd_http_chunk_truncated");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn http_post_unix_sync(sock: &Path, path: &str, body: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut stream = StdUnixStream::connect(sock).map_err(|_| "appd_connect_err")?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|_| "appd_write_err")?;
    stream.write_all(body).map_err(|_| "appd_write_err")?;
    stream.flush().map_err(|_| "appd_flush_err")?;

    let mut resp = Vec::new();
    // Bounded 4 MiB UDS read cap prevents unbounded memory allocation (Neon L-1)
    stream
        .take(4 * 1024 * 1024)
        .read_to_end(&mut resp)
        .map_err(|_| "appd_read_err")?;
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("appd_http_malformed")?;
    let header_str = String::from_utf8_lossy(&resp[..split]);
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err("appd_http_error");
    }
    let raw_body = &resp[split + 4..];
    let is_chunked = header_str.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        low.starts_with("transfer-encoding:") && low.contains("chunked")
    });
    if is_chunked {
        decode_http_chunked(raw_body)
    } else {
        Ok(raw_body.to_vec())
    }
}

impl XmrAppdClient {
    pub fn unix(sock: impl Into<PathBuf>) -> Self {
        Self {
            mode: XmrAppdMode::UnixSocket(sock.into()),
        }
    }

    pub fn local_dev_mock() -> Self {
        Self {
            mode: XmrAppdMode::LocalDevMock,
        }
    }

    pub fn is_local_dev_mock(&self) -> bool {
        matches!(self.mode, XmrAppdMode::LocalDevMock)
    }

    pub fn fetch_kms_key_32(&self, key_id: &str) -> Result<[u8; 32], &'static str> {
        match &self.mode {
            XmrAppdMode::LocalDevMock => {
                use sha2::{Digest, Sha256};
                let d = Sha256::digest(format!("neat-xmr-local-dev:{key_id}").as_bytes());
                let mut out = [0u8; 32];
                out.copy_from_slice(&d);
                Ok(out)
            }
            XmrAppdMode::UnixSocket(sock) => {
                let body = serde_json::to_vec(&KeyGenReq {
                    key_id,
                    kind: "raw-256",
                })
                .map_err(|_| "appd_encode_err")?;
                let resp_bytes = http_post_unix_sync(sock, "/rofl/v1/keys/generate", &body)?;
                let parsed: KeyGenResp =
                    serde_json::from_slice(&resp_bytes).map_err(|_| "appd_json_err")?;
                let mut raw = hex::decode(parsed.key.strip_prefix("0x").unwrap_or(&parsed.key))
                    .map_err(|_| "appd_hex_err")?;
                if raw.len() != 32 {
                    raw.zeroize();
                    return Err("appd_key_len_err");
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(&raw);
                raw.zeroize();
                Ok(out)
            }
        }
    }

    pub fn publish_metadata(&self, metadata: &BTreeMap<String, String>) -> Result<(), &'static str> {
        match &self.mode {
            XmrAppdMode::LocalDevMock => Ok(()),
            XmrAppdMode::UnixSocket(sock) => {
                let body = serde_json::to_vec(metadata).map_err(|_| "appd_encode_err")?;
                let _ = http_post_unix_sync(sock, "/rofl/v1/metadata", &body)?;
                Ok(())
            }
        }
    }

    pub fn submit_sapphire_tx(
        &self,
        contract_hex: &str,
        calldata: &[u8],
        gas_limit: u64,
    ) -> Result<String, &'static str> {
        match &self.mode {
            XmrAppdMode::LocalDevMock => Ok(format!("0x{}", hex::encode(&calldata[..calldata.len().min(32)]))),
            XmrAppdMode::UnixSocket(sock) => {
                let data_hex = hex::encode(calldata);
                let req = SignSubmitTxReq {
                    tx: SapphireCallTx {
                        kind: "eth",
                        data: SapphireEthTx {
                            gas_limit,
                            to: contract_hex.strip_prefix("0x").unwrap_or(contract_hex),
                            value: 0,
                            data: &data_hex,
                        },
                    },
                    encrypt: true,
                };
                let body = serde_json::to_vec(&req).map_err(|_| "appd_tx_encode_err")?;
                let resp = http_post_unix_sync(sock, "/rofl/v1/tx/sign-submit", &body)?;
                let resp_str = String::from_utf8_lossy(&resp);
                parse_sign_and_submit_response(&resp_str)
            }
        }
    }

    pub fn query_sapphire_evm_call(
        &self,
        to_addr: [u8; 20],
        calldata: &[u8],
        gas_limit: u64,
    ) -> Result<Vec<u8>, &'static str> {
        match &self.mode {
            XmrAppdMode::LocalDevMock => Err("appd_query_mock_unavailable"),
            XmrAppdMode::UnixSocket(sock) => {
                let cbor_args = encode_sapphire_simulate_call_cbor(to_addr, calldata, gas_limit);
                let req = RoflQueryReq {
                    method: "evm.SimulateCall",
                    args: hex::encode(&cbor_args),
                };
                let body = serde_json::to_vec(&req).map_err(|_| "appd_query_encode_err")?;
                let resp_bytes = http_post_unix_sync(sock, "/rofl/v1/query", &body)?;
                let resp: RoflQueryResp =
                    serde_json::from_slice(&resp_bytes).map_err(|_| "appd_query_resp_invalid")?;
                let cbor_out = hex::decode(resp.data.strip_prefix("0x").unwrap_or(&resp.data))
                    .map_err(|_| "appd_query_hex_invalid")?;
                decode_cbor_bytes(&cbor_out)
            }
        }
    }
}
