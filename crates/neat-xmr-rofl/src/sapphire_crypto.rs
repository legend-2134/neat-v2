//! Oasis Sapphire Confidential `eth_call` Encryption (X25519 + HMAC-SHA512-256 + Deoxys-II-256-128).
//! Eliminates plaintext `read_auth_token`, `jobId`, and return-data leakage to public Sapphire RPCs
//! (fixes P0-7) using the exact Oasis Sapphire CallFormat `EncryptedX25519DeoxysII` (`format = 1`)
//! CBOR envelope specification.

use deoxysii::{DeoxysII, KEY_SIZE, NONCE_SIZE};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512_256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const MRAE_KDF_KEY: &[u8] = b"MRAE_Box_Deoxys-II-256-128";

/// RFC 2104 HMAC-SHA512/256 (block size = 128 bytes, output = 32 bytes) matching Oasis `mrae::box_`.
fn hmac_sha512_256(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; KEY_SIZE]> {
    let mut k_block = Zeroizing::new([0u8; 128]);
    if key.len() > 128 {
        let hashed = Sha512_256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 128]);
    let mut opad = Zeroizing::new([0x5cu8; 128]);
    for i in 0..128 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha512_256::new();
    inner.update(&*ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha512_256::new();
    outer.update(&*opad);
    outer.update(inner_hash);
    let out_digest = outer.finalize();
    let mut out = Zeroizing::new([0u8; KEY_SIZE]);
    out.copy_from_slice(&out_digest);
    out
}

fn cbor_push_head(major: u8, n: u64, out: &mut Vec<u8>) {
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

fn cbor_push_tstr(s: &str, out: &mut Vec<u8>) {
    cbor_push_head(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn cbor_push_bstr(b: &[u8], out: &mut Vec<u8>) {
    cbor_push_head(2, b.len() as u64, out);
    out.extend_from_slice(b);
}

#[derive(Debug, Clone)]
enum CborVal {
    Bytes(Vec<u8>),
    Text(String),
    Map(Vec<(String, CborVal)>),
    Other,
}

fn cbor_read_head(buf: &[u8], pos: &mut usize) -> Result<(u8, u64), &'static str> {
    if *pos >= buf.len() {
        return Err("cbor_eof");
    }
    let b = buf[*pos];
    *pos += 1;
    let major = b >> 5;
    let info = b & 0x1f;
    let val = match info {
        0..=23 => u64::from(info),
        24 => {
            if *pos + 1 > buf.len() {
                return Err("cbor_trunc");
            }
            let v = u64::from(buf[*pos]);
            *pos += 1;
            v
        }
        25 => {
            if *pos + 2 > buf.len() {
                return Err("cbor_trunc");
            }
            let v = u64::from(u16::from_be_bytes([buf[*pos], buf[*pos + 1]]));
            *pos += 2;
            v
        }
        26 => {
            if *pos + 4 > buf.len() {
                return Err("cbor_trunc");
            }
            let v = u64::from(u32::from_be_bytes([
                buf[*pos],
                buf[*pos + 1],
                buf[*pos + 2],
                buf[*pos + 3],
            ]));
            *pos += 4;
            v
        }
        27 => {
            if *pos + 8 > buf.len() {
                return Err("cbor_trunc");
            }
            let v = u64::from_be_bytes([
                buf[*pos],
                buf[*pos + 1],
                buf[*pos + 2],
                buf[*pos + 3],
                buf[*pos + 4],
                buf[*pos + 5],
                buf[*pos + 6],
                buf[*pos + 7],
            ]);
            *pos += 8;
            v
        }
        _ => return Err("cbor_unsupported_info"),
    };
    Ok((major, val))
}

fn cbor_parse(buf: &[u8], pos: &mut usize, depth: usize) -> Result<CborVal, &'static str> {
    if depth > 8 {
        return Err("cbor_depth");
    }
    let (major, len) = cbor_read_head(buf, pos)?;
    match major {
        0 | 1 => Ok(CborVal::Other),
        2 => {
            let n = usize::try_from(len).map_err(|_| "cbor_len")?;
            let end = pos.checked_add(n).ok_or("cbor_bstr_oob")?;
            if end > buf.len() {
                return Err("cbor_bstr_oob");
            }
            let v = buf[*pos..end].to_vec();
            *pos = end;
            Ok(CborVal::Bytes(v))
        }
        3 => {
            let n = usize::try_from(len).map_err(|_| "cbor_len")?;
            let end = pos.checked_add(n).ok_or("cbor_tstr_oob")?;
            if end > buf.len() {
                return Err("cbor_tstr_oob");
            }
            let s = std::str::from_utf8(&buf[*pos..end])
                .map_err(|_| "cbor_utf8")?
                .to_string();
            *pos = end;
            Ok(CborVal::Text(s))
        }
        4 => {
            let n = usize::try_from(len).map_err(|_| "cbor_len")?;
            if n > 256 {
                return Err("cbor_array_too_large");
            }
            for _ in 0..n {
                let _ = cbor_parse(buf, pos, depth + 1)?;
            }
            Ok(CborVal::Other)
        }
        5 => {
            let n = usize::try_from(len).map_err(|_| "cbor_len")?;
            if n > 256 {
                return Err("cbor_map_too_large");
            }
            let mut entries = Vec::with_capacity(n.min(16));
            for _ in 0..n {
                let k = match cbor_parse(buf, pos, depth + 1)? {
                    CborVal::Text(s) => s,
                    _ => return Err("cbor_map_key_not_text"),
                };
                let v = cbor_parse(buf, pos, depth + 1)?;
                entries.push((k, v));
            }
            Ok(CborVal::Map(entries))
        }
        6 => cbor_parse(buf, pos, depth + 1),
        7 => Ok(CborVal::Other),
        _ => Err("cbor_major"),
    }
}

fn map_get<'a>(entries: &'a [(String, CborVal)], key: &str) -> Option<&'a CborVal> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Active Sapphire confidential call session (ephemeral Deoxys-II key `ZeroizeOnDrop`).
pub struct SapphireEncryptedCall {
    mrae_key: Zeroizing<[u8; KEY_SIZE]>,
    pub envelope_cbor: Vec<u8>,
}

impl SapphireEncryptedCall {
    /// Encrypt EVM `calldata` to Sapphire runtime's `oasis_callDataPublicKey` using official
    /// `CallFormat::EncryptedX25519DeoxysII` (`format = 1`).
    pub fn seal(runtime_pubkey: &[u8; 32], evm_calldata: &[u8]) -> Result<Self, &'static str> {
        let mut sk_bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *sk_bytes);
        let eph_sk = StaticSecret::from(*sk_bytes);
        let eph_pk = PublicKey::from(&eph_sk);
        let shared = Zeroizing::new(eph_sk.diffie_hellman(&PublicKey::from(*runtime_pubkey)).to_bytes());
        if shared.iter().all(|&b| b == 0) {
            return Err("sapphire_dh_zero");
        }
        let mrae_key = hmac_sha512_256(MRAE_KDF_KEY, &*shared);

        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);

        // Plaintext inner CBOR: `{ "body": bstr(evm_calldata) }`
        let mut plain_cbor = Zeroizing::new(Vec::with_capacity(16 + evm_calldata.len()));
        cbor_push_head(5, 1, &mut plain_cbor);
        cbor_push_tstr("body", &mut plain_cbor);
        cbor_push_bstr(evm_calldata, &mut plain_cbor);

        let cipher = DeoxysII::new(&*mrae_key);
        let ct = cipher.seal(&nonce, plain_cbor.as_slice(), &[]);

        // Outer CallEnvelope CBOR (canonical key order):
        // `{ "body": { "pk": bstr(32), "data": bstr(ct), "nonce": bstr(15) }, "format": 1 }`
        let mut env = Vec::with_capacity(96 + ct.len());
        cbor_push_head(5, 2, &mut env);
        cbor_push_tstr("body", &mut env);
        cbor_push_head(5, 3, &mut env);
        cbor_push_tstr("pk", &mut env);
        cbor_push_bstr(eph_pk.as_bytes(), &mut env);
        cbor_push_tstr("data", &mut env);
        cbor_push_bstr(&ct, &mut env);
        cbor_push_tstr("nonce", &mut env);
        cbor_push_bstr(&nonce, &mut env);
        cbor_push_tstr("format", &mut env);
        cbor_push_head(0, 1, &mut env);

        Ok(Self {
            mrae_key,
            envelope_cbor: env,
        })
    }

    /// Decrypt Sapphire's `eth_call` CBOR response (`{ "unknown": { "nonce", "data" } }` ->
    /// inner `{ "ok": bstr(evm_return_bytes) }`).
    /// STRICTLY rejects unencrypted top-level `{ "ok": bstr }` replies so a hostile Sapphire RPC
    /// can NEVER spoof `getJobPayload` or `getJobStatus` without possessing the ephemeral Deoxys-II key!
    pub fn open_response(&self, resp_cbor: &[u8]) -> Result<Vec<u8>, &'static str> {
        let mut pos = 0usize;
        let top = cbor_parse(resp_cbor, &mut pos, 0)?;
        let CborVal::Map(top_map) = top else {
            return Err("sapphire_resp_not_map");
        };
        if matches!(map_get(&top_map, "ok"), Some(CborVal::Bytes(_))) {
            return Err("sapphire_resp_unencrypted_rejected");
        }
        if map_get(&top_map, "fail").is_some() {
            return Err("sapphire_call_reverted");
        }
        let enc_map = match map_get(&top_map, "ok").or_else(|| map_get(&top_map, "unknown")) {
            Some(CborVal::Map(m)) => m,
            _ => return Err("sapphire_resp_missing_encrypted_body"),
        };
        let Some(CborVal::Bytes(nonce_vec)) = map_get(enc_map, "nonce") else {
            return Err("sapphire_resp_missing_nonce");
        };
        let Some(CborVal::Bytes(ct)) = map_get(enc_map, "data") else {
            return Err("sapphire_resp_missing_data");
        };
        if nonce_vec.len() != NONCE_SIZE {
            return Err("sapphire_resp_bad_nonce_len");
        }
        let mut nonce = [0u8; NONCE_SIZE];
        nonce.copy_from_slice(nonce_vec);
        let cipher = DeoxysII::new(&*self.mrae_key);
        let mut ct_buf = ct.clone();
        let plain = cipher
            .open(&nonce, &mut ct_buf, &[])
            .map_err(|_| "sapphire_resp_decrypt_err")?;
        let mut inner_pos = 0usize;
        let inner = cbor_parse(&plain, &mut inner_pos, 0)?;
        match inner {
            CborVal::Bytes(raw) => Ok(raw),
            CborVal::Map(inner_map) => {
                if let Some(CborVal::Bytes(ok_bytes)) = map_get(&inner_map, "ok") {
                    return Ok(ok_bytes.clone());
                }
                if map_get(&inner_map, "fail").is_some() {
                    return Err("sapphire_inner_call_reverted");
                }
                Err("sapphire_inner_missing_ok")
            }
            _ => Err("sapphire_inner_unexpected"),
        }
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn rejects_unencrypted_plaintext_ok_response_and_cbor_overflow() {
        let call = SapphireEncryptedCall::seal(&[7u8; 32], b"hello").unwrap();
        // Craft plaintext CBOR `{ "ok": bstr(b"spoofed") }`
        let mut spoof = Vec::new();
        cbor_push_head(5, 1, &mut spoof);
        cbor_push_tstr("ok", &mut spoof);
        cbor_push_bstr(b"spoofed", &mut spoof);
        assert_eq!(call.open_response(&spoof), Err("sapphire_resp_unencrypted_rejected"));

        // Craft malicious CBOR bstr with length u64::MAX - 2 (must error, never panic!)
        let mut overflow = vec![0x5b]; // major 2, ai 27 (8-byte len)
        overflow.extend_from_slice(&(u64::MAX - 2).to_be_bytes());
        overflow.extend_from_slice(&[0xaa; 8]);
        let mut pos = 0usize;
        assert!(matches!(cbor_parse(&overflow, &mut pos, 0), Err("cbor_bstr_oob")));
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use crate::sapphire_queue::{decode_u64_return, encode_current_timestamp};

    #[test]
    #[ignore]
    fn test_live_sapphire_encrypted_eth_call() {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(15))
            .build();
        let pk_resp: serde_json::Value = agent
            .post("https://sapphire.oasis.io")
            .send_json(serde_json::json!({
                "jsonrpc": "2.0", "id": 1, "method": "oasis_callDataPublicKey", "params": []
            }))
            .unwrap()
            .into_json()
            .unwrap();
        let key_hex = pk_resp["result"]["key"].as_str().unwrap();
        let raw = hex::decode(key_hex.strip_prefix("0x").unwrap_or(key_hex)).unwrap();
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&raw);

        let cd = encode_current_timestamp();
        let sealed = SapphireEncryptedCall::seal(&pk, &cd).unwrap();
        let call_resp: serde_json::Value = agent
            .post("https://sapphire.oasis.io")
            .send_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "eth_call",
                "params": [{
                    "to": "0xa92DE118F1740e5F3b1E908637b0488c247a0883",
                    "gas": "0x989680",
                    "gasPrice": "0x0",
                    "data": format!("0x{}", hex::encode(&sealed.envelope_cbor))
                }, "latest"]
            }))
            .unwrap()
            .into_json()
            .unwrap();
        println!("SAPPHIRE ENCRYPTED ETH_CALL RAW RESP: {call_resp}");
        let res_hex = call_resp["result"].as_str().unwrap();
        let res_bytes = hex::decode(res_hex.strip_prefix("0x").unwrap_or(res_hex)).unwrap();
        let opened = sealed.open_response(&res_bytes).unwrap();
        let ts = decode_u64_return(&opened).unwrap();
        println!("DECRYPTED SAPPHIRE currentTimestamp() = {ts}");
        assert!(ts > 1_700_000_000);

        // Also test 36-byte calldata (`verifyReadAuth(bytes32)`) returning 32 zero bytes (`false`)!
        let cd2 = crate::sapphire_queue::encode_verify_read_auth(&[0u8; 32]);
        let sealed2 = SapphireEncryptedCall::seal(&pk, &cd2).unwrap();
        let call_resp2: serde_json::Value = agent
            .post("https://sapphire.oasis.io")
            .send_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "eth_call",
                "params": [{
                    "to": "0xa92DE118F1740e5F3b1E908637b0488c247a0883",
                    "gas": "0x989680",
                    "gasPrice": "0x0",
                    "data": format!("0x{}", hex::encode(&sealed2.envelope_cbor))
                }, "latest"]
            }))
            .unwrap()
            .into_json()
            .unwrap();
        println!("SAPPHIRE ENCRYPTED verifyReadAuth RAW RESP: {call_resp2}");
        let res_hex2 = call_resp2["result"].as_str().unwrap();
        let res_bytes2 = hex::decode(res_hex2.strip_prefix("0x").unwrap_or(res_hex2)).unwrap();
        let opened2 = sealed2.open_response(&res_bytes2).unwrap();
        println!("DECRYPTED verifyReadAuth = {:?}", opened2);
        assert_eq!(opened2.len(), 32);
    }
}
