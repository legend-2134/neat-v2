//! Small JSON helpers: u64 as decimal strings on our API, hex fields, node status checks.

use serde::{Deserialize, Deserializer, Serializer};
use serde_json::Value;

use crate::{Error, Result};

pub(crate) fn malformed(msg: impl Into<String>) -> Error {
    Error::Malformed(msg.into())
}

pub(crate) fn hex32(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s).map_err(|_| malformed("bad hex"))?;
    v.try_into().map_err(|_| malformed("expected 32 bytes"))
}

pub(crate) fn hex8(s: &str) -> Result<[u8; 8]> {
    let v = hex::decode(s).map_err(|_| malformed("bad hex"))?;
    v.try_into().map_err(|_| malformed("expected 8 bytes"))
}

/// Strict decimal u64 (no sign, no whitespace, no leading zeros except "0").
pub(crate) fn parse_u64(s: &str) -> Result<u64> {
    let ok = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
    if !ok {
        return Err(malformed(format!("not a decimal u64: {s:?}")));
    }
    s.parse().map_err(|_| malformed(format!("u64 out of range: {s:?}")))
}

pub(crate) mod dec_u64 {
    use super::*;

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.serialize_str(&v.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> core::result::Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        parse_u64(&s).map_err(serde::de::Error::custom)
    }
}

/// Accepts a full JSON-RPC envelope (`{"result": {...}}`) or the bare result object, and rejects
/// error envelopes, non-OK status and `untrusted: true`.
pub(crate) fn node_result(body: &str) -> Result<Value> {
    let v: Value = serde_json::from_str(body).map_err(|e| malformed(format!("node json: {e}")))?;
    if let Some(err) = v.get("error") {
        return Err(Error::NodeStatus(err.to_string()));
    }
    let r = match v.get("result") {
        Some(r) => r.clone(),
        None => v,
    };
    check_status(&r)?;
    Ok(r)
}

pub(crate) fn check_status(r: &Value) -> Result<()> {
    match r.get("status").and_then(Value::as_str) {
        Some("OK") => {}
        Some(other) => return Err(Error::NodeStatus(other.to_owned())),
        None => return Err(Error::NodeStatus("missing status".to_owned())),
    }
    match r.get("untrusted") {
        None | Some(Value::Bool(false)) => Ok(()),
        Some(Value::Bool(true)) => Err(Error::Untrusted),
        Some(_) => Err(malformed("untrusted is not a bool")),
    }
}
