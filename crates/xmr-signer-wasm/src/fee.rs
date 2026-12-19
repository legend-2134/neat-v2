//! `get_fee_estimate` parsing (the caller fetches; this only reads the body).
//!
//! monerod returns `fee` (base per-byte fee), `fees` (`[slow, normal, fast, fastest]`, wallet2
//! priorities 1..=4) and `quantization_mask`. The chosen rate is capped by `max_per_weight` so a
//! hostile node can't make us burn funds on fees.

use monero_wallet::interface::FeeRate;
use serde::Deserialize;

use crate::json::node_result;
use crate::{Error, Result};

/// Default ceiling, above every tier mainnet has produced so far (fastest ~= 4e6 at a 20k base);
/// anything higher is treated as a manipulated estimate.
pub const DEFAULT_MAX_FEE_PER_WEIGHT: u64 = 10_000_000;

/// JSON-RPC body for monerod `/json_rpc` `get_fee_estimate`.
pub fn request_json() -> String {
    serde_json::json!({"jsonrpc": "2.0", "id": "0", "method": "get_fee_estimate"}).to_string()
}

/// `priority` is wallet2's 1..=4 (1 = slow/"unimportant", 2 = normal, 3 = fast, 4 = fastest).
pub fn parse_fee_estimate(body: &str, priority: u8, max_per_weight: u64) -> Result<FeeRate> {
    #[derive(Deserialize)]
    struct R {
        fee: u64,
        #[serde(default)]
        fees: Option<Vec<u64>>,
        quantization_mask: u64,
    }
    if !(1..=4).contains(&priority) {
        return Err(Error::Fee(format!("priority {priority} not in 1..=4")));
    }
    let r: R = serde_json::from_value(node_result(body)?).map_err(|e| Error::Fee(e.to_string()))?;
    let per_weight = match &r.fees {
        Some(fees) if fees.len() == 4 => fees[usize::from(priority) - 1],
        Some(_) => return Err(Error::Fee("fees array must have 4 tiers".into())),
        // pre-v0.18 nodes: only the base fee, which is the priority-1 tier
        None if priority == 1 => r.fee,
        None => return Err(Error::Fee("node has no fee tiers".into())),
    };
    if per_weight > max_per_weight {
        return Err(Error::Fee(format!("fee {per_weight}/weight exceeds cap {max_per_weight}")));
    }
    FeeRate::new(per_weight, r.quantization_mask).ok_or_else(|| Error::Fee("zero fee or quantization mask".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BODY: &str = r#"{"id":"0","jsonrpc":"2.0","result":{"credits":0,"fee":20000,"fees":[20000,80000,320000,4000000],"quantization_mask":10000,"status":"OK","top_hash":"","untrusted":false}}"#;

    #[test]
    fn picks_tier_and_caps() {
        assert_eq!(parse_fee_estimate(BODY, 2, DEFAULT_MAX_FEE_PER_WEIGHT).unwrap().per_weight(), 80_000);
        assert_eq!(parse_fee_estimate(BODY, 1, DEFAULT_MAX_FEE_PER_WEIGHT).unwrap().per_weight(), 20_000);
        assert!(parse_fee_estimate(BODY, 4, 1_000_000).is_err());
        assert!(parse_fee_estimate(BODY, 0, DEFAULT_MAX_FEE_PER_WEIGHT).is_err());
        assert!(parse_fee_estimate(BODY, 5, DEFAULT_MAX_FEE_PER_WEIGHT).is_err());
    }

    #[test]
    fn rejects_untrusted_bad_status_and_zero() {
        let untrusted = BODY.replace("\"untrusted\":false", "\"untrusted\":true");
        assert_eq!(parse_fee_estimate(&untrusted, 2, u64::MAX), Err(Error::Untrusted));
        let busy = BODY.replace("\"OK\"", "\"BUSY\"");
        assert!(matches!(parse_fee_estimate(&busy, 2, u64::MAX), Err(Error::NodeStatus(_))));
        let zero_mask = BODY.replace("10000,", "0,");
        assert!(parse_fee_estimate(&zero_mask, 2, u64::MAX).is_err());
    }
}
