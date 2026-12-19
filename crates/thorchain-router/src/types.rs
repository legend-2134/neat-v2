//! THORNode response types, field names exactly as in openapi/openapi.yaml.
//! Upstream encodes `cosmos.Uint` as JSON strings and int64 as numbers (protobuf-JSON
//! fields such as `height` arrive as strings); every numeric field here accepts both and
//! u128 fields serialize back as strings (JS-safe).

use serde::{Deserialize, Serialize};

pub(crate) mod num {
    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StrOrNum {
        S(String),
        U(u64),
        I(i64),
    }

    fn to_u128<E: serde::de::Error>(v: StrOrNum) -> Result<u128, E> {
        match v {
            StrOrNum::S(s) if s.is_empty() => Ok(0),
            StrOrNum::S(s) => s.parse().map_err(|_| E::custom(format!("not a u128: {s:?}"))),
            StrOrNum::U(u) => Ok(u128::from(u)),
            StrOrNum::I(i) => u128::try_from(i).map_err(|_| E::custom("negative value for u128")),
        }
    }

    fn to_i64<E: serde::de::Error>(v: StrOrNum) -> Result<i64, E> {
        match v {
            StrOrNum::S(s) if s.is_empty() => Ok(0),
            StrOrNum::S(s) => s.parse().map_err(|_| E::custom(format!("not an i64: {s:?}"))),
            StrOrNum::U(u) => i64::try_from(u).map_err(|_| E::custom("i64 overflow")),
            StrOrNum::I(i) => Ok(i),
        }
    }

    pub mod u128_str {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u128, D::Error> {
            to_u128(StrOrNum::deserialize(d)?)
        }
        pub fn serialize<S: Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&v.to_string())
        }
    }

    pub mod opt_u128_str {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u128>, D::Error> {
            match Option::<StrOrNum>::deserialize(d)? {
                None => Ok(None),
                Some(StrOrNum::S(s)) if s.is_empty() => Ok(None),
                Some(v) => to_u128(v).map(Some),
            }
        }
        pub fn serialize<S: Serializer>(v: &Option<u128>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(v) => s.serialize_str(&v.to_string()),
                None => s.serialize_none(),
            }
        }
    }

    pub mod i64_any {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
            to_i64(StrOrNum::deserialize(d)?)
        }
        pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_i64(*v)
        }
    }

    pub mod opt_i64_any {
        use super::*;
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<i64>, D::Error> {
            match Option::<StrOrNum>::deserialize(d)? {
                None => Ok(None),
                Some(v) => to_i64(v).map(Some),
            }
        }
        pub fn serialize<S: Serializer>(v: &Option<i64>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(v) => s.serialize_i64(*v),
                None => s.serialize_none(),
            }
        }
    }
}

use num::{i64_any, opt_i64_any, opt_u128_str, u128_str};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolStatus {
    Available,
    Staged,
    Suspended,
    Other,
}

/// `GET /thorchain/pools`, `GET /thorchain/pool/{asset}` (schema `Pool`). All depth
/// fields are 1e8 units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    pub asset: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub short_code: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub decimals: Option<i64>,
    #[serde(with = "u128_str")]
    pub pending_inbound_asset: u128,
    #[serde(with = "u128_str")]
    pub pending_inbound_rune: u128,
    #[serde(with = "u128_str")]
    pub balance_asset: u128,
    #[serde(with = "u128_str")]
    pub balance_rune: u128,
    #[serde(with = "u128_str")]
    pub asset_tor_price: u128,
    #[serde(with = "u128_str")]
    pub pool_units: u128,
    #[serde(rename = "LP_units", with = "u128_str")]
    pub lp_units: u128,
    #[serde(with = "u128_str")]
    pub synth_units: u128,
    #[serde(with = "u128_str")]
    pub synth_supply: u128,
    #[serde(with = "u128_str")]
    pub savers_depth: u128,
    #[serde(with = "u128_str")]
    pub savers_units: u128,
    #[serde(with = "u128_str")]
    pub savers_fill_bps: u128,
    #[serde(with = "u128_str")]
    pub savers_capacity_remaining: u128,
    pub synth_mint_paused: bool,
    #[serde(with = "u128_str")]
    pub synth_supply_remaining: u128,
    #[serde(with = "u128_str")]
    pub derived_depth_bps: u128,
    #[serde(default)]
    pub trading_halted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub volume_asset: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub volume_rune: Option<u128>,
}

impl Pool {
    pub fn status_kind(&self) -> PoolStatus {
        match self.status.as_str() {
            "Available" => PoolStatus::Available,
            "Staged" => PoolStatus::Staged,
            "Suspended" => PoolStatus::Suspended,
            _ => PoolStatus::Other,
        }
    }

    pub fn is_tradable(&self) -> bool {
        self.status_kind() == PoolStatus::Available && !self.trading_halted
    }
}

/// `GET /thorchain/inbound_addresses` (schema `InboundAddress`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundAddress {
    pub chain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pub_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
    pub halted: bool,
    pub global_trading_paused: bool,
    pub chain_trading_paused: bool,
    pub chain_lp_actions_paused: bool,
    /// Required in the develop-branch schema but absent from current mainnet (v3.22.x).
    #[serde(default)]
    pub new_swaps_paused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub observed_fee_rate: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub gas_rate: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_rate_units: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub outbound_tx_size: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub outbound_fee: Option<u128>,
    /// 1e8 units (despite the openapi text saying "base units").
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub dust_threshold: Option<u128>,
}

impl InboundAddress {
    /// Why a NEW SWAP into/out of this chain would be refused, if it would.
    /// `chain_lp_actions_paused` is deliberately ignored (it only blocks LP actions).
    pub fn swap_unavailable_reason(&self) -> Option<String> {
        let mut r = Vec::new();
        if self.halted {
            r.push("halted");
        }
        if self.global_trading_paused {
            r.push("global_trading_paused");
        }
        if self.chain_trading_paused {
            r.push("chain_trading_paused");
        }
        if self.new_swaps_paused {
            r.push("new_swaps_paused");
        }
        if self.address.as_deref().unwrap_or("").is_empty() {
            r.push("no inbound address");
        }
        (!r.is_empty()).then(|| r.join(", "))
    }
}

/// Schema `QuoteFees`; amounts are in the TARGET asset, 1e8 units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteFees {
    pub asset: String,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub affiliate: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub outbound: Option<u128>,
    #[serde(with = "u128_str")]
    pub liquidity: u128,
    #[serde(with = "u128_str")]
    pub total: u128,
    #[serde(with = "i64_any")]
    pub slippage_bps: i64,
    /// `total * 10000 / (emit + total)`: liquidity (slippage) + outbound + affiliate.
    #[serde(with = "i64_any")]
    pub total_bps: i64,
}

/// `GET /thorchain/quote/swap` (schema `QuoteSwapResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuoteSwapResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub inbound_confirmation_blocks: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub inbound_confirmation_seconds: Option<i64>,
    #[serde(with = "i64_any")]
    pub outbound_delay_blocks: i64,
    #[serde(with = "i64_any")]
    pub outbound_delay_seconds: i64,
    pub fees: QuoteFees,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
    /// Unix seconds; "Do not send funds after the expiry" (15 min upstream).
    #[serde(with = "i64_any")]
    pub expiry: i64,
    /// Singular upstream (`warning`), not `warnings`.
    #[serde(default)]
    pub warning: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub dust_threshold: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_u128_str")]
    pub recommended_min_amount_in: Option<u128>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_gas_rate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gas_rate_units: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
    #[serde(with = "u128_str")]
    pub expected_amount_out: u128,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub max_streaming_quantity: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub streaming_swap_blocks: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub streaming_swap_seconds: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_i64_any")]
    pub total_swap_seconds: Option<i64>,
}

/// `GET /thorchain/memo/{asset}/{reference}` and `/thorchain/memo/{hash}`
/// (schema `ReferenceMemoResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceMemoResponse {
    pub asset: String,
    pub memo: String,
    pub reference: String,
    #[serde(with = "i64_any")]
    pub height: i64,
    #[serde(default)]
    pub registration_hash: String,
    #[serde(default)]
    pub registered_by: String,
    #[serde(default)]
    pub used_by_txs: Vec<String>,
}

/// `GET /thorchain/memo/check/{asset}/{amount}` (schema `ReferenceMemoPreflightResponse`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceMemoPreflightResponse {
    pub reference: String,
    pub available: bool,
    pub can_register: bool,
    /// Last THORChain height at which the current registration is live (0 if available).
    #[serde(with = "i64_any")]
    pub expires_at: i64,
    #[serde(default)]
    pub memo: String,
    #[serde(with = "i64_any")]
    pub usage_count: i64,
    /// 0 = unlimited.
    #[serde(with = "i64_any")]
    pub max_use: i64,
}

/// `GET /thorchain/lastblock` (schema `LastBlock`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastBlock {
    pub chain: String,
    #[serde(with = "i64_any")]
    pub last_observed_in: i64,
    #[serde(with = "i64_any")]
    pub last_signed_out: i64,
    #[serde(with = "i64_any")]
    pub thorchain: i64,
}

/// `GET /thorchain/constants` (only the parts this crate reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ConstantsResponse {
    #[serde(default)]
    pub int_64_values: std::collections::BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_time_ms: Option<i64>,
}

/// THORNode / gRPC-gateway error body: `{"code":3,"message":"..","details":[]}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ThorNodeErrorBody {
    #[serde(default)]
    pub code: i64,
    #[serde(default)]
    pub message: String,
}
