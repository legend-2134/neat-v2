use thiserror::Error;

pub type Result<T> = core::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Error {
    #[error("transport error: {0}")]
    Transport(String),
    /// Non-2xx reply. `message` is THORNode's `{"message": ..}` when present, else the raw body.
    #[error("HTTP {status} from {url}: {message}")]
    Http { status: u16, url: String, message: String },
    #[error("all endpoints failed: {0}")]
    AllEndpointsFailed(String),
    #[error("decode error: {0}")]
    Decode(String),
    #[error("invalid parameter: {0}")]
    InvalidParam(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("invalid memo: {0}")]
    InvalidMemo(String),
    #[error("arithmetic overflow")]
    Overflow,
    #[error("amount {amount_1e8} (1e8 units) is below the dust threshold {dust_1e8}")]
    BelowDust { amount_1e8: u128, dust_1e8: u128 },
    #[error("amount {amount_1e8} (1e8 units) is below recommended_min_amount_in {min_1e8}")]
    BelowRecommendedMin { amount_1e8: u128, min_1e8: u128 },
    #[error("chain {0} not present in inbound_addresses")]
    ChainNotFound(String),
    #[error("chain {chain} unavailable: {reason}")]
    ChainUnavailable { chain: String, reason: String },
    #[error("quote expired or too close to expiry (expiry {expiry}, now {now}, margin {margin_secs}s)")]
    QuoteExpired { expiry: i64, now: i64, margin_secs: i64 },
    #[error("quote mismatch: {0}")]
    QuoteMismatch(String),
    #[error("memoless: {0}")]
    Memoless(String),
    #[error("memoless transactions are halted (HaltMemoless)")]
    MemolessHalted,
    #[error("reference TTL too short to broadcast: {remaining_secs}s left, need >= {min_secs}s")]
    TtlTooShort { remaining_secs: i64, min_secs: i64 },
}

impl Error {
    pub(crate) fn param(s: impl Into<String>) -> Self {
        Error::InvalidParam(s.into())
    }
    pub(crate) fn memo(s: impl Into<String>) -> Self {
        Error::InvalidMemo(s.into())
    }
    pub(crate) fn addr(s: impl Into<String>) -> Self {
        Error::InvalidAddress(s.into())
    }
    pub(crate) fn memoless(s: impl Into<String>) -> Self {
        Error::Memoless(s.into())
    }
}
