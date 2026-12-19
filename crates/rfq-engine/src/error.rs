use core::fmt;

/// Every way an RFQ operation can fail. Kept flat so a simulator can match on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Checked arithmetic overflowed or divided by zero.
    Arithmetic,
    /// A price had a zero numerator or denominator.
    InvalidPrice,
    /// Maker configuration violates protocol bounds.
    InvalidConfig(&'static str),
    /// The request itself is unusable (zero amount, slippage > 100%, ...).
    InvalidRequest(&'static str),
    /// The requested tier is not offered for this direction.
    TierNotAllowed { direction: crate::Direction, tier: crate::Tier },
    /// FastTrack was explicitly requested for a notional above the maker's fast-fill cap.
    FastFillCapExceeded,
    /// Fee (maker, or maker + router) exceeds the protocol all-in ceiling.
    FeeAboveCap { fee_bps: u32, cap_bps: u16 },
    /// Router fee outside the allowed band.
    RouterFeeTooHigh(u16),
    /// Pricing rounded the output down to zero.
    ZeroOutput,
    /// Malformed maker public key (not a valid curve point).
    BadPublicKey,
    /// Ed25519 strict verification failed.
    BadSignature,
    /// `quote.request_id` does not match the request.
    RequestIdMismatch,
    /// `quote.direction` does not match the request.
    DirectionMismatch,
    /// `quote.input_amount` does not match `request.base_amount`.
    AmountMismatch,
    /// `now_ms >= expiry_unix_ms`.
    Expired,
    /// Tier, direction and confirmation count are mutually inconsistent.
    TierInconsistent(&'static str),
    /// Effective rate is worse than the taker's slippage bound vs reference mid.
    SlippageExceeded,
    /// Wire bytes could not be decoded.
    Decode(&'static str),
    /// No set of pairwise-distinct makers can fill every leg.
    NoDisjointSelection,
    /// Timelock plan violates ordering or minimum gaps.
    Timelock(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Arithmetic => write!(f, "arithmetic overflow"),
            Error::InvalidPrice => write!(f, "price numerator and denominator must be non-zero"),
            Error::InvalidConfig(m) => write!(f, "invalid maker config: {m}"),
            Error::InvalidRequest(m) => write!(f, "invalid request: {m}"),
            Error::TierNotAllowed { direction, tier } => {
                write!(f, "tier {tier:?} not allowed for {direction:?}")
            }
            Error::FastFillCapExceeded => write!(f, "FastTrack requested above fast-fill cap"),
            Error::FeeAboveCap { fee_bps, cap_bps } => {
                write!(f, "fee {fee_bps} bps exceeds cap {cap_bps} bps")
            }
            Error::RouterFeeTooHigh(b) => write!(f, "router fee {b} bps too high"),
            Error::ZeroOutput => write!(f, "output rounds to zero"),
            Error::BadPublicKey => write!(f, "malformed maker public key"),
            Error::BadSignature => write!(f, "signature verification failed"),
            Error::RequestIdMismatch => write!(f, "request id mismatch"),
            Error::DirectionMismatch => write!(f, "direction mismatch"),
            Error::AmountMismatch => write!(f, "input amount mismatch"),
            Error::Expired => write!(f, "quote expired"),
            Error::TierInconsistent(m) => write!(f, "tier inconsistent: {m}"),
            Error::SlippageExceeded => write!(f, "slippage bound exceeded"),
            Error::Decode(m) => write!(f, "decode error: {m}"),
            Error::NoDisjointSelection => write!(f, "no disjoint maker selection possible"),
            Error::Timelock(m) => write!(f, "timelock plan invalid: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;
