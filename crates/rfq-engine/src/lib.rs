//! Permissionless maker RFQ engine for the zero-custody Monero <-> Solana PTLC swap.
//!
//! Makers answer a [`QuoteRequest`] with an Ed25519-signed [`SignedQuote`]. The router
//! verifies quotes ([`verify_quote`]), ranks them deterministically ([`rank_quotes`]) and,
//! for Split & Sweep routes, picks pairwise-distinct makers ([`select_disjoint`]).
//!
//! All pricing is exact integer / basis-point math with `u128` intermediates and
//! floor rounding in the maker's favour. No floats anywhere.

mod auction;
mod error;
mod fees;
mod maker;
mod price;
mod timelock;
mod types;
mod verify;

pub use auction::{rank_cmp, rank_quotes, select_disjoint, RankedQuote, Selection};
pub use error::{Error, Result};
pub use fees::{all_in_bps, BPS_DENOM, DEFAULT_ROUTER_FEE_BPS, MAX_ALL_IN_BPS, MAX_ROUTER_FEE_BPS};
pub use maker::{Maker, MakerConfig};
pub use price::Price;
pub use timelock::{
    min_slots_for_confs, TimelockPlan, ALICE_REVEAL_GUARD_SLOTS, BOB_REFUND_GUARD_SLOTS,
    DEFAULT_CONF_MARGIN_SLOTS, MIN_CANCEL_WINDOW_SLOTS, MIN_PUNISH_GAP_SLOTS, SLOTS_PER_XMR_CONF,
};
pub use types::{
    Direction, QuoteRequest, SignedQuote, Tier, FAST_CONFS_MAX, FAST_CONFS_MIN, INSTANT_MAKER_CONFS,
    QUOTE_DOMAIN_TAG, QUOTE_ID_DOMAIN_TAG, QUOTE_WIRE_LEN, REQUEST_CANONICAL_LEN, WHALE_CONFS,
};
pub use verify::{verify_quote, verify_quote_with_router_fee, verify_signature};

#[cfg(test)]
mod tests;
