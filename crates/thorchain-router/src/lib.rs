//! THORChain routing for the XMR <-> SOL swap stack.
//!
//! * [`client`]: THORNode REST client (`Transport` + `Clock` traits, base-URL fallback,
//!   1 req/s limiter on `/thorchain/quote/swap`), pure path builders and JSON parsers.
//! * [`solana`]: unsigned SOL.SOL -> XMR.XMR inbound (System transfer + SPL Memo),
//!   own legacy-message serializer.
//! * [`memoless`]: XMR.XMR -> SOL.SOL via registered reference memos and
//!   amount-encoded references.
//! * [`router`]: THORChain vs xmr-ptlc P2P decision.
//!
//! Everything except `native` builds for `wasm32-unknown-unknown`
//! (`--no-default-features`). Amounts are integers only: 1e8 THORChain units as `u128`,
//! native lamports / piconero as `u64`. Nothing in this crate broadcasts a transaction.

pub mod address;
pub mod client;
pub mod error;
pub mod memo;
pub mod memoless;
pub mod quote;
pub mod router;
pub mod solana;
pub mod transport;
pub mod types;
pub mod units;

#[cfg(feature = "native-http")]
pub mod native;

pub use address::{validate_xmr_address, XmrAddressPolicy, XmrNetwork, UPSTREAM_XMR_NETWORKS};
pub use client::{select_inbound, ClientConfig, MemolessConfig, ThorClient, ThorNetwork};
pub use error::{Error, Result};
pub use memo::{validate_memo, SwapMemo, MAX_MEMO_SIZE};
pub use memoless::{
    encode_xmr_amount, prepare_xmr_memoless, BroadcastGuard, MemolessPlan, MemolessRegistrar, ReferenceCodec,
    RegistrationReceipt, RegistrationRequest, RelayServiceRegistrar, WhitelabelRegistrar, XmrToSolMemo,
};
pub use quote::{check_quote_response, QuoteSwapParams, SOL_ASSET, XMR_ASSET};
pub use router::{AffiliateConfig, HybridConfig, HybridRouter, RfqQuoteSource, RouteDecision, RouteReason, RouteRequest, ThorQuoteSource, Venue};
pub use solana::{build_sol_inbound_tx, SolInboundRequest, UnsignedSolanaTx};
pub use transport::{Clock, HttpResponse, RateLimiter, Transport};
pub use types::*;
