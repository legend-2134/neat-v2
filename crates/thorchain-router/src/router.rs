//! Hybrid router: THORChain pool vs xmr-ptlc P2P (rfq-engine makers).
//!
//! Prefer THORChain when the XMR pool is Available and unhalted, both chains accept
//! swaps, and `fees.total_bps` (liquidity/slippage + outbound + affiliate — upstream
//! already folds slippage into it) <= `max_slippage_bps`. Otherwise, or when the trade is
//! larger than `max_pool_share_bps` of pool depth, or a verified RFQ quote's net output
//! beats THORChain's by >= `rfq_advantage_bps`, route P2P.

use rfq_engine::{verify_signature, Direction, QuoteRequest, SignedQuote};
use serde::{Deserialize, Serialize};

use crate::client::{select_inbound, ThorClient};
use crate::error::{Error, Result};
use crate::quote::{QuoteSwapParams, SOL_ASSET, XMR_ASSET};
use crate::transport::{Clock, Transport};
use crate::types::{InboundAddress, Pool, QuoteSwapResponse};
use crate::units::{lamports_to_thor_1e8, piconeros_to_thor_1e8, thor_1e8_to_lamports, thor_1e8_to_piconeros};

pub trait ThorQuoteSource {
    fn pools(&self) -> Result<Vec<Pool>>;
    fn inbound_addresses(&self) -> Result<Vec<InboundAddress>>;
    fn quote_swap(&self, p: &QuoteSwapParams) -> Result<QuoteSwapResponse>;
}

impl<T: Transport, C: Clock> ThorQuoteSource for ThorClient<T, C> {
    fn pools(&self) -> Result<Vec<Pool>> {
        ThorClient::pools(self)
    }
    fn inbound_addresses(&self) -> Result<Vec<InboundAddress>> {
        ThorClient::inbound_addresses(self)
    }
    fn quote_swap(&self, p: &QuoteSwapParams) -> Result<QuoteSwapResponse> {
        ThorClient::quote_swap(self, p)
    }
}

/// Best maker quote for a request (already auctioned with `rfq_engine::rank_quotes`).
pub trait RfqQuoteSource {
    fn best_quote(&self, req: &QuoteRequest) -> Result<Option<SignedQuote>>;
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AffiliateConfig {
    pub affiliate: Option<String>,
    pub affiliate_bps: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HybridConfig {
    /// Trade size cap as share of pool depth (default 200 = 2%).
    pub max_pool_share_bps: u32,
    /// RFQ must beat THORChain's net output by at least this much (default 25 bps).
    pub rfq_advantage_bps: u32,
}

impl Default for HybridConfig {
    fn default() -> Self {
        Self { max_pool_share_bps: 200, rfq_advantage_bps: 25 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRequest {
    pub direction: Direction,
    /// Lamports (SolToXmr) or piconero (XmrToSol).
    pub amount_in: u64,
    pub max_slippage_bps: u16,
    pub affiliate: AffiliateConfig,
    /// Receiving address on the output chain (needed for a THORChain memo).
    pub destination: String,
    /// Source-chain refund address (mandatory for THORChain when XMR is involved).
    pub refund_address: String,
    pub streaming_interval: Option<u64>,
    pub streaming_quantity: Option<u64>,
    pub request_id: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Venue {
    Thorchain,
    /// xmr-ptlc peer-to-peer atomic swap.
    P2p,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteReason {
    ThorchainPreferred,
    ThorchainUnreachable { error: String },
    PoolAbsent { asset: String },
    PoolNotAvailable { asset: String, status: String },
    PoolTradingHalted { asset: String },
    ChainUnavailable { chain: String, reason: String },
    ThorchainQuoteFailed { error: String },
    FeesExceedSlippage { total_bps: i64, max_slippage_bps: u16 },
    TradeTooLargeForPool { share_bps: u128, max_bps: u32 },
    RfqBetter { advantage_bps: i128 },
    RfqQuoteInvalid { error: String },
    NoRfqQuote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDecision {
    pub venue: Venue,
    /// All reasons that applied (first is the deciding one).
    pub reasons: Vec<RouteReason>,
    pub thorchain_quote: Option<QuoteSwapResponse>,
    pub rfq_quote: Option<SignedQuote>,
    /// THORChain expected output converted to native units of the output asset.
    pub thorchain_out_native: Option<u64>,
    pub rfq_out_native: Option<u64>,
    /// False when the P2P venue was chosen but no maker quote is in hand yet.
    pub p2p_quote_available: bool,
}

pub struct HybridRouter<'a, Th: ThorQuoteSource, Rf: RfqQuoteSource> {
    pub thor: &'a Th,
    pub rfq: &'a Rf,
    pub config: HybridConfig,
}

fn assets(d: Direction) -> (&'static str, &'static str) {
    match d {
        Direction::SolToXmr => (SOL_ASSET, XMR_ASSET),
        Direction::XmrToSol => (XMR_ASSET, SOL_ASSET),
    }
}

fn to_1e8(d: Direction, native_in: u64) -> u128 {
    match d {
        Direction::SolToXmr => lamports_to_thor_1e8(native_in),
        Direction::XmrToSol => piconeros_to_thor_1e8(native_in),
    }
}

fn out_to_native(d: Direction, out_1e8: u128) -> Result<u64> {
    match d {
        Direction::SolToXmr => thor_1e8_to_piconeros(out_1e8),
        Direction::XmrToSol => thor_1e8_to_lamports(out_1e8),
    }
}

/// Trade size as bps of the XMR pool's depth, measured in RUNE so both directions use the
/// same yardstick: input value in RUNE (via the input asset's pool) / XMR pool RUNE depth.
pub fn pool_share_bps(d: Direction, amount_in_1e8: u128, xmr_pool: &Pool, sol_pool: Option<&Pool>) -> Option<u128> {
    if xmr_pool.balance_rune == 0 || xmr_pool.balance_asset == 0 {
        return None;
    }
    let input_pool = match d {
        Direction::XmrToSol => xmr_pool,
        Direction::SolToXmr => sol_pool?,
    };
    if input_pool.balance_asset == 0 {
        return None;
    }
    let rune_value = amount_in_1e8.checked_mul(input_pool.balance_rune)? / input_pool.balance_asset;
    Some(rune_value.checked_mul(10_000)? / xmr_pool.balance_rune)
}

impl<Th: ThorQuoteSource, Rf: RfqQuoteSource> HybridRouter<'_, Th, Rf> {
    pub fn decide(&self, req: &RouteRequest, now_ms: u64) -> Result<RouteDecision> {
        if req.amount_in == 0 {
            return Err(Error::param("amount_in must be > 0"));
        }
        let (from, to) = assets(req.direction);
        let amount_1e8 = to_1e8(req.direction, req.amount_in);
        let mut blockers: Vec<RouteReason> = Vec::new();

        let pools = match self.thor.pools() {
            Ok(p) => p,
            Err(e) => {
                blockers.push(RouteReason::ThorchainUnreachable { error: e.to_string() });
                Vec::new()
            }
        };
        let find = |a: &str| pools.iter().find(|p| p.asset.eq_ignore_ascii_case(a));
        let xmr_pool = find(XMR_ASSET);
        let sol_pool = find(SOL_ASSET);
        if blockers.is_empty() {
            for (asset, p) in [(XMR_ASSET, xmr_pool), (SOL_ASSET, sol_pool)] {
                let asset = asset.to_string();
                match p {
                    None => blockers.push(RouteReason::PoolAbsent { asset }),
                    Some(p) if p.status != "Available" => blockers.push(RouteReason::PoolNotAvailable { asset, status: p.status.clone() }),
                    Some(p) if p.trading_halted => blockers.push(RouteReason::PoolTradingHalted { asset }),
                    _ => {}
                }
            }
        }
        if blockers.is_empty() {
            match self.thor.inbound_addresses() {
                Ok(inbound) => {
                    for chain in ["SOL", "XMR"] {
                        if let Err(e) = select_inbound(&inbound, chain) {
                            let reason = match e {
                                Error::ChainUnavailable { reason, .. } => reason,
                                other => other.to_string(),
                            };
                            blockers.push(RouteReason::ChainUnavailable { chain: chain.into(), reason });
                        }
                    }
                }
                Err(e) => blockers.push(RouteReason::ThorchainUnreachable { error: e.to_string() }),
            }
        }
        if let (true, Some(xp)) = (blockers.is_empty(), xmr_pool) {
            if let Some(share) = pool_share_bps(req.direction, amount_1e8, xp, sol_pool) {
                if share > u128::from(self.config.max_pool_share_bps) {
                    blockers.push(RouteReason::TradeTooLargeForPool { share_bps: share, max_bps: self.config.max_pool_share_bps });
                }
            }
        }

        let mut thor_quote = None;
        let mut thor_out = None;
        if blockers.is_empty() {
            let (affiliate, affiliate_bps) = match &req.affiliate.affiliate {
                Some(a) => (Some(a.clone()), Some(req.affiliate.affiliate_bps)),
                None => (None, None),
            };
            let params = QuoteSwapParams {
                from_asset: from.into(),
                to_asset: to.into(),
                amount_1e8,
                destination: Some(req.destination.clone()),
                refund_address: Some(req.refund_address.clone()),
                affiliate,
                affiliate_bps,
                streaming_interval: req.streaming_interval,
                streaming_quantity: req.streaming_quantity,
                ..Default::default()
            };
            match self.thor.quote_swap(&params) {
                Ok(q) => {
                    if q.fees.total_bps > i64::from(req.max_slippage_bps) {
                        blockers.push(RouteReason::FeesExceedSlippage { total_bps: q.fees.total_bps, max_slippage_bps: req.max_slippage_bps });
                    }
                    thor_out = out_to_native(req.direction, q.expected_amount_out).ok();
                    thor_quote = Some(q);
                }
                Err(e) => blockers.push(RouteReason::ThorchainQuoteFailed { error: e.to_string() }),
            }
        }

        let rfq_req = QuoteRequest {
            direction: req.direction,
            base_amount: req.amount_in,
            max_slippage_bps: req.max_slippage_bps,
            desired_tier: None,
            request_id: req.request_id,
        };
        let mut rfq_quote = None;
        let mut rfq_note = None;
        match self.rfq.best_quote(&rfq_req) {
            Ok(Some(q)) => match check_rfq(&q, &rfq_req, now_ms) {
                Ok(()) => rfq_quote = Some(q),
                Err(e) => rfq_note = Some(RouteReason::RfqQuoteInvalid { error: e }),
            },
            Ok(None) => rfq_note = Some(RouteReason::NoRfqQuote),
            Err(e) => rfq_note = Some(RouteReason::RfqQuoteInvalid { error: e.to_string() }),
        }
        let rfq_out = rfq_quote.as_ref().map(|q| q.output_amount);

        let mut reasons = blockers;
        let thor_ok = reasons.is_empty();
        if let (Some(r), Some(t)) = (rfq_out, thor_out) {
            // advantage = (rfq - thor) / thor in bps, integer math.
            let adv = (i128::from(r) - i128::from(t)) * 10_000 / i128::from(t.max(1));
            if u128::from(r) * 10_000 >= u128::from(t) * (10_000 + u128::from(self.config.rfq_advantage_bps)) {
                reasons.push(RouteReason::RfqBetter { advantage_bps: adv });
            }
        }
        let venue = if reasons.is_empty() { Venue::Thorchain } else { Venue::P2p };
        if venue == Venue::Thorchain {
            reasons.push(RouteReason::ThorchainPreferred);
        }
        if let Some(n) = rfq_note {
            if venue == Venue::P2p || !thor_ok {
                reasons.push(n);
            }
        }
        Ok(RouteDecision {
            venue,
            reasons,
            p2p_quote_available: rfq_quote.is_some(),
            thorchain_quote: thor_quote,
            rfq_quote,
            thorchain_out_native: thor_out,
            rfq_out_native: rfq_out,
        })
    }
}

/// Cheap router-side checks (signature, request binding, expiry). Full economic checks
/// (`rfq_engine::verify_quote` against a reference mid) belong to the RFQ source.
fn check_rfq(q: &SignedQuote, req: &QuoteRequest, now_ms: u64) -> core::result::Result<(), String> {
    verify_signature(q).map_err(|e| e.to_string())?;
    if q.request_id != req.request_id || q.direction != req.direction || q.input_amount != req.base_amount {
        return Err("quote not bound to this request".into());
    }
    if q.expiry_unix_ms <= now_ms {
        return Err("quote expired".into());
    }
    if q.output_amount == 0 {
        return Err("zero output".into());
    }
    Ok(())
}
