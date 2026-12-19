//! HybridRouter decisions with mocked THORChain + real signed rfq-engine quotes.

mod common;

use std::cell::RefCell;

use common::*;
use ed25519_dalek::SigningKey;
use rfq_engine::{Direction, Maker, MakerConfig, Price, QuoteRequest, SignedQuote};
use thorchain_router::router::pool_share_bps;
use thorchain_router::*;

const NOW_MS: u64 = 1_797_653_000_000;

struct MockThor {
    pools: Result<Vec<Pool>>,
    inbound: Vec<InboundAddress>,
    quote: Result<QuoteSwapResponse>,
    asked: RefCell<Vec<QuoteSwapParams>>,
}

impl ThorQuoteSource for MockThor {
    fn pools(&self) -> Result<Vec<Pool>> {
        self.pools.clone()
    }
    fn inbound_addresses(&self) -> Result<Vec<InboundAddress>> {
        Ok(self.inbound.clone())
    }
    fn quote_swap(&self, p: &QuoteSwapParams) -> Result<QuoteSwapResponse> {
        p.validate(&XmrAddressPolicy::default())?;
        self.asked.borrow_mut().push(p.clone());
        self.quote.clone()
    }
}

struct MockRfq {
    maker: Option<Maker>,
    mid: Price,
    tamper: bool,
}

impl RfqQuoteSource for MockRfq {
    fn best_quote(&self, req: &QuoteRequest) -> Result<Option<SignedQuote>> {
        Ok(self.maker.as_ref().map(|m| {
            let mut q = m.quote(req, &self.mid, NOW_MS).unwrap();
            if self.tamper {
                q.output_amount += 1;
            }
            q
        }))
    }
}

fn maker() -> Maker {
    Maker::new(MakerConfig {
        signing_key: SigningKey::from_bytes(&[7; 32]),
        fast_fill_cap_lamports: 25_000_000_000,
        base_spread_bps: 20,
        fast_fill_premium_bps: 12,
        instant_spread_bps: 20,
        fast_confs: 2,
        standard_confs: 10,
        max_fee_bps: 32,
        quote_ttl_ms: 5_000,
    })
    .unwrap()
}

/// 1 XMR = 2.5 SOL -> 400 piconero per lamport.
fn mid() -> Price {
    Price::new(400, 1).unwrap()
}

// 10 SOL in; at mid that is 4 XMR; maker (20 bps) pays 3.992 XMR.
const AMOUNT_LAMPORTS: u64 = 10_000_000_000;

fn thor(out_xmr_1e8: u128, total_bps: i64) -> MockThor {
    let mut inbound = inbound();
    inbound.push(synthetic_xmr_inbound());
    MockThor {
        pools: Ok(vec![synthetic_xmr_pool(100_000_000_000, 1_000_000_000_000, "Available"), synthetic_sol_pool(1_000_000_000_000, 2_000_000_000_000)]),
        inbound,
        quote: Ok(synthetic_sol_xmr_quote(1_797_653_900, XMR_ADDR, SOL_USER, out_xmr_1e8, total_bps)),
        asked: RefCell::new(vec![]),
    }
}

fn request() -> RouteRequest {
    RouteRequest {
        direction: Direction::SolToXmr,
        amount_in: AMOUNT_LAMPORTS,
        max_slippage_bps: 100,
        affiliate: AffiliateConfig { affiliate: Some("xs".into()), affiliate_bps: 10 },
        destination: XMR_ADDR.into(),
        refund_address: SOL_USER.into(),
        streaming_interval: Some(1),
        streaming_quantity: Some(0),
        request_id: [3; 32],
    }
}

fn decide(t: &MockThor, rfq: &MockRfq, cfg: HybridConfig, r: &RouteRequest) -> RouteDecision {
    HybridRouter { thor: t, rfq, config: cfg }.decide(r, NOW_MS).unwrap()
}

#[test]
fn prefers_thorchain_when_healthy_cheap_and_competitive() {
    // THORChain 3.99 XMR vs maker 3.992 XMR: maker only ~5 bps better (< 25).
    let t = thor(399_000_000, 60);
    let rfq = MockRfq { maker: Some(maker()), mid: mid(), tamper: false };
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.venue, Venue::Thorchain);
    assert_eq!(d.reasons, vec![RouteReason::ThorchainPreferred]);
    assert_eq!(d.thorchain_out_native, Some(3_990_000_000_000));
    assert_eq!(d.rfq_out_native, Some(3_992_000_000_000));
    assert!(d.thorchain_quote.is_some() && d.rfq_quote.is_some());
    let asked = &t.asked.borrow()[0];
    assert_eq!(asked.amount_1e8, 1_000_000_000);
    assert_eq!(asked.refund_address.as_deref(), Some(SOL_USER));
    assert_eq!((asked.affiliate.as_deref(), asked.affiliate_bps), (Some("xs"), Some(10)));
}

#[test]
fn rfq_better_by_25_bps_routes_p2p() {
    // Threshold exactly: thor_out * 1.0025 == rfq_out.
    // rfq = 3_992_000_000_000 pico; thor such that rfq*10000 >= thor*10025.
    let t = thor(398_200_000, 60); // 3.982 XMR -> advantage 25.1 bps
    let rfq = MockRfq { maker: Some(maker()), mid: mid(), tamper: false };
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.venue, Venue::P2p);
    assert!(matches!(d.reasons[0], RouteReason::RfqBetter { advantage_bps: 25 }));
    assert!(d.p2p_quote_available);
    // Just under the threshold keeps THORChain.
    let t = thor(398_300_000, 60); // advantage ~22.6 bps
    assert_eq!(decide(&t, &rfq, HybridConfig::default(), &request()).venue, Venue::Thorchain);
    // Configurable threshold.
    let cfg = HybridConfig { rfq_advantage_bps: 20, ..Default::default() };
    assert_eq!(decide(&t, &rfq, cfg, &request()).venue, Venue::P2p);
}

#[test]
fn fees_over_slippage_route_p2p() {
    let t = thor(399_000_000, 101);
    let rfq = MockRfq { maker: None, mid: mid(), tamper: false };
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.venue, Venue::P2p);
    assert_eq!(d.reasons[0], RouteReason::FeesExceedSlippage { total_bps: 101, max_slippage_bps: 100 });
    assert!(d.reasons.contains(&RouteReason::NoRfqQuote));
    assert!(!d.p2p_quote_available);
    assert_eq!(decide(&thor(399_000_000, 100), &rfq, HybridConfig::default(), &request()).venue, Venue::Thorchain);
}

#[test]
fn pool_absent_not_available_or_halted_route_p2p_without_quoting() {
    let rfq = MockRfq { maker: Some(maker()), mid: mid(), tamper: false };
    // Real mainnet pools: no XMR.XMR.
    let mut t = thor(399_000_000, 60);
    t.pools = Ok(pools());
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.venue, Venue::P2p);
    assert_eq!(d.reasons[0], RouteReason::PoolAbsent { asset: "XMR.XMR".into() });
    assert!(t.asked.borrow().is_empty(), "no THORChain quote when the pool is absent");
    assert!(d.thorchain_quote.is_none());

    for status in ["Staged", "Suspended"] {
        let mut t = thor(399_000_000, 60);
        t.pools = Ok(vec![synthetic_xmr_pool(1, 1, status), synthetic_sol_pool(1, 1)]);
        let d = decide(&t, &rfq, HybridConfig::default(), &request());
        assert_eq!(d.reasons[0], RouteReason::PoolNotAvailable { asset: "XMR.XMR".into(), status: status.into() });
    }
    let mut t = thor(399_000_000, 60);
    let mut xp = synthetic_xmr_pool(100_000_000_000, 1_000_000_000_000, "Available");
    xp.trading_halted = true;
    t.pools = Ok(vec![xp, synthetic_sol_pool(1_000_000_000_000, 2_000_000_000_000)]);
    assert_eq!(decide(&t, &rfq, HybridConfig::default(), &request()).reasons[0], RouteReason::PoolTradingHalted { asset: "XMR.XMR".into() });

    // THORNode unreachable.
    let mut t = thor(399_000_000, 60);
    t.pools = Err(Error::AllEndpointsFailed("down".into()));
    assert!(matches!(decide(&t, &rfq, HybridConfig::default(), &request()).reasons[0], RouteReason::ThorchainUnreachable { .. }));
}

#[test]
fn halted_or_missing_chain_routes_p2p() {
    let rfq = MockRfq { maker: Some(maker()), mid: mid(), tamper: false };
    let mut t = thor(399_000_000, 60);
    t.inbound = inbound(); // no XMR inbound, like mainnet today
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.venue, Venue::P2p);
    assert!(matches!(&d.reasons[0], RouteReason::ChainUnavailable { chain, .. } if chain == "XMR"));
    let mut t = thor(399_000_000, 60);
    t.inbound.iter_mut().find(|i| i.chain == "SOL").unwrap().global_trading_paused = true;
    assert!(matches!(&decide(&t, &rfq, HybridConfig::default(), &request()).reasons[0], RouteReason::ChainUnavailable { chain, reason } if chain == "SOL" && reason.contains("global_trading_paused")));
}

#[test]
fn trade_too_large_for_pool_routes_p2p() {
    let rfq = MockRfq { maker: None, mid: mid(), tamper: false };
    // 10 SOL = 20 RUNE-units (1e8) of value * 1e8; XMR pool RUNE depth 1e12 -> 20 bps.
    let xp = synthetic_xmr_pool(100_000_000_000, 1_000_000_000_000, "Available");
    let sp = synthetic_sol_pool(1_000_000_000_000, 2_000_000_000_000);
    assert_eq!(pool_share_bps(Direction::SolToXmr, 1_000_000_000, &xp, Some(&sp)), Some(20));
    let mut t = thor(399_000_000, 60);
    t.pools = Ok(vec![synthetic_xmr_pool(100_000_000_000, 50_000_000_000, "Available"), sp.clone()]);
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.reasons[0], RouteReason::TradeTooLargeForPool { share_bps: 400, max_bps: 200 });
    // Exactly at the cap is allowed.
    t.pools = Ok(vec![synthetic_xmr_pool(100_000_000_000, 100_000_000_000, "Available"), sp]);
    assert_eq!(decide(&t, &rfq, HybridConfig::default(), &request()).venue, Venue::Thorchain);
    // XmrToSol measures the XMR input against the XMR pool itself: 30 XMR of 1000 = 300 bps.
    assert_eq!(pool_share_bps(Direction::XmrToSol, 3_000_000_000, &synthetic_xmr_pool(100_000_000_000, 1_000_000_000_000, "Available"), None), Some(300));
}

#[test]
fn invalid_rfq_quote_is_ignored() {
    let t = thor(398_000_000, 60);
    let rfq = MockRfq { maker: Some(maker()), mid: mid(), tamper: true };
    let d = decide(&t, &rfq, HybridConfig::default(), &request());
    assert_eq!(d.venue, Venue::Thorchain, "tampered (bad signature) quote can't win");
    assert!(d.rfq_quote.is_none());
    // Expired quote.
    let d = HybridRouter { thor: &t, rfq: &MockRfq { maker: Some(maker()), mid: mid(), tamper: false }, config: HybridConfig::default() }
        .decide(&request(), NOW_MS + 5_000)
        .unwrap();
    assert!(d.rfq_quote.is_none());
}

#[test]
fn xmr_to_sol_direction_and_thor_quote_failure() {
    let mut t = thor(0, 60);
    t.quote = Ok(synthetic_xmr_sol_quote(1_797_653_900, SOL_USER, XMR_ADDR, 249_000_000, 40)); // 2.49 SOL
    let req = RouteRequest {
        direction: Direction::XmrToSol,
        amount_in: 1_000_000_000_000, // 1 XMR
        destination: SOL_USER.into(),
        refund_address: XMR_ADDR.into(),
        ..request()
    };
    let rfq = MockRfq { maker: Some(maker()), mid: mid(), tamper: false };
    let d = decide(&t, &rfq, HybridConfig::default(), &req);
    assert_eq!(d.thorchain_out_native, Some(2_490_000_000));
    // Maker WhaleStandard/FastTrack pays 2.5 SOL less 20-32 bps (~2.492): < 25 bps better.
    assert_eq!(d.venue, Venue::Thorchain);
    assert_eq!(t.asked.borrow()[0].from_asset, "XMR.XMR");
    assert_eq!(t.asked.borrow()[0].amount_1e8, 100_000_000);

    t.quote = Err(Error::Http { status: 400, url: "q".into(), message: "pool does not exist".into() });
    let d = decide(&t, &rfq, HybridConfig::default(), &req);
    assert_eq!(d.venue, Venue::P2p);
    assert!(matches!(&d.reasons[0], RouteReason::ThorchainQuoteFailed { error } if error.contains("pool does not exist")));
}
