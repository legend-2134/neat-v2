//! Mocked-THORNode tests over real mainnet fixtures.

mod common;

use common::*;
use thorchain_router::client::{paths, MAINNET_LIQUIFY, MAINNET_NINEREALMS};
use thorchain_router::transport::mock::{ManualClock, MockTransport};
use thorchain_router::{ClientConfig, Error, HttpResponse, PoolStatus, QuoteSwapParams, ThorClient};

#[test]
fn parses_real_pools_and_reports_no_xmr_pool() {
    let c = client(MockTransport::new().route_json("/thorchain/pools", POOLS));
    let pools = c.pools().unwrap();
    assert_eq!(pools.len(), 3);
    let sol = pools.iter().find(|p| p.asset == "SOL.SOL").unwrap();
    assert_eq!(sol.status_kind(), PoolStatus::Available);
    assert!(sol.is_tradable());
    assert!(sol.balance_asset > 0 && sol.balance_rune > 0);
    assert_eq!(sol.short_code.as_deref(), Some("o"));
    assert!(c.find_pool("XMR.XMR").unwrap().is_none());
    // Round-trips with u128 fields serialised as strings.
    let v = serde_json::to_value(sol).unwrap();
    assert!(v["balance_asset"].is_string());
    assert!(v["LP_units"].is_string());
}

#[test]
fn fresh_inbound_always_refetches_and_enforces_halts() {
    let c = client(MockTransport::new().route_json("/thorchain/inbound_addresses", INBOUND));
    let sol = c.fresh_inbound("SOL").unwrap();
    assert_eq!(sol.address.as_deref(), Some(SOL_VAULT));
    assert_eq!(sol.dust_threshold, Some(100_000));
    assert!(!sol.new_swaps_paused, "absent on mainnet v3.22 -> default false");
    let _ = c.fresh_inbound("sol").unwrap();
    assert_eq!(c.transport().count("/thorchain/inbound_addresses"), 2, "no caching");
    match c.fresh_inbound("ETH") {
        Err(Error::ChainUnavailable { chain, reason }) => {
            assert_eq!(chain, "ETH");
            assert!(reason.contains("halted") && reason.contains("chain_trading_paused"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(c.fresh_inbound("XMR"), Err(Error::ChainNotFound("XMR".into())));
}

#[test]
fn new_swaps_paused_and_missing_address_block_swaps() {
    let mut list = inbound();
    let sol = list.iter_mut().find(|i| i.chain == "SOL").unwrap();
    sol.new_swaps_paused = true;
    let c = client(MockTransport::new().route_json("/thorchain/inbound_addresses", &serde_json::to_string(&list).unwrap()));
    assert!(matches!(c.fresh_inbound("SOL"), Err(Error::ChainUnavailable { .. })));
    let mut list = inbound();
    list.iter_mut().find(|i| i.chain == "SOL").unwrap().address = None;
    let c = client(MockTransport::new().route_json("/thorchain/inbound_addresses", &serde_json::to_string(&list).unwrap()));
    assert!(matches!(c.fresh_inbound("SOL"), Err(Error::ChainUnavailable { .. })));
    // LP pause alone does not block swaps.
    let mut list = inbound();
    list.iter_mut().find(|i| i.chain == "SOL").unwrap().chain_lp_actions_paused = true;
    let c = client(MockTransport::new().route_json("/thorchain/inbound_addresses", &serde_json::to_string(&list).unwrap()));
    assert!(c.fresh_inbound("SOL").is_ok());
}

#[test]
fn parses_real_quote_exactly() {
    let c = client(MockTransport::new().route_json("/thorchain/quote/swap", QUOTE_SOL_BTC));
    let p = QuoteSwapParams {
        from_asset: "SOL.SOL".into(),
        to_asset: "BTC.BTC".into(),
        amount_1e8: 100_000_000,
        destination: Some("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh".into()),
        streaming_interval: Some(1),
        streaming_quantity: Some(0),
        ..Default::default()
    };
    let q = c.quote_swap(&p).unwrap();
    assert_eq!(q.inbound_address.as_deref(), Some(SOL_VAULT));
    assert_eq!(q.expected_amount_out, 126_122);
    assert_eq!(q.fees.asset, "BTC.BTC");
    assert_eq!((q.fees.affiliate, q.fees.outbound, q.fees.liquidity, q.fees.total), (Some(0), Some(973), 254, 1_227));
    assert_eq!((q.fees.slippage_bps, q.fees.total_bps), (19, 95));
    assert_eq!(q.expiry, 1_797_654_630);
    assert_eq!(q.dust_threshold, Some(100_000));
    assert_eq!(q.recommended_min_amount_in, Some(4_646_085));
    assert_eq!(q.recommended_gas_rate.as_deref(), Some("7500"));
    assert_eq!(q.gas_rate_units.as_deref(), Some("lamport"));
    assert_eq!(q.memo.as_deref(), Some("=:b:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh:0/1/0"));
    assert_eq!(q.outbound_delay_seconds, 0);
    assert_eq!(q.max_streaming_quantity, Some(1));
    assert_eq!(q.total_swap_seconds, None, "omitted upstream when zero");
    assert!(q.warning.starts_with("Do not cache"));
    let req = &c.transport().requests()[0];
    assert_eq!(
        req.url,
        format!("{BASE}/thorchain/quote/swap?from_asset=SOL.SOL&to_asset=BTC.BTC&amount=100000000&destination=bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh&streaming_interval=1&streaming_quantity=0")
    );
    thorchain_router::check_quote_response(&p, &q, 1_797_653_000, 60).unwrap();
    assert!(matches!(thorchain_router::check_quote_response(&p, &q, 1_797_654_600, 60), Err(Error::QuoteExpired { .. })));
}

#[test]
fn real_xmr_quote_error_surfaces_thornode_message_without_fallback() {
    let t = MockTransport::new().route("/thorchain/quote/swap", HttpResponse::status(400, QUOTE_SOL_XMR_ERR));
    let c = ThorClient::new(
        ClientConfig::mainnet().with_base_urls(vec!["https://a.test".into(), "https://b.test".into()]),
        t,
        ManualClock::at_ms(0),
    );
    let p = QuoteSwapParams {
        from_asset: "SOL.SOL".into(),
        to_asset: "XMR.XMR".into(),
        amount_1e8: 100_000_000,
        destination: Some(XMR_ADDR.into()),
        refund_address: Some(SOL_USER.into()),
        ..Default::default()
    };
    match c.quote_swap(&p) {
        Err(Error::Http { status: 400, message, .. }) => assert!(message.contains("pool does not exist")),
        other => panic!("{other:?}"),
    }
    assert_eq!(c.transport().requests().len(), 1, "4xx must not fall back");
}

#[test]
fn quote_validation_happens_before_any_request() {
    let c = client(MockTransport::new().route_json("/thorchain/quote/swap", QUOTE_SOL_BTC));
    let p = QuoteSwapParams { from_asset: "XMR.XMR".into(), to_asset: "SOL.SOL".into(), amount_1e8: 1_000_000, destination: Some(SOL_USER.into()), ..Default::default() };
    assert!(matches!(c.quote_swap(&p), Err(Error::InvalidParam(_))));
    let p = QuoteSwapParams { affiliate: Some("t".into()), affiliate_bps: Some(1_001), refund_address: Some(XMR_ADDR.into()), ..p };
    assert!(matches!(c.quote_swap(&p), Err(Error::InvalidParam(_))));
    assert!(c.transport().requests().is_empty());
}

#[test]
fn quote_rate_limit_one_per_second() {
    let c = client(MockTransport::new().route_json("/thorchain/quote/swap", QUOTE_SOL_BTC));
    let p = QuoteSwapParams { from_asset: "SOL.SOL".into(), to_asset: "BTC.BTC".into(), amount_1e8: 1, ..Default::default() };
    for _ in 0..3 {
        c.quote_swap(&p).unwrap();
    }
    assert_eq!(*c.clock().sleeps.lock().unwrap(), vec![1_000, 1_000]);
    c.clock().advance(5_000);
    c.quote_swap(&p).unwrap();
    assert_eq!(c.clock().total_slept(), 2_000);
    // Other endpoints are not rate limited.
    c.transport().add_route("/thorchain/pools", HttpResponse::ok(POOLS));
    c.pools().unwrap();
    c.pools().unwrap();
    assert_eq!(c.clock().total_slept(), 2_000);
}

#[test]
fn falls_back_on_transport_error_5xx_and_429() {
    let t = MockTransport::new()
        .route_err(MAINNET_NINEREALMS, "dns error: Could not resolve host: thornode.ninerealms.com")
        .route_json(&format!("{MAINNET_LIQUIFY}/thorchain/inbound_addresses"), INBOUND);
    let c = ThorClient::new(ClientConfig::mainnet(), t, ManualClock::at_ms(0));
    assert_eq!(c.fresh_inbound("SOL").unwrap().address.as_deref(), Some(SOL_VAULT));
    let urls: Vec<String> = c.transport().requests().into_iter().map(|r| r.url).collect();
    assert_eq!(urls, vec![
        format!("{MAINNET_NINEREALMS}/thorchain/inbound_addresses"),
        format!("{MAINNET_LIQUIFY}/thorchain/inbound_addresses"),
    ]);

    for status in [500u16, 502, 503, 429] {
        let t = MockTransport::new()
            .route("https://a.test", HttpResponse::status(status, "upstream down"))
            .route_json("https://b.test/thorchain/pools", POOLS);
        let c = ThorClient::new(ClientConfig::mainnet().with_base_urls(vec!["https://a.test".into(), "https://b.test".into()]), t, ManualClock::at_ms(0));
        assert_eq!(c.pools().unwrap().len(), 3, "status {status}");
    }

    let t = MockTransport::new().route_err("https://", "connection refused");
    let c = ThorClient::new(ClientConfig::mainnet().with_base_urls(vec!["https://a.test".into(), "https://b.test".into()]), t, ManualClock::at_ms(0));
    match c.pools() {
        Err(Error::AllEndpointsFailed(m)) => assert!(m.contains("a.test") && m.contains("b.test")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn reference_memo_endpoints_parse_real_data() {
    let c = client(
        MockTransport::new()
            .route_json("/thorchain/memo/check/SOL.SOL/100012345", MEMO_CHECK)
            .route_json("/thorchain/memo/SOL.SOL/00001", MEMO_REF)
            .route_json("/thorchain/memo/EED3C31AC1939B117B7E2F116B8F4051AD262E77BE5199D9E77F8AF55560066D", MEMO_REF),
    );
    let chk = c.reference_memo_check("SOL.SOL", 100_012_345).unwrap();
    assert_eq!(chk.reference, "12345");
    assert!(chk.available && chk.can_register);
    assert_eq!((chk.expires_at, chk.usage_count, chk.max_use), (0, 0, 1));
    assert_eq!(chk.memo, "");
    let r = c.reference_memo("SOL.SOL", "00001").unwrap();
    assert_eq!(r.reference, "00001");
    assert_eq!(r.height, 25_094_136);
    assert_eq!(r.memo, "=:ETH.ETH:0xa4865fb7ab578168acdb99f9e047caa684edcc96::is:50");
    assert_eq!(r.registered_by, "thor1jwm2a2z9prnv6j9c7ummgm222vuz8jfwj6qxrf");
    assert!(r.used_by_txs.is_empty());
    let h = c.reference_memo_by_hash(&r.registration_hash).unwrap();
    assert_eq!(h, r);
    // Codec agrees with the live node on the reference extracted from the amount.
    let codec = thorchain_router::ReferenceCodec::new(99_999).unwrap();
    assert_eq!(codec.extract_reference(100_012_345).unwrap(), chk.reference);
}

#[test]
fn memoless_config_uses_mimir_then_constants() {
    let mimir: serde_json::Value = serde_json::from_str(MIMIR).unwrap();
    let halt = mimir["HALTMEMOLESS"].to_string();
    let c = client(
        MockTransport::new()
            .route_json("/thorchain/constants", CONSTANTS)
            .route_json("/thorchain/mimir/key/", "-1")
            .route_json("/thorchain/mimir/key/HaltMemoless", &halt)
            .route_json("/thorchain/lastblock", LASTBLOCK),
    );
    let cfg = c.memoless_config().unwrap();
    assert_eq!((cfg.ttl_blocks, cfg.ref_count, cfg.max_use, cfg.halted), (3_600, 99_999, 1, false));
    c.transport().add_route("/thorchain/mimir/key/MemolessTxnTTL", HttpResponse::ok("0"));
    c.transport().add_route("/thorchain/mimir/key/HaltMemoless", HttpResponse::ok("29159000"));
    let cfg = c.memoless_config().unwrap();
    assert_eq!(cfg.ttl_blocks, 0, "mimir 0 overrides (disables)");
    assert!(cfg.halted);
    assert_eq!(c.thorchain_height().unwrap(), 29_159_035);
}

#[test]
fn path_builders() {
    assert_eq!(paths::pool("XMR.XMR"), "/thorchain/pool/XMR.XMR");
    assert_eq!(paths::reference_memo_check("XMR.XMR", 149_904_242), "/thorchain/memo/check/XMR.XMR/149904242");
    assert_eq!(paths::reference_memo("XMR.XMR", "04242"), "/thorchain/memo/XMR.XMR/04242");
    assert_eq!(paths::mimir_key("HaltMemoless"), "/thorchain/mimir/key/HaltMemoless");
}
