//! Read-only live probes (GET only). Ignored by default so offline CI never flakes:
//! `cargo test -p thorchain-router --test live_probe -- --ignored --nocapture`
#![cfg(feature = "native-http")]

use thorchain_router::native::{mainnet_client, stagenet_client, SystemClock, UreqTransport};
use thorchain_router::{ClientConfig, Error, QuoteSwapParams, ThorClient};

fn report(name: &str, c: &ThorClient<UreqTransport, SystemClock>) -> Result<(), Error> {
    let pools = c.pools()?;
    let inbound = c.inbound_addresses()?;
    for asset in ["XMR.XMR", "SOL.SOL"] {
        match pools.iter().find(|p| p.asset == asset) {
            Some(p) => eprintln!("[{name}] pool {asset}: status={} halted={} depth_asset={} depth_rune={}", p.status, p.trading_halted, p.balance_asset, p.balance_rune),
            None => eprintln!("[{name}] pool {asset}: ABSENT"),
        }
    }
    for chain in ["XMR", "SOL"] {
        match inbound.iter().find(|i| i.chain == chain) {
            Some(i) => eprintln!(
                "[{name}] inbound {chain}: address={:?} halted={} global_paused={} chain_paused={} dust={:?}",
                i.address, i.halted, i.global_trading_paused, i.chain_trading_paused, i.dust_threshold
            ),
            None => eprintln!("[{name}] inbound {chain}: ABSENT"),
        }
    }
    let cfg = c.memoless_config()?;
    eprintln!("[{name}] memoless: {cfg:?}");
    Ok(())
}

#[test]
#[ignore = "network"]
fn live_mainnet_probe() {
    let c = mainnet_client();
    report("mainnet", &c).expect("mainnet probe (falls back to liquify)");
    let sol = c.fresh_inbound("SOL").expect("SOL inbound");
    assert!(sol.address.is_some());
    // Quote for SOL -> XMR documents the live state (errors while there is no XMR pool).
    let q = c.quote_swap(&QuoteSwapParams {
        from_asset: "SOL.SOL".into(),
        to_asset: "XMR.XMR".into(),
        amount_1e8: 100_000_000,
        destination: Some("44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A".into()),
        refund_address: Some("9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM".into()),
        ..Default::default()
    });
    eprintln!("[mainnet] SOL->XMR quote: {q:?}");
}

#[test]
#[ignore = "network"]
fn live_stagenet_probe() {
    let c = stagenet_client();
    match report("stagenet", &c) {
        Ok(()) => {}
        Err(Error::AllEndpointsFailed(e)) => eprintln!("[stagenet] unreachable: {e}"),
        Err(e) => panic!("stagenet probe decode failure: {e}"),
    }
}

#[test]
#[ignore = "network"]
fn live_liquify_direct() {
    let c = ThorClient::new(
        ClientConfig::mainnet().with_base_urls(vec![thorchain_router::client::MAINNET_LIQUIFY.into()]),
        UreqTransport::default(),
        SystemClock,
    );
    assert!(!c.pools().unwrap().is_empty());
    assert!(c.thorchain_height().unwrap() > 0);
}
