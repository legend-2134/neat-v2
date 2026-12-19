#![allow(dead_code)]
//! Shared helpers. Files under fixtures/ are REAL mainnet responses (see SOURCES.md);
//! anything built by the `synthetic_*` helpers below is test-constructed (mainnet has no
//! XMR pool / inbound today) and labelled as such.

use thorchain_router::transport::mock::{ManualClock, MockTransport};
use thorchain_router::{ClientConfig, InboundAddress, Pool, QuoteSwapResponse, ThorClient};

pub const POOLS: &str = include_str!("../fixtures/mainnet_pools.json");
pub const INBOUND: &str = include_str!("../fixtures/mainnet_inbound_addresses.json");
pub const QUOTE_SOL_BTC: &str = include_str!("../fixtures/mainnet_quote_sol_btc.json");
pub const QUOTE_SOL_XMR_ERR: &str = include_str!("../fixtures/mainnet_quote_sol_xmr_error.json");
pub const MEMO_CHECK: &str = include_str!("../fixtures/mainnet_memo_check.json");
pub const MEMO_REF: &str = include_str!("../fixtures/mainnet_memo_reference.json");
pub const CONSTANTS: &str = include_str!("../fixtures/mainnet_constants_memoless.json");
pub const LASTBLOCK: &str = include_str!("../fixtures/mainnet_lastblock.json");
pub const MIMIR: &str = include_str!("../fixtures/mainnet_mimir_subset.json");

pub const SOL_VAULT: &str = "DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA";
pub const SOL_USER: &str = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";
pub const XMR_ADDR: &str =
    "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
/// Test-only XMR vault (a valid mainnet-format address; NOT a real THORChain vault).
pub const XMR_VAULT_SYNTH: &str = XMR_ADDR;
pub const BLOCKHASH: &str = "EkSnNWid2cvwEVnVx9aBqawnmiCNiDgp3gUdkDPTKN1N";
pub const BASE: &str = "https://node.test";

pub fn client(t: MockTransport) -> ThorClient<MockTransport, ManualClock> {
    ThorClient::new(ClientConfig::mainnet().with_base_urls(vec![BASE.into()]), t, ManualClock::at_ms(1_797_653_000_000))
}

pub fn pools() -> Vec<Pool> {
    serde_json::from_str(POOLS).unwrap()
}

pub fn inbound() -> Vec<InboundAddress> {
    serde_json::from_str(INBOUND).unwrap()
}

pub fn sol_inbound() -> InboundAddress {
    inbound().into_iter().find(|i| i.chain == "SOL").unwrap()
}

/// Synthetic XMR pool: the real SOL.SOL pool record with asset/depths replaced.
pub fn synthetic_xmr_pool(balance_asset: u128, balance_rune: u128, status: &str) -> Pool {
    let mut p = pools().into_iter().find(|p| p.asset == "SOL.SOL").unwrap();
    p.asset = "XMR.XMR".into();
    p.short_code = Some("m".into());
    p.status = status.into();
    p.balance_asset = balance_asset;
    p.balance_rune = balance_rune;
    p.trading_halted = false;
    p
}

pub fn synthetic_sol_pool(balance_asset: u128, balance_rune: u128) -> Pool {
    let mut p = pools().into_iter().find(|p| p.asset == "SOL.SOL").unwrap();
    p.balance_asset = balance_asset;
    p.balance_rune = balance_rune;
    p
}

/// Synthetic XMR inbound: the real SOL record with chain/address/dust replaced.
pub fn synthetic_xmr_inbound() -> InboundAddress {
    let mut i = sol_inbound();
    i.chain = "XMR".into();
    i.address = Some(XMR_VAULT_SYNTH.into());
    i.dust_threshold = Some(10_000);
    i.gas_rate_units = Some("piconero".into());
    i
}

pub fn inbound_with_xmr_json() -> String {
    let mut v = inbound();
    v.push(synthetic_xmr_inbound());
    serde_json::to_string(&v).unwrap()
}

/// Synthetic SOL -> XMR quote derived from the real SOL -> BTC quote shape.
pub fn synthetic_sol_xmr_quote(expiry: i64, dest: &str, refund: &str, out_1e8: u128, total_bps: i64) -> QuoteSwapResponse {
    let mut q: QuoteSwapResponse = serde_json::from_str(QUOTE_SOL_BTC).unwrap();
    q.memo = Some(format!("=:m:{dest}/{refund}:0/1/0"));
    q.expiry = expiry;
    q.fees.asset = "XMR.XMR".into();
    q.fees.total_bps = total_bps;
    q.expected_amount_out = out_1e8;
    q
}

pub fn synthetic_xmr_sol_quote(expiry: i64, dest: &str, refund: &str, out_1e8: u128, total_bps: i64) -> QuoteSwapResponse {
    let mut q: QuoteSwapResponse = serde_json::from_str(QUOTE_SOL_BTC).unwrap();
    q.inbound_address = Some(XMR_VAULT_SYNTH.into());
    q.memo = Some(format!("=:o:{dest}/{refund}:0/1/0"));
    q.expiry = expiry;
    q.fees.asset = "SOL.SOL".into();
    q.fees.total_bps = total_bps;
    q.expected_amount_out = out_1e8;
    q.dust_threshold = Some(10_000);
    q
}
