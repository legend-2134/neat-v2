//! THORChain bindings (pure Rust, JSON in/out). The browser does the `fetch`es;
//! paths, validation, parsing, transaction building, memoless encoding and the
//! routing policy all run here, in the same code the native tests exercise.

use rfq_engine::{Direction, QuoteRequest, SignedQuote};
use serde_json::{json, Value};
use thorchain_router::{
    address::{validate_xmr_address, XmrAddressPolicy},
    build_sol_inbound_tx,
    client::{paths, parse, select_inbound},
    memoless::{decode_xmr_amount, encode_xmr_amount, preflight, BroadcastGuard, PreflightInput, ReferenceCodec, RegistrationRequest, XmrMemolessAmount, XmrToSolMemo},
    units, AffiliateConfig, HybridConfig, HybridRouter, InboundAddress, MemolessConfig, Pool, QuoteSwapParams, QuoteSwapResponse,
    RfqQuoteSource, RouteRequest, SolInboundRequest, ThorQuoteSource, Venue,
};

use crate::core::R;

fn e<E: core::fmt::Display>(x: E) -> String {
    x.to_string()
}

fn u128s(v: &Value, k: &str) -> R<u128> {
    match &v[k] {
        Value::String(s) => s.parse().map_err(|_| format!("{k}: not an integer")),
        Value::Number(n) => n.as_u64().map(u128::from).ok_or(format!("{k}: not a u64")),
        _ => Err(format!("{k} missing")),
    }
}

fn opt_str(v: &Value, k: &str) -> Option<String> {
    v[k].as_str().filter(|s| !s.is_empty()).map(str::to_string)
}

/// THORChain only accepts Monero *mainnet* standard addresses (even on THORChain
/// stagenet); xmr-core's validator additionally checks the encoded points.
fn xmr_policy() -> XmrAddressPolicy {
    XmrAddressPolicy {
        extra_check: Some(|s| xmr_core::monero::parse_thorchain_destination(s).is_ok()),
        ..XmrAddressPolicy::default()
    }
}

pub fn validate_thor_xmr_address(addr: &str) -> R<()> {
    validate_xmr_address(addr, &xmr_policy()).map(|_| ()).map_err(e)
}

/// Builds and validates `/thorchain/quote/swap?...` from JSON params
/// `{from_asset, to_asset, amount_1e8, destination, refund_address, affiliate, affiliate_bps, streaming_interval, streaming_quantity, liquidity_tolerance_bps}`.
pub fn quote_swap_path(params_json: &str) -> R<String> {
    let v: Value = serde_json::from_str(params_json).map_err(e)?;
    let p = QuoteSwapParams {
        from_asset: opt_str(&v, "from_asset").ok_or("from_asset")?,
        to_asset: opt_str(&v, "to_asset").ok_or("to_asset")?,
        amount_1e8: u128s(&v, "amount_1e8")?,
        destination: opt_str(&v, "destination"),
        refund_address: opt_str(&v, "refund_address"),
        affiliate: opt_str(&v, "affiliate"),
        affiliate_bps: v["affiliate_bps"].as_u64().map(|b| b.min(u16::MAX as u64) as u16),
        streaming_interval: v["streaming_interval"].as_u64(),
        streaming_quantity: v["streaming_quantity"].as_u64(),
        tolerance_bps: None,
        liquidity_tolerance_bps: v["liquidity_tolerance_bps"].as_u64().map(|b| b.min(u16::MAX as u64) as u16),
    };
    p.validate(&xmr_policy()).map_err(e)?;
    Ok(paths::quote_swap(&p))
}

pub fn pools_path() -> String {
    paths::pools()
}
pub fn inbound_path() -> String {
    paths::inbound_addresses()
}
pub fn lastblock_path() -> String {
    paths::lastblock()
}
pub fn memo_by_hash_path(hash: &str) -> String {
    paths::reference_memo_by_hash(hash)
}
pub fn memo_check_path(asset: &str, amount_1e8: u64) -> String {
    paths::reference_memo_check(asset, amount_1e8)
}

/// Pool status card: `{status: LIVE|PAUSED|PENDING_LAUNCH, asset, pool_status, balance_asset, balance_rune}`.
pub fn pool_status(pools_body: &str, inbound_body: &str, asset: &str) -> R<String> {
    let pools = parse::pools(pools_body.as_bytes()).map_err(e)?;
    let inbound = parse::inbound_addresses(inbound_body.as_bytes()).map_err(e)?;
    let chain = asset.split('.').next().unwrap_or("");
    let Some(p) = pools.iter().find(|p| p.asset.eq_ignore_ascii_case(asset)) else {
        return Ok(json!({"status": "PENDING_LAUNCH", "asset": asset}).to_string());
    };
    let chain_ok = select_inbound(&inbound, chain).is_ok();
    let live = p.status.eq_ignore_ascii_case("Available") && !p.trading_halted && chain_ok;
    Ok(json!({
        "status": if live { "LIVE" } else { "PAUSED" },
        "asset": p.asset,
        "pool_status": p.status,
        "balance_asset": p.balance_asset.to_string(),
        "balance_rune": p.balance_rune.to_string(),
    })
    .to_string())
}

/// Fee breakdown + key fields of a quote response (amounts as strings).
pub fn summarize_quote(quote_body: &str) -> R<String> {
    let q = parse::quote_swap(quote_body.as_bytes()).map_err(e)?;
    serde_json::to_string(&q).map_err(e)
}

/// SOL → any THORChain L1 asset: unsigned Transfer + SPL Memo transaction (base64 of the
/// zero-signature transaction, ready for Wallet Standard `signAndSendTransaction`).
#[allow(clippy::too_many_arguments)]
pub fn build_sol_inbound_swap_tx(payer: &str, lamports: u64, recent_blockhash: &str, expected_to_asset: &str, expected_destination: &str, quote_body: &str, inbound_body: &str, now_unix: i64) -> R<String> {
    if expected_destination.trim().is_empty() {
        return Err("destination address required".into());
    }
    let quote: QuoteSwapResponse = parse::quote_swap(quote_body.as_bytes()).map_err(e)?;
    let inbound = select_inbound(&parse::inbound_addresses(inbound_body.as_bytes()).map_err(e)?, "SOL").map_err(e)?;
    let mut req = SolInboundRequest::new(payer, units::lamports_to_thor_1e8(lamports), recent_blockhash);
    if !expected_to_asset.trim().is_empty() {
        req.expected_to_asset = expected_to_asset.to_string();
    }
    req.expected_destination = Some(expected_destination.to_string());
    let tx = build_sol_inbound_tx(&req, &quote, &inbound, now_unix).map_err(e)?;
    Ok(json!({
        "transaction_base64": tx.transaction_base64,
        "lamports": tx.lamports.to_string(),
        "vault": tx.vault,
        "memo": tx.memo,
        "quote_expiry": tx.quote_expiry,
    })
    .to_string())
}

/// SOL → XMR: unsigned Transfer + SPL Memo transaction (base64 of the zero-signature
/// transaction, ready for Wallet Standard `signAndSendTransaction`). `inbound_body`
/// must be a fetch made right before calling this.
pub fn build_sol_to_xmr_tx(payer: &str, lamports: u64, recent_blockhash: &str, xmr_destination: &str, quote_body: &str, inbound_body: &str, now_unix: i64) -> R<String> {
    validate_thor_xmr_address(xmr_destination)?;
    build_sol_inbound_swap_tx(payer, lamports, recent_blockhash, "XMR.XMR", xmr_destination, quote_body, inbound_body, now_unix)
}

/// XMR → SOL memo with mandatory XMR refund address.
pub fn xmr_to_sol_memo(sol_destination: &str, xmr_refund: &str, limit_1e8: &str, interval: u64, quantity: u64, affiliate: &str, affiliate_bps: u16) -> R<String> {
    let m = XmrToSolMemo {
        sol_destination: sol_destination.into(),
        xmr_refund: xmr_refund.into(),
        limit_1e8: limit_1e8.parse().map_err(|_| "limit_1e8 must be an integer")?,
        stream_interval: interval,
        stream_quantity: quantity,
        affiliate: (!affiliate.is_empty()).then(|| (affiliate.to_string(), affiliate_bps)),
    };
    m.encode(&xmr_policy()).map_err(e)
}

/// `{amount_1e8, piconeros}` ≤ desired, whose 1e8 value ends in `reference`.
pub fn encode_memoless_amount(ref_count: u64, desired_piconeros: u64, reference: &str, dust_1e8: u64) -> R<String> {
    let codec = ReferenceCodec::new(ref_count).map_err(e)?;
    let a = encode_xmr_amount(&codec, desired_piconeros, reference, u128::from(dust_1e8)).map_err(e)?;
    Ok(json!({"amount_1e8": a.amount_1e8.to_string(), "piconeros": a.piconeros.to_string()}).to_string())
}

pub fn decode_memoless_reference(ref_count: u64, piconeros: u64) -> R<String> {
    let codec = ReferenceCodec::new(ref_count).map_err(e)?;
    decode_xmr_amount(&codec, piconeros).map_err(e)
}

/// Pre-flight before EVERY XMR broadcast. `config_json` = `{ttl_blocks, ref_count, max_use, halted}`;
/// returns `{expires_at, remaining_secs}` or an error naming the failed rule.
pub fn memoless_preflight(config_json: &str, registration_body: &str, asset: &str, memo: &str, check_body: &str, amount_1e8: u64, current_height: i64) -> R<String> {
    let c: Value = serde_json::from_str(config_json).map_err(e)?;
    let config = MemolessConfig {
        ttl_blocks: c["ttl_blocks"].as_i64().ok_or("ttl_blocks")?,
        ref_count: c["ref_count"].as_i64().ok_or("ref_count")?,
        max_use: c["max_use"].as_i64().ok_or("max_use")?,
        halted: c["halted"].as_bool().ok_or("halted")?,
    };
    let registration = parse::reference_memo(registration_body.as_bytes()).map_err(e)?;
    let check = parse::reference_memo_check(check_body.as_bytes()).map_err(e)?;
    let expected = RegistrationRequest { asset: asset.into(), memo: memo.into() };
    let amount = XmrMemolessAmount { amount_1e8, piconeros: amount_1e8.checked_mul(10_000).ok_or("overflow")? };
    let (expires_at, remaining) = preflight(&PreflightInput {
        config,
        registration: &registration,
        expected: &expected,
        check: &check,
        amount,
        current_height,
        guard: BroadcastGuard::default(),
    })
    .map_err(e)?;
    Ok(json!({"expires_at": expires_at, "remaining_secs": remaining}).to_string())
}

// ---------------------------------------------------------------- routing

struct Prefetched {
    pools: Vec<Pool>,
    inbound: Vec<InboundAddress>,
    quote: Option<QuoteSwapResponse>,
    quote_error: Option<String>,
}

impl ThorQuoteSource for Prefetched {
    fn pools(&self) -> thorchain_router::Result<Vec<Pool>> {
        Ok(self.pools.clone())
    }
    fn inbound_addresses(&self) -> thorchain_router::Result<Vec<InboundAddress>> {
        Ok(self.inbound.clone())
    }
    fn quote_swap(&self, _p: &QuoteSwapParams) -> thorchain_router::Result<QuoteSwapResponse> {
        match (&self.quote, &self.quote_error) {
            (Some(q), _) => Ok(q.clone()),
            (None, err) => Err(thorchain_router::Error::InvalidParam(err.clone().unwrap_or_else(|| "no THORChain quote".into()))),
        }
    }
}

struct OneQuote(Option<SignedQuote>);

impl RfqQuoteSource for OneQuote {
    fn best_quote(&self, _req: &QuoteRequest) -> thorchain_router::Result<Option<SignedQuote>> {
        Ok(self.0.clone())
    }
}

/// Runs the HybridRouter policy on pre-fetched THORNode bodies (quote body may be
/// empty with `quote_error` set) and an optional maker quote (189-byte wire hex).
/// `req_json` = `{direction: "sol_to_xmr"|"xmr_to_sol", amount_in, max_slippage_bps,
/// destination, refund_address, affiliate, affiliate_bps, request_id_hex}`.
pub fn route_decision(req_json: &str, pools_body: &str, inbound_body: &str, quote_body: &str, quote_error: &str, rfq_quote_hex: &str, now_ms: u64) -> R<String> {
    let v: Value = serde_json::from_str(req_json).map_err(e)?;
    let direction = match v["direction"].as_str() {
        Some("sol_to_xmr") => Direction::SolToXmr,
        Some("xmr_to_sol") => Direction::XmrToSol,
        _ => return Err("direction must be sol_to_xmr or xmr_to_sol".into()),
    };
    let mut request_id = [0u8; 32];
    if let Some(h) = v["request_id_hex"].as_str() {
        let b = hex::decode(h).map_err(e)?;
        request_id = b.try_into().map_err(|_| "request_id must be 32 bytes")?;
    }
    let req = RouteRequest {
        direction,
        amount_in: u64::try_from(u128s(&v, "amount_in")?).map_err(|_| "amount_in overflows u64")?,
        max_slippage_bps: v["max_slippage_bps"].as_u64().unwrap_or(100).min(10_000) as u16,
        affiliate: AffiliateConfig {
            affiliate: opt_str(&v, "affiliate"),
            affiliate_bps: v["affiliate_bps"].as_u64().unwrap_or(0).min(1000) as u16,
        },
        destination: opt_str(&v, "destination").unwrap_or_default(),
        refund_address: opt_str(&v, "refund_address").unwrap_or_default(),
        streaming_interval: v["streaming_interval"].as_u64(),
        streaming_quantity: v["streaming_quantity"].as_u64(),
        request_id,
    };
    let thor = Prefetched {
        pools: parse::pools(pools_body.as_bytes()).map_err(e)?,
        inbound: parse::inbound_addresses(inbound_body.as_bytes()).map_err(e)?,
        quote: if quote_body.is_empty() { None } else { Some(parse::quote_swap(quote_body.as_bytes()).map_err(e)?) },
        quote_error: (!quote_error.is_empty()).then(|| quote_error.to_string()),
    };
    let rfq = OneQuote(if rfq_quote_hex.is_empty() {
        None
    } else {
        Some(SignedQuote::from_wire_bytes(&hex::decode(rfq_quote_hex).map_err(e)?).map_err(e)?)
    });
    let d = HybridRouter { thor: &thor, rfq: &rfq, config: HybridConfig::default() }.decide(&req, now_ms).map_err(e)?;
    Ok(json!({
        "venue": match d.venue { Venue::Thorchain => "thorchain", Venue::P2p => "p2p" },
        "reasons": d.reasons,
        "thorchain_out_native": d.thorchain_out_native.map(|x| x.to_string()),
        "rfq_out_native": d.rfq_out_native.map(|x| x.to_string()),
        "p2p_quote_available": d.p2p_quote_available,
        "thorchain_quote": d.thorchain_quote,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POOLS: &str = include_str!("../../thorchain-router/tests/fixtures/mainnet_pools.json");
    const INBOUND: &str = include_str!("../../thorchain-router/tests/fixtures/mainnet_inbound_addresses.json");

    #[test]
    fn live_fixtures_show_xmr_pending_and_route_to_p2p() {
        let s: Value = serde_json::from_str(&pool_status(POOLS, INBOUND, "XMR.XMR").unwrap()).unwrap();
        assert_eq!(s["status"], "PENDING_LAUNCH");
        let sol: Value = serde_json::from_str(&pool_status(POOLS, INBOUND, "SOL.SOL").unwrap()).unwrap();
        assert_eq!(sol["status"], "LIVE");
        let req = json!({"direction": "sol_to_xmr", "amount_in": "1000000000", "max_slippage_bps": 100,
            "destination": "", "refund_address": ""}).to_string();
        let d: Value = serde_json::from_str(&route_decision(&req, POOLS, INBOUND, "", "pool does not exist", "", 0).unwrap()).unwrap();
        assert_eq!(d["venue"], "p2p");
        assert_eq!(d["p2p_quote_available"], false);
    }

    #[test]
    fn build_sol_inbound_swap_tx_supports_live_l1_assets() {
        const QUOTE_SOL_BTC: &str = include_str!("../../thorchain-router/tests/fixtures/mainnet_quote_sol_btc.json");
        let built: Value = serde_json::from_str(
            &build_sol_inbound_swap_tx(
                "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
                1_000_000_000,
                "11111111111111111111111111111111",
                "BTC.BTC",
                "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                QUOTE_SOL_BTC,
                INBOUND,
                1_797_653_000,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(built["lamports"], "1000000000");
        assert!(built["transaction_base64"].as_str().unwrap().len() > 40);
        assert!(built["memo"].as_str().unwrap().contains("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"));
    }

    #[test]
    fn memoless_amount_roundtrip_and_paths() {
        let enc: Value = serde_json::from_str(&encode_memoless_amount(99_999, 5_000_000_000_000, "00042", 100_000).unwrap()).unwrap();
        let pico: u64 = enc["piconeros"].as_str().unwrap().parse().unwrap();
        assert!(pico <= 5_000_000_000_000 && pico.is_multiple_of(10_000));
        assert_eq!(decode_memoless_reference(99_999, pico).unwrap(), "00042");
        assert!(pools_path().ends_with("/thorchain/pools"));
        assert!(quote_swap_path(&json!({"from_asset": "SOL.SOL", "to_asset": "XMR.XMR", "amount_1e8": "100000000"}).to_string()).is_err(),
            "XMR quotes need destination + refund");
    }
}
