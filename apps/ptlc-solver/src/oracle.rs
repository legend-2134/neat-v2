//! Multi-source XMR/SOL pricing oracle with fail-closed circuit breaker.
//!
//! Fetches independent public tickers from Kraken, Bitfinex, and CoinGecko, derives
//! `XMR/SOL` (`piconeros per SOL`), takes the median, and trips fail-closed on:
//! - fewer than `min_healthy_feeds` (default 2) valid fresh feeds,
//! - pairwise feed divergence `> max_divergence_bps` (default 150 bps = 1.5%),
//! - any active feed older than `max_staleness_secs` (default 60 s), or
//! - 24h volatility exceeding `max_24h_volatility_bps` (default 2000 bps = 20.0%).

use std::time::Duration;

use otc_board::wire::{LAMPORTS_PER_SOL, Side};
use serde_json::Value;

use crate::Error;

pub const KRAKEN_TICKER_URL: &str = "https://api.kraken.com/0/public/Ticker?pair=XMRUSD,SOLUSD";
pub const BITFINEX_TICKER_URL: &str = "https://api-pub.bitfinex.com/v2/tickers?symbols=tXMRUSD,tSOLUSD";
pub const COINGECKO_TICKER_URL: &str = "https://api.coingecko.com/api/v3/simple/price?ids=monero,solana&vs_currencies=usd&include_24hr_change=true&include_last_updated_at=true";

pub const PICONEROS_PER_XMR: u128 = 1_000_000_000_000;
pub const BPS_DENOM: u128 = 10_000;

#[derive(Debug, Clone)]
pub struct OracleConfig {
    /// Maximum allowed spread between highest and lowest healthy feed rate (default 150 bps = 1.5%).
    pub max_divergence_bps: u64,
    /// Maximum age of a feed sample before tripping stale (default 60 s).
    pub max_staleness_secs: u64,
    /// Maximum 24h absolute price change / volatility ceiling in bps (default 2000 = 20.0%).
    pub max_24h_volatility_bps: u32,
    /// Minimum number of independent healthy feeds required (default 2).
    pub min_healthy_feeds: usize,
    /// Minimum interval between network oracle refreshes (default 30 s, strictly < max_staleness_secs).
    pub refresh_interval_secs: u64,
}

impl Default for OracleConfig {
    fn default() -> Self {
        OracleConfig {
            max_divergence_bps: 150,
            max_staleness_secs: 60,
            max_24h_volatility_bps: 2_000,
            min_healthy_feeds: 2,
            refresh_interval_secs: 30,
        }
    }
}

impl OracleConfig {
    pub fn validate(&self) -> Result<(), Error> {
        if self.min_healthy_feeds < 2 {
            return Err(Error::Config("oracle min_healthy_feeds must be >= 2".into()));
        }
        if self.max_divergence_bps == 0 || self.max_divergence_bps > 2_000 {
            return Err(Error::Config("oracle max_divergence_bps must be in 1..=2000".into()));
        }
        if self.max_staleness_secs < 10 {
            return Err(Error::Config("oracle max_staleness_secs must be >= 10".into()));
        }
        if self.max_24h_volatility_bps == 0 || self.max_24h_volatility_bps > 10_000 {
            return Err(Error::Config("oracle max_24h_volatility_bps must be in 1..=10000".into()));
        }
        if self.refresh_interval_secs == 0 || self.refresh_interval_secs >= self.max_staleness_secs {
            return Err(Error::Config(
                "oracle refresh_interval_secs must be in 1..max_staleness_secs".into(),
            ));
        }
        Ok(())
    }
}

/// Injectable HTTP GET transport for price feeds (allows deterministic offline testing).
pub trait HttpGet {
    fn get_text(&self, url: &str) -> Result<String, Error>;
}

pub struct UreqGet {
    agent: ureq::Agent,
}

impl UreqGet {
    pub fn new() -> Self {
        UreqGet {
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(10))
                .user_agent("neat-ptlc-solver/0.1")
                .build(),
        }
    }
}

impl Default for UreqGet {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpGet for UreqGet {
    fn get_text(&self, url: &str) -> Result<String, Error> {
        self.agent
            .get(url)
            .call()
            .map_err(|e| Error::Oracle(format!("GET {url}: {e}")))?
            .into_string()
            .map_err(|e| Error::Oracle(format!("body {url}: {e}")))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FeedSample {
    pub source: String,
    pub xmr_usd: f64,
    pub sol_usd: f64,
    /// Implied mid rate: how many piconeros of XMR equal 1 SOL (`sol_usd / xmr_usd * 1e12`).
    pub rate_piconeros_per_sol: u64,
    /// Worst 24h absolute volatility observed across XMR/USD, SOL/USD, or XMR/SOL (in bps).
    pub volatility_24h_bps: u32,
    /// Unix timestamp of the feed observation (feed-reported when available, capped by `now`).
    pub observed_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OracleQuote {
    pub median_rate_piconeros_per_sol: u64,
    pub median_xmr_usd: f64,
    pub median_sol_usd: f64,
    pub divergence_bps: u64,
    pub max_volatility_24h_bps: u32,
    pub sources: Vec<String>,
    pub oldest_sample_unix: u64,
    pub evaluated_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakerTrip {
    InsufficientFeeds { healthy: usize, required: usize, errors: Vec<String> },
    StaleFeed { source: String, age_secs: u64, max_secs: u64 },
    FeedDivergence { divergence_bps: u64, max_bps: u64, min_rate: u64, max_rate: u64 },
    VolatilityExceeded { source: String, volatility_bps: u32, max_bps: u32 },
}

impl std::fmt::Display for BreakerTrip {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BreakerTrip::InsufficientFeeds { healthy, required, errors } => {
                write!(f, "insufficient healthy feeds ({healthy}/{required}): {}", errors.join("; "))
            }
            BreakerTrip::StaleFeed { source, age_secs, max_secs } => {
                write!(f, "stale feed {source} (age {age_secs}s > {max_secs}s)")
            }
            BreakerTrip::FeedDivergence { divergence_bps, max_bps, min_rate, max_rate } => {
                write!(
                    f,
                    "feed divergence {divergence_bps} bps > {max_bps} bps (min={min_rate}, max={max_rate} pico/SOL)"
                )
            }
            BreakerTrip::VolatilityExceeded { source, volatility_bps, max_bps } => {
                write!(f, "24h volatility {volatility_bps} bps > {max_bps} bps on {source}")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum OracleDecision {
    Healthy(OracleQuote),
    CircuitOpen(BreakerTrip),
}

pub struct MultiSourceOracle<G: HttpGet> {
    pub cfg: OracleConfig,
    http: G,
    last_samples: Vec<FeedSample>,
    last_errors: Vec<String>,
    last_fetch_unix: Option<u64>,
}

impl<G: HttpGet> MultiSourceOracle<G> {
    pub fn new(cfg: OracleConfig, http: G) -> Self {
        MultiSourceOracle {
            cfg,
            http,
            last_samples: Vec::new(),
            last_errors: Vec::new(),
            last_fetch_unix: None,
        }
    }

    /// Evaluates current oracle status, refreshing from network when due (or `force_refresh`).
    /// Even if cached samples are reused between refreshes, staleness is ALWAYS re-checked against `now`.
    pub fn evaluate(&mut self, now_unix: u64, force_refresh: bool) -> OracleDecision {
        let should_fetch = force_refresh
            || self
                .last_fetch_unix
                .is_none_or(|t| now_unix.saturating_sub(t) >= self.cfg.refresh_interval_secs);

        if should_fetch {
            let (samples, errors) = fetch_all_feeds(&self.http, now_unix);
            self.last_samples = samples;
            self.last_errors = errors;
            self.last_fetch_unix = Some(now_unix);
        }

        evaluate_samples(&self.cfg, &self.last_samples, &self.last_errors, now_unix)
    }

    /// Directly injects samples (useful for deterministic state tests without mocking JSON).
    pub fn evaluate_samples_direct(&self, samples: &[FeedSample], now_unix: u64) -> OracleDecision {
        evaluate_samples(&self.cfg, samples, &[], now_unix)
    }
}

/// Pure fail-closed circuit breaker evaluation over a set of feed samples.
pub fn evaluate_samples(
    cfg: &OracleConfig,
    samples: &[FeedSample],
    errors: &[String],
    now_unix: u64,
) -> OracleDecision {
    // 1. Check staleness across all available samples first; stale feeds cannot be trusted.
    let mut fresh = Vec::with_capacity(samples.len());
    let mut stale_reasons = Vec::new();
    for s in samples {
        let age = now_unix.saturating_sub(s.observed_at_unix);
        if age > cfg.max_staleness_secs {
            stale_reasons.push((s.source.clone(), age));
        } else {
            fresh.push(s.clone());
        }
    }

    // Fail-closed rule: if ANY fetched feed is stale beyond max_staleness_secs, trip immediately.
    if let Some((source, age_secs)) = stale_reasons.into_iter().next() {
        return OracleDecision::CircuitOpen(BreakerTrip::StaleFeed {
            source,
            age_secs,
            max_secs: cfg.max_staleness_secs,
        });
    }

    // 2. Require at least `min_healthy_feeds` independent feeds.
    if fresh.len() < cfg.min_healthy_feeds {
        return OracleDecision::CircuitOpen(BreakerTrip::InsufficientFeeds {
            healthy: fresh.len(),
            required: cfg.min_healthy_feeds,
            errors: errors.to_vec(),
        });
    }

    // 3. Check 24h volatility ceiling on every healthy feed.
    for s in &fresh {
        if s.volatility_24h_bps > cfg.max_24h_volatility_bps {
            return OracleDecision::CircuitOpen(BreakerTrip::VolatilityExceeded {
                source: s.source.clone(),
                volatility_bps: s.volatility_24h_bps,
                max_bps: cfg.max_24h_volatility_bps,
            });
        }
    }

    // 4. Compute min/max/median rates and check max divergence (bps).
    let mut rates: Vec<u64> = fresh.iter().map(|s| s.rate_piconeros_per_sol).collect();
    rates.sort_unstable();
    let min_rate = rates[0];
    let max_rate = rates[rates.len() - 1];
    if min_rate == 0 {
        return OracleDecision::CircuitOpen(BreakerTrip::InsufficientFeeds {
            healthy: 0,
            required: cfg.min_healthy_feeds,
            errors: vec!["zero rate returned by feed".into()],
        });
    }
    // Ceiling bps divergence: ceil((max - min) * 10_000 / min)
    let diff = u128::from(max_rate - min_rate);
    let div_bps = (diff * BPS_DENOM).div_ceil(u128::from(min_rate)) as u64;
    if div_bps > cfg.max_divergence_bps {
        return OracleDecision::CircuitOpen(BreakerTrip::FeedDivergence {
            divergence_bps: div_bps,
            max_bps: cfg.max_divergence_bps,
            min_rate,
            max_rate,
        });
    }

    let median_rate = median_u64(&rates);
    let mut xmrs: Vec<f64> = fresh.iter().map(|s| s.xmr_usd).collect();
    xmrs.sort_by(|a, b| a.total_cmp(b));
    let mut sols: Vec<f64> = fresh.iter().map(|s| s.sol_usd).collect();
    sols.sort_by(|a, b| a.total_cmp(b));

    let max_vol = fresh.iter().map(|s| s.volatility_24h_bps).max().unwrap_or(0);
    let oldest = fresh.iter().map(|s| s.observed_at_unix).min().unwrap_or(now_unix);
    let sources = fresh.iter().map(|s| s.source.clone()).collect();

    OracleDecision::Healthy(OracleQuote {
        median_rate_piconeros_per_sol: median_rate,
        median_xmr_usd: median_f64(&xmrs),
        median_sol_usd: median_f64(&sols),
        divergence_bps: div_bps,
        max_volatility_24h_bps: max_vol,
        sources,
        oldest_sample_unix: oldest,
        evaluated_at_unix: now_unix,
    })
}

fn median_u64(sorted: &[u64]) -> u64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        let a = u128::from(sorted[n / 2 - 1]);
        let b = u128::from(sorted[n / 2]);
        ((a + b) / 2) as u64
    }
}

fn median_f64(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

pub fn fetch_all_feeds<G: HttpGet>(http: &G, now_unix: u64) -> (Vec<FeedSample>, Vec<String>) {
    let mut samples = Vec::new();
    let mut errors = Vec::new();

    match http.get_text(KRAKEN_TICKER_URL).and_then(|b| parse_kraken(&b, now_unix)) {
        Ok(s) => samples.push(s),
        Err(e) => errors.push(format!("kraken: {e}")),
    }
    match http.get_text(BITFINEX_TICKER_URL).and_then(|b| parse_bitfinex(&b, now_unix)) {
        Ok(s) => samples.push(s),
        Err(e) => errors.push(format!("bitfinex: {e}")),
    }
    match http.get_text(COINGECKO_TICKER_URL).and_then(|b| parse_coingecko(&b, now_unix)) {
        Ok(s) => samples.push(s),
        Err(e) => errors.push(format!("coingecko: {e}")),
    }

    (samples, errors)
}

fn compute_rate_piconeros(xmr_usd: f64, sol_usd: f64) -> Result<u64, Error> {
    if !xmr_usd.is_finite() || !sol_usd.is_finite() || xmr_usd <= 0.0 || sol_usd <= 0.0 {
        return Err(Error::Oracle("non-positive or non-finite USD prices".into()));
    }
    let ratio = (sol_usd / xmr_usd) * (PICONEROS_PER_XMR as f64);
    if !ratio.is_finite() || ratio < 1.0 || ratio > (u64::MAX as f64) {
        return Err(Error::Oracle("derived XMR/SOL rate out of range".into()));
    }
    Ok(ratio.round() as u64)
}

fn abs_pct_change_bps(now: f64, open: f64) -> u32 {
    if !now.is_finite() || !open.is_finite() || open <= 0.0 {
        return 0;
    }
    let rel = ((now - open) / open).abs();
    (rel * 10_000.0).round().min(u32::MAX as f64) as u32
}

fn parse_f64_field(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
}

/// Parses Kraken `/0/public/Ticker?pair=XMRUSD,SOLUSD`.
pub fn parse_kraken(body: &str, now_unix: u64) -> Result<FeedSample, Error> {
    let v: Value = serde_json::from_str(body).map_err(|e| Error::Oracle(format!("kraken json: {e}")))?;
    if let Some(errs) = v.get("error").and_then(Value::as_array) {
        if !errs.is_empty() {
            return Err(Error::Oracle(format!("kraken api error: {errs:?}")));
        }
    }
    let res = v.get("result").ok_or_else(|| Error::Oracle("kraken missing result".into()))?;
    let xmr = res
        .get("XXMRZUSD")
        .or_else(|| res.get("XMRUSD"))
        .ok_or_else(|| Error::Oracle("kraken missing XXMRZUSD".into()))?;
    let sol = res
        .get("SOLUSD")
        .ok_or_else(|| Error::Oracle("kraken missing SOLUSD".into()))?;

    let (xmr_mid, xmr_vol) = parse_kraken_pair(xmr)?;
    let (sol_mid, sol_vol) = parse_kraken_pair(sol)?;
    let rate = compute_rate_piconeros(xmr_mid, sol_mid)?;
    Ok(FeedSample {
        source: "kraken".into(),
        xmr_usd: xmr_mid,
        sol_usd: sol_mid,
        rate_piconeros_per_sol: rate,
        volatility_24h_bps: xmr_vol.max(sol_vol),
        observed_at_unix: now_unix,
    })
}

fn parse_kraken_pair(pair: &Value) -> Result<(f64, u32), Error> {
    let ask = parse_f64_field(&pair["a"][0]).ok_or_else(|| Error::Oracle("kraken bad ask".into()))?;
    let bid = parse_f64_field(&pair["b"][0]).ok_or_else(|| Error::Oracle("kraken bad bid".into()))?;
    if ask <= 0.0 || bid <= 0.0 || bid > ask * 1.05 {
        return Err(Error::Oracle("kraken invalid bid/ask".into()));
    }
    let mid = (ask + bid) / 2.0;
    let open = parse_f64_field(&pair["o"]).unwrap_or(mid);
    let vol_open = abs_pct_change_bps(mid, open);
    let high = parse_f64_field(&pair["h"][1]).unwrap_or(mid);
    let low = parse_f64_field(&pair["l"][1]).unwrap_or(mid);
    let vol_range = if low > 0.0 && high >= low { abs_pct_change_bps(high, low) } else { 0 };
    Ok((mid, vol_open.max(vol_range)))
}

/// Parses Bitfinex `/v2/tickers?symbols=tXMRUSD,tSOLUSD`.
/// Format per row: `[SYMBOL, BID, BID_SIZE, ASK, ASK_SIZE, DAILY_CHANGE, DAILY_CHANGE_REL, LAST, VOL, HIGH, LOW, ...]`
pub fn parse_bitfinex(body: &str, now_unix: u64) -> Result<FeedSample, Error> {
    let rows = serde_json::from_str::<Value>(body)
        .map_err(|e| Error::Oracle(format!("bitfinex json: {e}")))?
        .as_array()
        .cloned()
        .ok_or_else(|| Error::Oracle("bitfinex expected array".into()))?;

    let mut xmr: Option<(f64, u32)> = None;
    let mut sol: Option<(f64, u32)> = None;
    for row in rows {
        let Some(arr) = row.as_array() else { continue };
        if arr.len() < 11 {
            continue;
        }
        let sym = arr[0].as_str().unwrap_or("");
        let bid = parse_f64_field(&arr[1]).unwrap_or(0.0);
        let ask = parse_f64_field(&arr[3]).unwrap_or(0.0);
        let rel = parse_f64_field(&arr[6]).unwrap_or(0.0);
        let high = parse_f64_field(&arr[9]).unwrap_or(0.0);
        let low = parse_f64_field(&arr[10]).unwrap_or(0.0);
        if bid <= 0.0 || ask <= 0.0 {
            continue;
        }
        let mid = (bid + ask) / 2.0;
        let vol_rel = (rel.abs() * 10_000.0).round().min(u32::MAX as f64) as u32;
        let vol_range = if low > 0.0 && high >= low { abs_pct_change_bps(high, low) } else { 0 };
        match sym {
            "tXMRUSD" => xmr = Some((mid, vol_rel.max(vol_range))),
            "tSOLUSD" => sol = Some((mid, vol_rel.max(vol_range))),
            _ => {}
        }
    }
    let (xmr_mid, xmr_vol) = xmr.ok_or_else(|| Error::Oracle("bitfinex missing tXMRUSD".into()))?;
    let (sol_mid, sol_vol) = sol.ok_or_else(|| Error::Oracle("bitfinex missing tSOLUSD".into()))?;
    let rate = compute_rate_piconeros(xmr_mid, sol_mid)?;
    Ok(FeedSample {
        source: "bitfinex".into(),
        xmr_usd: xmr_mid,
        sol_usd: sol_mid,
        rate_piconeros_per_sol: rate,
        volatility_24h_bps: xmr_vol.max(sol_vol),
        observed_at_unix: now_unix,
    })
}

/// Parses CoinGecko `/api/v3/simple/price?ids=monero,solana&vs_currencies=usd&include_24hr_change=true&include_last_updated_at=true`.
pub fn parse_coingecko(body: &str, now_unix: u64) -> Result<FeedSample, Error> {
    let v: Value = serde_json::from_str(body).map_err(|e| Error::Oracle(format!("coingecko json: {e}")))?;
    let xmr = v.get("monero").ok_or_else(|| Error::Oracle("coingecko missing monero".into()))?;
    let sol = v.get("solana").ok_or_else(|| Error::Oracle("coingecko missing solana".into()))?;
    let xmr_usd = parse_f64_field(&xmr["usd"]).ok_or_else(|| Error::Oracle("coingecko bad xmr usd".into()))?;
    let sol_usd = parse_f64_field(&sol["usd"]).ok_or_else(|| Error::Oracle("coingecko bad sol usd".into()))?;
    let xmr_chg = parse_f64_field(&xmr["usd_24h_change"]).unwrap_or(0.0);
    let sol_chg = parse_f64_field(&sol["usd_24h_change"]).unwrap_or(0.0);
    let vol_bps = ((xmr_chg.abs().max(sol_chg.abs())) * 100.0).round().min(u32::MAX as f64) as u32;

    // CoinGecko's `last_updated_at` can lag wall clock; use min(xmr_ts, sol_ts) if present and sane,
    // otherwise fall back to `now_unix` (never allow future timestamps to mask staleness).
    let xmr_ts = xmr.get("last_updated_at").and_then(Value::as_u64);
    let sol_ts = sol.get("last_updated_at").and_then(Value::as_u64);
    let observed_at = match (xmr_ts, sol_ts) {
        (Some(a), Some(b)) => a.min(b).min(now_unix),
        (Some(a), None) => a.min(now_unix),
        (None, Some(b)) => b.min(now_unix),
        (None, None) => now_unix,
    };

    let rate = compute_rate_piconeros(xmr_usd, sol_usd)?;
    Ok(FeedSample {
        source: "coingecko".into(),
        xmr_usd,
        sol_usd,
        rate_piconeros_per_sol: rate,
        volatility_24h_bps: vol_bps,
        observed_at_unix: observed_at,
    })
}

/// Applies the maker spread in the maker's favour (exact integer arithmetic).
/// - `XMR_TO_SOL` (maker buys XMR, pays SOL): `ceil(mid * (10_000 + spread_bps) / 10_000)`.
/// - `SOL_TO_XMR` (maker sells XMR, gets SOL): `floor(mid * (10_000 - spread_bps) / 10_000)`.
pub fn quoted_rate_piconeros_per_sol(mid_piconeros_per_sol: u64, spread_bps: u32, side: Side) -> Result<u64, Error> {
    if mid_piconeros_per_sol == 0 {
        return Err(Error::Oracle("zero mid rate".into()));
    }
    let mid = u128::from(mid_piconeros_per_sol);
    let sp = u128::from(spread_bps);
    let out = match side {
        Side::XmrToSol => (mid * (BPS_DENOM + sp)).div_ceil(BPS_DENOM),
        Side::SolToXmr => {
            if sp >= BPS_DENOM {
                return Err(Error::Config("spread_bps >= 10_000".into()));
            }
            (mid * (BPS_DENOM - sp)) / BPS_DENOM
        }
    };
    u64::try_from(out)
        .ok()
        .filter(|&r| r > 0)
        .ok_or_else(|| Error::Oracle("quoted rate out of u64 range".into()))
}

/// Computes the minimum `sol_lamports` such that `xmr_for(rate, min_sol) >= min_xmr_piconeros`.
pub fn min_sol_lamports_for_xmr(min_xmr_piconeros: u64, rate_piconeros_per_sol: u64) -> Result<u64, Error> {
    if rate_piconeros_per_sol == 0 || min_xmr_piconeros == 0 {
        return Err(Error::Oracle("rate and min_xmr must be > 0".into()));
    }
    let min_sol = (u128::from(min_xmr_piconeros) * u128::from(LAMPORTS_PER_SOL))
        .div_ceil(u128::from(rate_piconeros_per_sol));
    let mut lamports = u64::try_from(min_sol)
        .map_err(|_| Error::Oracle("min_sol_lamports overflows u64".into()))?
        .max(1);
    while otc_board::wire::xmr_for(rate_piconeros_per_sol, lamports).is_none_or(|x| x < min_xmr_piconeros) {
        lamports = lamports.saturating_add(1);
    }
    Ok(lamports)
}

/// Returns basis-point drift between two rates (ceiling).
pub fn rate_drift_bps(a: u64, b: u64) -> u64 {
    if a == 0 || b == 0 {
        return u64::MAX;
    }
    let lo = u128::from(a.min(b));
    let hi = u128::from(a.max(b));
    ((hi - lo) * BPS_DENOM).div_ceil(lo) as u64
}
