//! `/thorchain/quote/swap` parameters, client-side validation and response sanity checks.

use crate::address::{parse_sol_pubkey, validate_xmr_address, XmrAddressPolicy};
use crate::error::{Error, Result};
use crate::memo::{canonical_asset, SwapMemo, MAX_AFFILIATE_BPS};
use crate::types::QuoteSwapResponse;

pub const SOL_ASSET: &str = "SOL.SOL";
pub const XMR_ASSET: &str = "XMR.XMR";

/// Query parameters exactly as upstream names them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuoteSwapParams {
    pub from_asset: String,
    pub to_asset: String,
    /// Source amount, 1e8 units.
    pub amount_1e8: u128,
    pub destination: Option<String>,
    /// Source-chain refund address. Upstream requires it only when the SOURCE chain is
    /// XMR; this client requires it whenever either side is XMR.XMR.
    pub refund_address: Option<String>,
    pub affiliate: Option<String>,
    /// 0..=1000.
    pub affiliate_bps: Option<u16>,
    pub streaming_interval: Option<u64>,
    pub streaming_quantity: Option<u64>,
    /// Mutually exclusive with `liquidity_tolerance_bps` (upstream rule). 0..=10000.
    pub tolerance_bps: Option<u16>,
    /// 0..10000 (exclusive).
    pub liquidity_tolerance_bps: Option<u16>,
}

fn chain_of(asset: &str) -> &str {
    asset.split(['.', '~', '-', '/']).next().unwrap_or("")
}

/// Validates an address for the chain of `asset` (SOL / XMR only; other chains pass).
pub fn validate_address_for_asset(asset: &str, addr: &str, xmr: &XmrAddressPolicy) -> Result<()> {
    match chain_of(&canonical_asset(asset)) {
        "SOL" => parse_sol_pubkey(addr).map(|_| ()),
        "XMR" => validate_xmr_address(addr, xmr).map(|_| ()),
        _ => Ok(()),
    }
}

impl QuoteSwapParams {
    pub fn validate(&self, xmr: &XmrAddressPolicy) -> Result<()> {
        if self.from_asset.is_empty() || self.to_asset.is_empty() {
            return Err(Error::param("from_asset and to_asset are required"));
        }
        if canonical_asset(&self.from_asset) == canonical_asset(&self.to_asset) {
            return Err(Error::param("from_asset equals to_asset"));
        }
        if self.amount_1e8 == 0 {
            return Err(Error::param("amount must be > 0"));
        }
        if u64::try_from(self.amount_1e8).is_err() {
            return Err(Error::param("amount exceeds uint64"));
        }
        let touches_xmr = [&self.from_asset, &self.to_asset].iter().any(|a| canonical_asset(a) == XMR_ASSET);
        match self.refund_address.as_deref() {
            None | Some("") if touches_xmr => {
                return Err(Error::param("refund_address is mandatory when either side is XMR.XMR"));
            }
            Some(r) if !r.is_empty() => validate_address_for_asset(&self.from_asset, r, xmr)?,
            _ => {}
        }
        if let Some(d) = self.destination.as_deref() {
            if d.is_empty() {
                return Err(Error::param("destination is empty"));
            }
            validate_address_for_asset(&self.to_asset, d, xmr)?;
        }
        match (self.affiliate.as_deref(), self.affiliate_bps) {
            (Some(a), Some(b)) => {
                if a.is_empty() || a.contains(':') {
                    return Err(Error::param("bad affiliate"));
                }
                if b > MAX_AFFILIATE_BPS {
                    return Err(Error::param(format!("affiliate_bps {b} > {MAX_AFFILIATE_BPS}")));
                }
            }
            (None, None) => {}
            _ => return Err(Error::param("affiliate and affiliate_bps must be given together")),
        }
        if self.tolerance_bps.is_some() && self.liquidity_tolerance_bps.is_some() {
            return Err(Error::param("must only include one of: tolerance_bps or liquidity_tolerance_bps"));
        }
        if self.tolerance_bps.is_some_and(|t| t > 10_000) {
            return Err(Error::param("tolerance_bps must be <= 10000"));
        }
        if self.liquidity_tolerance_bps.is_some_and(|t| t >= 10_000) {
            return Err(Error::param("liquidity_tolerance_bps must be < 10000"));
        }
        Ok(())
    }

    /// `from_asset=..&to_asset=..&amount=..[&...]` (no leading `?`).
    pub fn to_query(&self) -> String {
        let mut q: Vec<(&str, String)> = vec![
            ("from_asset", self.from_asset.clone()),
            ("to_asset", self.to_asset.clone()),
            ("amount", self.amount_1e8.to_string()),
        ];
        let mut opt = |k: &'static str, v: Option<String>| {
            if let Some(v) = v {
                q.push((k, v));
            }
        };
        opt("destination", self.destination.clone());
        opt("refund_address", self.refund_address.clone());
        opt("streaming_interval", self.streaming_interval.map(|v| v.to_string()));
        opt("streaming_quantity", self.streaming_quantity.map(|v| v.to_string()));
        opt("tolerance_bps", self.tolerance_bps.map(|v| v.to_string()));
        opt("liquidity_tolerance_bps", self.liquidity_tolerance_bps.map(|v| v.to_string()));
        opt("affiliate", self.affiliate.clone());
        opt("affiliate_bps", self.affiliate_bps.map(|v| v.to_string()));
        q.iter().map(|(k, v)| format!("{k}={}", url_encode(v))).collect::<Vec<_>>().join("&")
    }
}

pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Cross-checks a quote against what was asked for before anything is signed: memo
/// present and well-formed, targets `to_asset`, pays `destination`, carries the refund
/// address, not expired (with `margin_secs` of headroom).
pub fn check_quote_response(p: &QuoteSwapParams, q: &QuoteSwapResponse, now_unix: i64, margin_secs: i64) -> Result<SwapMemo> {
    if q.expiry <= now_unix.saturating_add(margin_secs) {
        return Err(Error::QuoteExpired { expiry: q.expiry, now: now_unix, margin_secs });
    }
    if q.inbound_address.as_deref().unwrap_or("").is_empty() {
        return Err(Error::QuoteMismatch("quote has no inbound_address".into()));
    }
    let memo = q.memo.as_deref().ok_or_else(|| Error::QuoteMismatch("quote has no memo (destination missing?)".into()))?;
    let m = SwapMemo::parse(memo)?;
    if m.asset != canonical_asset(&p.to_asset) {
        return Err(Error::QuoteMismatch(format!("memo asset {} != {}", m.asset, p.to_asset)));
    }
    if let Some(d) = &p.destination {
        if &m.destination != d {
            return Err(Error::QuoteMismatch("memo destination differs from request".into()));
        }
    }
    if let Some(r) = p.refund_address.as_deref().filter(|r| !r.is_empty()) {
        if m.refund_address.as_deref() != Some(r) {
            return Err(Error::QuoteMismatch("memo refund address differs from request".into()));
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOL: &str = "DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA";
    const XMR: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    fn base() -> QuoteSwapParams {
        QuoteSwapParams {
            from_asset: SOL_ASSET.into(),
            to_asset: XMR_ASSET.into(),
            amount_1e8: 100_000_000,
            destination: Some(XMR.into()),
            refund_address: Some(SOL.into()),
            ..Default::default()
        }
    }

    #[test]
    fn refund_mandatory_on_either_xmr_side() {
        let p = XmrAddressPolicy::default();
        assert!(base().validate(&p).is_ok());
        let mut q = base();
        q.refund_address = None;
        assert!(q.validate(&p).is_err());
        q.refund_address = Some(String::new());
        assert!(q.validate(&p).is_err());
        let mut r = QuoteSwapParams {
            from_asset: XMR_ASSET.into(),
            to_asset: SOL_ASSET.into(),
            amount_1e8: 1_000_000,
            destination: Some(SOL.into()),
            refund_address: None,
            ..Default::default()
        };
        assert!(r.validate(&p).is_err());
        r.refund_address = Some(SOL.into()); // wrong chain for an XMR source
        assert!(r.validate(&p).is_err());
        r.refund_address = Some(XMR.into());
        assert!(r.validate(&p).is_ok());
        // Non-XMR pairs don't need one.
        let s = QuoteSwapParams { from_asset: SOL_ASSET.into(), to_asset: "BTC.BTC".into(), amount_1e8: 1, ..Default::default() };
        assert!(s.validate(&p).is_ok());
    }

    #[test]
    fn affiliate_and_tolerance_rules() {
        let p = XmrAddressPolicy::default();
        let mut q = base();
        q.affiliate = Some("xs".into());
        q.affiliate_bps = Some(1000);
        assert!(q.validate(&p).is_ok());
        q.affiliate_bps = Some(1001);
        assert!(q.validate(&p).is_err());
        q.affiliate_bps = None;
        assert!(q.validate(&p).is_err());
        q.affiliate = None;
        q.affiliate_bps = Some(5);
        assert!(q.validate(&p).is_err());
        let mut q = base();
        q.tolerance_bps = Some(100);
        q.liquidity_tolerance_bps = Some(100);
        assert!(q.validate(&p).is_err());
        q.tolerance_bps = None;
        q.liquidity_tolerance_bps = Some(10_000);
        assert!(q.validate(&p).is_err());
        q.liquidity_tolerance_bps = Some(9_999);
        assert!(q.validate(&p).is_ok());
        let mut q = base();
        q.amount_1e8 = 0;
        assert!(q.validate(&p).is_err());
        q.amount_1e8 = u128::from(u64::MAX) + 1;
        assert!(q.validate(&p).is_err());
        let mut q = base();
        q.destination = Some(SOL.into());
        assert!(q.validate(&p).is_err(), "SOL address as XMR destination");
    }

    #[test]
    fn query_string() {
        let mut q = base();
        q.streaming_interval = Some(1);
        q.streaming_quantity = Some(0);
        q.affiliate = Some("a/b".into());
        q.affiliate_bps = Some(10);
        q.liquidity_tolerance_bps = Some(50);
        assert_eq!(
            q.to_query(),
            format!(
                "from_asset=SOL.SOL&to_asset=XMR.XMR&amount=100000000&destination={XMR}&refund_address={SOL}\
                 &streaming_interval=1&streaming_quantity=0&liquidity_tolerance_bps=50&affiliate=a%2Fb&affiliate_bps=10"
            )
        );
    }
}
