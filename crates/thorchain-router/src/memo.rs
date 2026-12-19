//! THORChain memo validation and the swap memo grammar
//! `=:ASSET:DEST[/REFUND]:LIM[/INTERVAL/QUANTITY]:AFF1[/AFF2..]:BPS1[/BPS2..]`
//! (x/thorchain/memo/memo_swap.go, docs/concepts/memos.md).

use crate::error::{Error, Result};

/// `constants.MaxMemoSize` (bytes).
pub const MAX_MEMO_SIZE: usize = 250;
/// `constants.MaxBasisPts` cap on total affiliate bps (memo parser + quote endpoint).
pub const MAX_AFFILIATE_BPS: u16 = 1_000;
/// `MultipleAffiliatesMaxCount` mimir (5 at time of writing; docs/concepts/memos.md).
pub const DEFAULT_MAX_AFFILIATES: usize = 5;

/// Upstream `common.ValidateMemoCharacters`: rejects NUL, Unicode Cc (U+0000..U+001F,
/// U+007F..U+009F), U+2028/U+2029 and the bidi controls. Rust `&str` is valid UTF-8 by
/// construction; use [`validate_memo_bytes`] for raw bytes.
pub fn validate_memo_characters(memo: &str) -> Result<()> {
    for (i, c) in memo.char_indices() {
        if c.is_control() || is_layout_control(c) {
            return Err(Error::memo(format!("control character U+{:04X} at byte {i}", c as u32)));
        }
    }
    Ok(())
}

fn is_layout_control(c: char) -> bool {
    matches!(c as u32,
        0x2028 | 0x2029 | 0x061c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069)
}

/// Raw-byte variant: also rejects invalid UTF-8 (CheckTx rule).
pub fn validate_memo_bytes(memo: &[u8]) -> Result<&str> {
    let s = core::str::from_utf8(memo).map_err(|e| Error::memo(format!("not valid UTF-8 at byte {}", e.valid_up_to())))?;
    validate_memo(s)?;
    Ok(s)
}

/// Non-empty, <= 250 bytes, no control characters.
pub fn validate_memo(memo: &str) -> Result<()> {
    if memo.is_empty() {
        return Err(Error::memo("memo is empty"));
    }
    if memo.len() > MAX_MEMO_SIZE {
        return Err(Error::memo(format!("memo is {} bytes, max {MAX_MEMO_SIZE}", memo.len())));
    }
    validate_memo_characters(memo)
}

/// Canonical asset for the short codes this crate cares about (common/asset.go ShortCode).
pub fn canonical_asset(a: &str) -> String {
    match a.to_ascii_lowercase().as_str() {
        "o" | "sol.sol" => "SOL.SOL".into(),
        "m" | "xmr.xmr" => "XMR.XMR".into(),
        "b" | "btc.btc" => "BTC.BTC".into(),
        "e" | "eth.eth" => "ETH.ETH".into(),
        "r" | "thor.rune" => "THOR.RUNE".into(),
        _ => a.to_ascii_uppercase(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SwapMemo {
    /// Target asset, e.g. `SOL.SOL` (short codes accepted on parse, full form on encode).
    pub asset: String,
    pub destination: String,
    pub refund_address: Option<String>,
    /// Minimum output (1e8 units of the target asset). 0 = no limit.
    pub limit_1e8: u128,
    /// When either is `Some`, the limit segment is written as `LIM/INTERVAL/QUANTITY`.
    pub stream_interval: Option<u64>,
    pub stream_quantity: Option<u64>,
    pub affiliates: Vec<String>,
    /// Either one value applied to all affiliates, or one per affiliate.
    pub affiliate_bps: Vec<u16>,
}

impl SwapMemo {
    pub fn validate(&self) -> Result<()> {
        let field_ok = |name: &str, v: &str, allow_slash: bool| -> Result<()> {
            if v.contains(':') || (!allow_slash && v.contains('/')) || v.chars().any(char::is_whitespace) {
                return Err(Error::memo(format!("{name} contains a reserved character: {v:?}")));
            }
            Ok(())
        };
        if self.asset.is_empty() {
            return Err(Error::memo("asset is empty"));
        }
        field_ok("asset", &self.asset, false)?;
        if self.destination.is_empty() {
            return Err(Error::memo("destination is empty"));
        }
        field_ok("destination", &self.destination, false)?;
        if let Some(r) = &self.refund_address {
            if r.is_empty() {
                return Err(Error::memo("refund address is empty"));
            }
            field_ok("refund address", r, false)?;
        }
        if self.affiliates.len() > DEFAULT_MAX_AFFILIATES {
            return Err(Error::memo(format!("at most {DEFAULT_MAX_AFFILIATES} affiliates")));
        }
        for a in &self.affiliates {
            if a.is_empty() {
                return Err(Error::memo("empty affiliate"));
            }
            field_ok("affiliate", a, false)?;
        }
        if self.affiliates.is_empty() != self.affiliate_bps.is_empty() {
            return Err(Error::memo("affiliate and affiliate bps must be given together"));
        }
        let n = self.affiliates.len();
        if !(self.affiliate_bps.len() == n || self.affiliate_bps.len() == 1) {
            return Err(Error::memo("affiliate bps count must be 1 or match affiliate count"));
        }
        let total: u32 = if self.affiliate_bps.len() == 1 {
            u32::from(self.affiliate_bps[0]) * n as u32
        } else {
            self.affiliate_bps.iter().map(|&b| u32::from(b)).sum()
        };
        if total > u32::from(MAX_AFFILIATE_BPS) {
            return Err(Error::memo(format!("total affiliate bps {total} exceeds {MAX_AFFILIATE_BPS}")));
        }
        Ok(())
    }

    /// Encodes and checks the 250-byte / character rules.
    pub fn encode(&self) -> Result<String> {
        self.validate()?;
        let mut dest = self.destination.clone();
        if let Some(r) = &self.refund_address {
            dest.push('/');
            dest.push_str(r);
        }
        let lim = if self.stream_interval.is_some() || self.stream_quantity.is_some() {
            format!("{}/{}/{}", self.limit_1e8, self.stream_interval.unwrap_or(0), self.stream_quantity.unwrap_or(0))
        } else if self.limit_1e8 > 0 {
            self.limit_1e8.to_string()
        } else {
            String::new()
        };
        let mut parts = vec!["=".to_string(), self.asset.clone(), dest];
        if !self.affiliates.is_empty() {
            parts.push(lim);
            parts.push(self.affiliates.join("/"));
            parts.push(self.affiliate_bps.iter().map(u16::to_string).collect::<Vec<_>>().join("/"));
        } else if !lim.is_empty() {
            parts.push(lim);
        }
        let memo = parts.join(":");
        validate_memo(&memo)?;
        Ok(memo)
    }

    /// Lightweight parser for swap memos (used to sanity-check THORNode quote memos).
    /// Accepts `=`, `s`, `swap`, `=<` prefixes and short asset codes. Does not resolve
    /// THORNames or DEX-aggregator fields.
    pub fn parse(memo: &str) -> Result<Self> {
        validate_memo(memo)?;
        let parts: Vec<&str> = memo.split(':').collect();
        let kind = parts[0].to_ascii_lowercase();
        if !matches!(kind.as_str(), "=" | "s" | "swap" | "=<") {
            return Err(Error::memo(format!("not a swap memo: {}", parts[0])));
        }
        if parts.len() < 3 {
            return Err(Error::memo("swap memo needs asset and destination"));
        }
        let asset = canonical_asset(parts[1]);
        let (destination, refund_address) = match parts[2].split_once('/') {
            Some((d, r)) => (d.to_string(), (!r.is_empty()).then(|| r.to_string())),
            None => (parts[2].to_string(), None),
        };
        let mut m = SwapMemo { asset, destination, refund_address, ..Default::default() };
        if let Some(lim) = parts.get(3).filter(|s| !s.is_empty()) {
            if lim.contains('/') {
                let seg: Vec<&str> = lim.splitn(3, '/').collect();
                m.limit_1e8 = parse_limit(seg[0])?;
                m.stream_interval = Some(parse_u64_or_zero(seg.get(1).copied())?);
                m.stream_quantity = Some(parse_u64_or_zero(seg.get(2).copied())?);
            } else {
                m.limit_1e8 = parse_limit(lim)?;
            }
        }
        if let Some(a) = parts.get(4).filter(|s| !s.is_empty()) {
            m.affiliates = a.split('/').filter(|s| !s.is_empty()).map(str::to_string).collect();
        }
        if let Some(b) = parts.get(5).filter(|s| !s.is_empty()) {
            m.affiliate_bps = b
                .split('/')
                .map(|x| x.parse::<u16>().map_err(|_| Error::memo(format!("bad affiliate bps {x:?}"))))
                .collect::<Result<_>>()?;
        }
        Ok(m)
    }
}

fn parse_u64_or_zero(s: Option<&str>) -> Result<u64> {
    match s {
        None | Some("") => Ok(0),
        Some(v) => v.parse().map_err(|_| Error::memo(format!("bad integer {v:?}"))),
    }
}

/// Integer limit, optionally in `MeN` scientific notation (e.g. `1e6`, `544e6`).
fn parse_limit(s: &str) -> Result<u128> {
    if s.is_empty() {
        return Ok(0);
    }
    let bad = || Error::memo(format!("bad trade limit {s:?}"));
    match s.split_once(['e', 'E']) {
        Some((m, e)) => {
            let m: u128 = m.parse().map_err(|_| bad())?;
            let e: u32 = e.parse().map_err(|_| bad())?;
            m.checked_mul(10u128.checked_pow(e).ok_or_else(bad)?).ok_or_else(bad)
        }
        None => s.parse().map_err(|_| bad()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOL: &str = "DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA";
    const XMR: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";

    #[test]
    fn character_rules_match_upstream() {
        assert!(validate_memo("=:SOL.SOL:abc").is_ok());
        assert!(validate_memo("=:a:b |free text ünïcødé 🙂").is_ok());
        for bad in ['\0', '\t', '\n', '\r', '\u{7f}', '\u{85}', '\u{9f}', '\u{2028}', '\u{2029}', '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}'] {
            assert!(validate_memo(&format!("=:a{bad}b")).is_err(), "U+{:04X}", bad as u32);
        }
        // Non-controls adjacent to the ranges.
        for ok in ['\u{a0}', '\u{200d}', '\u{2027}', '\u{202f}', '\u{2065}', '\u{206a}'] {
            assert!(validate_memo(&format!("=:a{ok}b")).is_ok(), "U+{:04X}", ok as u32);
        }
        assert!(validate_memo_bytes(b"=:a:\xff").is_err());
        assert!(validate_memo_bytes(b"=:a:b").is_ok());
        assert!(validate_memo("").is_err());
        assert!(validate_memo(&"a".repeat(250)).is_ok());
        assert!(validate_memo(&"a".repeat(251)).is_err());
        // Byte length, not char length.
        assert!(validate_memo(&"é".repeat(126)).is_err());
    }

    #[test]
    fn encodes_xmr_to_sol_memo_with_refund_streaming_affiliate() {
        let m = SwapMemo {
            asset: "SOL.SOL".into(),
            destination: SOL.into(),
            refund_address: Some(XMR.into()),
            limit_1e8: 123_456,
            stream_interval: Some(1),
            stream_quantity: Some(0),
            affiliates: vec!["xs".into()],
            affiliate_bps: vec![25],
        };
        let s = m.encode().unwrap();
        assert_eq!(s, format!("=:SOL.SOL:{SOL}/{XMR}:123456/1/0:xs:25"));
        assert!(s.len() <= MAX_MEMO_SIZE);
        assert_eq!(SwapMemo::parse(&s).unwrap(), m);
    }

    #[test]
    fn minimal_forms() {
        let mut m = SwapMemo { asset: "XMR.XMR".into(), destination: XMR.into(), ..Default::default() };
        assert_eq!(m.encode().unwrap(), format!("=:XMR.XMR:{XMR}"));
        m.limit_1e8 = 5;
        assert_eq!(m.encode().unwrap(), format!("=:XMR.XMR:{XMR}:5"));
        m.limit_1e8 = 0;
        m.affiliates = vec!["t".into()];
        m.affiliate_bps = vec![10];
        assert_eq!(m.encode().unwrap(), format!("=:XMR.XMR:{XMR}::t:10"));
    }

    #[test]
    fn rejects_bad_fields() {
        let base = SwapMemo { asset: "SOL.SOL".into(), destination: SOL.into(), ..Default::default() };
        let mut m = base.clone();
        m.destination = "a:b".into();
        assert!(m.encode().is_err());
        let mut m = base.clone();
        m.refund_address = Some("x/y".into());
        assert!(m.encode().is_err());
        let mut m = base.clone();
        m.affiliates = vec!["a".into()];
        m.affiliate_bps = vec![1001];
        assert!(m.encode().is_err());
        m.affiliate_bps = vec![1000];
        assert!(m.encode().is_ok());
        m.affiliates = vec!["a".into(), "b".into()];
        m.affiliate_bps = vec![600];
        assert!(m.encode().is_err(), "600 applied to each of 2 affiliates = 1200");
        m.affiliate_bps = vec![600, 400];
        assert!(m.encode().is_ok());
        m.affiliate_bps = vec![];
        assert!(m.encode().is_err());
        let mut m = base.clone();
        m.affiliates = (0..6).map(|i| format!("a{i}")).collect();
        m.affiliate_bps = vec![1];
        assert!(m.encode().is_err());
        let mut m = base;
        m.destination = "x".repeat(250);
        assert!(m.encode().is_err());
    }

    #[test]
    fn parses_real_quote_memo_shapes() {
        // Real mainnet quote memo (fixture mainnet_quote_sol_btc.json).
        let m = SwapMemo::parse("=:b:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh:0/1/0").unwrap();
        assert_eq!(m.asset, "BTC.BTC");
        assert_eq!((m.limit_1e8, m.stream_interval, m.stream_quantity), (0, Some(1), Some(0)));
        let m = SwapMemo::parse("s:m:4abc/4def:544e6/2/6:t1/dx:10/20").unwrap();
        assert_eq!(m.asset, "XMR.XMR");
        assert_eq!(m.refund_address.as_deref(), Some("4def"));
        assert_eq!(m.limit_1e8, 544_000_000);
        assert_eq!(m.affiliates, vec!["t1", "dx"]);
        assert_eq!(m.affiliate_bps, vec![10, 20]);
        assert_eq!(SwapMemo::parse("=:o:abc").unwrap().asset, "SOL.SOL");
        assert!(SwapMemo::parse("+:BTC.BTC:abc").is_err());
        assert!(SwapMemo::parse("=:BTC.BTC").is_err());
        assert!(SwapMemo::parse("=:b:x:1e99999").is_err());
    }
}
