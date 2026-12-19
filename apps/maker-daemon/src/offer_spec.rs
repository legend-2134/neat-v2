//! `--offer` spec: comma-separated `key=value` pairs, decimal amounts parsed exactly.
//!
//! `side=XMR_TO_SOL,min_sol=1,max_sol=25,xmr_per_sol=0.45,confs=10,t1=1500,t2=18000,ttl=3600`
//!
//! `xmr_per_sol` becomes `rate_piconeros_per_sol`; `ttl` (seconds, <= 7 days) becomes
//! `expires_at_unix`. `t1`/`t2` default to the escrow minimums, `confs` to 10.

use otc_board::wire::{OfferTerms, Side};
use rand_core::{OsRng, RngCore};

/// Parses a non-negative decimal into integer units with `decimals` fractional digits.
pub fn parse_units(s: &str, decimals: u32) -> Option<u64> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if int.is_empty() && frac.is_empty() || frac.len() > decimals as usize {
        return None;
    }
    if !int.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return None;
    }
    let i: u128 = if int.is_empty() { 0 } else { int.parse().ok()? };
    let f: u128 = if frac.is_empty() { 0 } else { frac.parse::<u128>().ok()? * 10u128.pow(decimals - frac.len() as u32) };
    u64::try_from(i.checked_mul(10u128.pow(decimals))?.checked_add(f)?).ok()
}

pub fn parse_offer_spec(spec: &str, maker: [u8; 32], now: u64) -> Result<OfferTerms, String> {
    let mut side = Side::XmrToSol;
    let (mut min, mut max, mut rate) = (None, None, None);
    let (mut confs, mut t1, mut t2, mut ttl) = (10u32, 1_500u64, 18_000u64, 3_600u64);
    for kv in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').ok_or_else(|| format!("expected key=value, got `{kv}`"))?;
        let num = |v: &str| v.parse::<u64>().map_err(|_| format!("{k}: not an integer"));
        match k {
            "side" => side = Side::parse(v).map_err(|e| e.to_string())?,
            "min_sol" => min = Some(parse_units(v, 9).ok_or("min_sol: bad amount")?),
            "max_sol" => max = Some(parse_units(v, 9).ok_or("max_sol: bad amount")?),
            "min_lamports" => min = Some(num(v)?),
            "max_lamports" => max = Some(num(v)?),
            "xmr_per_sol" => rate = Some(parse_units(v, 12).ok_or("xmr_per_sol: bad amount")?),
            "rate_piconeros_per_sol" => rate = Some(num(v)?),
            "confs" => confs = u32::try_from(num(v)?).map_err(|_| "confs out of range")?,
            "t1" => t1 = num(v)?,
            "t2" => t2 = num(v)?,
            "ttl" => ttl = num(v)?,
            other => return Err(format!("unknown offer key `{other}`")),
        }
    }
    let mut offer_id = [0u8; 16];
    OsRng.fill_bytes(&mut offer_id);
    let t = OfferTerms {
        offer_id,
        maker,
        side,
        min_sol_lamports: min.ok_or("min_sol is required")?,
        max_sol_lamports: max.ok_or("max_sol is required")?,
        rate_piconeros_per_sol: rate.ok_or("xmr_per_sol is required")?,
        required_xmr_confs: confs,
        t1_window_slots: t1,
        t2_window_slots: t2,
        expires_at_unix: now.saturating_add(ttl),
    };
    otc_board::board::Board::validate_terms(&t, now).map_err(|e| e.to_string())?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_are_exact() {
        assert_eq!(parse_units("1", 9), Some(1_000_000_000));
        assert_eq!(parse_units("0.000000001", 9), Some(1));
        assert_eq!(parse_units("1.5", 9), Some(1_500_000_000));
        assert_eq!(parse_units(".25", 12), Some(250_000_000_000));
        assert_eq!(parse_units("0.0000000001", 9), None);
        assert_eq!(parse_units("1e3", 9), None);
        assert_eq!(parse_units("-1", 9), None);
        assert_eq!(parse_units("", 9), None);
        assert_eq!(parse_units("99999999999", 9), None);
    }

    #[test]
    fn spec_parses_and_validates() {
        let t = parse_offer_spec("side=XMR_TO_SOL,min_sol=1,max_sol=2.5,xmr_per_sol=0.45,confs=5,ttl=600", [7; 32], 1_000).unwrap();
        assert_eq!((t.min_sol_lamports, t.max_sol_lamports), (1_000_000_000, 2_500_000_000));
        assert_eq!(t.rate_piconeros_per_sol, 450_000_000_000);
        assert_eq!((t.required_xmr_confs, t.expires_at_unix), (5, 1_600));
        assert!(parse_offer_spec("min_sol=1,max_sol=2,xmr_per_sol=1,t1=10", [7; 32], 1_000).is_err());
        assert!(parse_offer_spec("min_sol=3,max_sol=2,xmr_per_sol=1", [7; 32], 1_000).is_err());
        assert!(parse_offer_spec("min_sol=1,max_sol=2,xmr_per_sol=1,ttl=999999999", [7; 32], 1_000).is_err());
        assert!(parse_offer_spec("min_sol=1,max_sol=2", [7; 32], 1_000).is_err());
        assert!(parse_offer_spec("min_sol=1,max_sol=2,xmr_per_sol=1,bogus=1", [7; 32], 1_000).is_err());
    }
}
