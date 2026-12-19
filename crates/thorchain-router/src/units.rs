//! Native <-> THORChain (1e8) unit conversions.
//!
//! Rounding rules (mirroring Bifrost):
//! * native -> 1e8 always rounds DOWN (SOL scanner `convertLamportsToTHORChain` is
//!   `lamports / 10`; the XMR scanner divides piconero by 10_000). This is what THORChain
//!   will credit for a send, so dust checks must be done on the floored value.
//! * 1e8 -> native is an exact multiplication (checked for u64 overflow).
//! * When deciding what the user sends, convert the intended 1e8 amount to native with
//!   the exact multiply, or snap a native amount DOWN to the 1e8 grid with
//!   `floor_*_to_thor_grid`, so the user never sends sub-unit remainder THORChain ignores.

use crate::error::{Error, Result};

pub const THOR_DECIMALS: u32 = 8;
pub const SOL_DECIMALS: u32 = 9;
pub const XMR_DECIMALS: u32 = 12;
/// 1e9 / 1e8.
pub const LAMPORTS_PER_THOR_UNIT: u64 = 10;
/// 1e12 / 1e8.
pub const PICONEROS_PER_THOR_UNIT: u64 = 10_000;

/// Upstream `common.Chain.DustThreshold()` values, in 1e8 units (fallbacks only: always
/// prefer the live `dust_threshold` from inbound_addresses / the quote).
pub const SOL_DUST_THRESHOLD_1E8: u128 = 100_000;
pub const XMR_DUST_THRESHOLD_1E8: u128 = 10_000;

/// Floors: 15 lamports -> 1.
pub fn lamports_to_thor_1e8(lamports: u64) -> u128 {
    u128::from(lamports / LAMPORTS_PER_THOR_UNIT)
}

/// Exact: 1 -> 10 lamports. Errors if the result does not fit in u64.
pub fn thor_1e8_to_lamports(amount_1e8: u128) -> Result<u64> {
    let v = amount_1e8.checked_mul(u128::from(LAMPORTS_PER_THOR_UNIT)).ok_or(Error::Overflow)?;
    u64::try_from(v).map_err(|_| Error::Overflow)
}

/// Floors: 19_999 piconero -> 1.
pub fn piconeros_to_thor_1e8(piconeros: u64) -> u128 {
    u128::from(piconeros / PICONEROS_PER_THOR_UNIT)
}

/// Exact: 1 -> 10_000 piconero. Errors if the result does not fit in u64.
pub fn thor_1e8_to_piconeros(amount_1e8: u128) -> Result<u64> {
    let v = amount_1e8.checked_mul(u128::from(PICONEROS_PER_THOR_UNIT)).ok_or(Error::Overflow)?;
    u64::try_from(v).map_err(|_| Error::Overflow)
}

/// Largest lamport amount <= `lamports` that is an exact multiple of one 1e8 unit.
pub fn floor_lamports_to_thor_grid(lamports: u64) -> u64 {
    lamports - lamports % LAMPORTS_PER_THOR_UNIT
}

/// Largest piconero amount <= `piconeros` that is an exact multiple of one 1e8 unit.
pub fn floor_piconeros_to_thor_grid(piconeros: u64) -> u64 {
    piconeros - piconeros % PICONEROS_PER_THOR_UNIT
}

/// Bifrost ignores an inbound whose floored 1e8 amount is `< dust`; so `amount >= dust` passes.
pub fn ensure_not_dust(amount_1e8: u128, dust_1e8: u128) -> Result<()> {
    if amount_1e8 < dust_1e8 || amount_1e8 == 0 {
        return Err(Error::BelowDust { amount_1e8, dust_1e8 });
    }
    Ok(())
}

/// Floors a lamport send to 1e8 and rejects it if THORChain would treat it as dust.
pub fn lamports_send_checked(lamports: u64, dust_1e8: u128) -> Result<u128> {
    let a = lamports_to_thor_1e8(lamports);
    ensure_not_dust(a, dust_1e8)?;
    Ok(a)
}

/// Floors a piconero send to 1e8 and rejects it if THORChain would treat it as dust.
pub fn piconeros_send_checked(piconeros: u64, dust_1e8: u128) -> Result<u128> {
    let a = piconeros_to_thor_1e8(piconeros);
    ensure_not_dust(a, dust_1e8)?;
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lamports_roundtrip_and_floor() {
        for (lam, thor) in [(0u64, 0u128), (1, 0), (9, 0), (10, 1), (11, 1), (19, 1), (20, 2), (1_000_000_000, 100_000_000)] {
            assert_eq!(lamports_to_thor_1e8(lam), thor, "lamports {lam}");
        }
        assert_eq!(lamports_to_thor_1e8(u64::MAX), u128::from(u64::MAX / 10));
        for thor in [0u128, 1, 7, 100_000, 100_000_000, 123_456_789] {
            let lam = thor_1e8_to_lamports(thor).unwrap();
            assert_eq!(lam, u64::try_from(thor * 10).unwrap());
            assert_eq!(lamports_to_thor_1e8(lam), thor);
        }
        // Largest convertible value and the first that overflows.
        let max = u128::from(u64::MAX / 10);
        assert_eq!(thor_1e8_to_lamports(max).unwrap(), u64::MAX - u64::MAX % 10);
        assert_eq!(thor_1e8_to_lamports(max + 1), Err(Error::Overflow));
        assert_eq!(thor_1e8_to_lamports(u128::MAX), Err(Error::Overflow));
    }

    #[test]
    fn piconeros_roundtrip_and_floor() {
        for (p, thor) in [(0u64, 0u128), (1, 0), (9_999, 0), (10_000, 1), (19_999, 1), (20_000, 2), (1_000_000_000_000, 100_000_000)] {
            assert_eq!(piconeros_to_thor_1e8(p), thor, "piconeros {p}");
        }
        for thor in [0u128, 1, 10_000, 100_000_000, 987_654_321] {
            let p = thor_1e8_to_piconeros(thor).unwrap();
            assert_eq!(u128::from(p), thor * 10_000);
            assert_eq!(piconeros_to_thor_1e8(p), thor);
        }
        let max = u128::from(u64::MAX / 10_000);
        assert!(thor_1e8_to_piconeros(max).is_ok());
        assert_eq!(thor_1e8_to_piconeros(max + 1), Err(Error::Overflow));
    }

    #[test]
    fn grid_snapping_never_rounds_up() {
        for l in [0u64, 1, 9, 10, 11, 99, 1_000_000_007, u64::MAX] {
            let g = floor_lamports_to_thor_grid(l);
            assert!(g <= l && g.is_multiple_of(10) && l - g < 10);
            assert_eq!(lamports_to_thor_1e8(g), lamports_to_thor_1e8(l));
        }
        for p in [0u64, 1, 9_999, 10_000, 10_001, 123_456_789_012, u64::MAX] {
            let g = floor_piconeros_to_thor_grid(p);
            assert!(g <= p && g.is_multiple_of(10_000) && p - g < 10_000);
            assert_eq!(piconeros_to_thor_1e8(g), piconeros_to_thor_1e8(p));
        }
    }

    #[test]
    fn dust_uses_floored_value() {
        // SOL dust is 100_000 (1e8) = 1_000_000 lamports.
        assert!(lamports_send_checked(1_000_000, SOL_DUST_THRESHOLD_1E8).is_ok());
        // 999_999 lamports floors to 99_999 < dust even though it is "almost" dust.
        assert_eq!(
            lamports_send_checked(999_999, SOL_DUST_THRESHOLD_1E8),
            Err(Error::BelowDust { amount_1e8: 99_999, dust_1e8: 100_000 })
        );
        assert!(lamports_send_checked(1_000_009, SOL_DUST_THRESHOLD_1E8).is_ok());
        // XMR dust is 10_000 (1e8) = 1e8 piconero.
        assert!(piconeros_send_checked(100_000_000, XMR_DUST_THRESHOLD_1E8).is_ok());
        assert!(piconeros_send_checked(99_999_999, XMR_DUST_THRESHOLD_1E8).is_err());
        // Zero is always rejected, even with a zero dust threshold.
        assert!(ensure_not_dust(0, 0).is_err());
        assert!(ensure_not_dust(1, 0).is_ok());
    }
}
