use crate::{Error, Result};

/// Basis-point denominator.
pub const BPS_DENOM: u128 = 10_000;
/// Protocol all-in ceiling (maker fee + router fee). Undercuts a 1% "private mode" by ~3x.
pub const MAX_ALL_IN_BPS: u16 = 35;
/// Default router fee.
pub const DEFAULT_ROUTER_FEE_BPS: u16 = 0;
/// Largest router fee a router may charge.
pub const MAX_ROUTER_FEE_BPS: u16 = 5;

/// All-in cost in bps of a fill: maker fee plus router fee. Errors above [`MAX_ALL_IN_BPS`].
pub fn all_in_bps(maker_fee_bps: u16, router_fee_bps: u16) -> Result<u16> {
    if router_fee_bps > MAX_ROUTER_FEE_BPS {
        return Err(Error::RouterFeeTooHigh(router_fee_bps));
    }
    let total = u32::from(maker_fee_bps) + u32::from(router_fee_bps);
    if total > u32::from(MAX_ALL_IN_BPS) {
        return Err(Error::FeeAboveCap { fee_bps: total, cap_bps: MAX_ALL_IN_BPS });
    }
    // total <= 35, always fits.
    Ok(total as u16)
}
