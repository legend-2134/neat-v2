//! Hard config-enforced risk caps for the liquidity solver.

use crate::Error;

/// Default: 2.0 SOL max per fill.
pub const DEFAULT_MAX_FILL_SOL_LAMPORTS: u64 = 2_000_000_000;
/// Default: at most 2 concurrent active escrows.
pub const DEFAULT_MAX_CONCURRENT_ESCROWS: usize = 2;
/// Default: 10.0 SOL max daily volume.
pub const DEFAULT_MAX_DAILY_VOLUME_LAMPORTS: u64 = 10_000_000_000;
/// Default: 0.15 SOL untouched gas reserve.
pub const DEFAULT_MIN_SOL_RESERVE_LAMPORTS: u64 = 150_000_000;
/// Per-escrow rent (~0.0025 SOL) + tx fees buffer (~0.005 SOL conservative).
pub const DEFAULT_ESCROW_OVERHEAD_LAMPORTS: u64 = 5_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiskCaps {
    pub max_fill_sol_lamports: u64,
    pub max_concurrent_escrows: usize,
    pub max_daily_volume_lamports: u64,
    pub min_sol_reserve_lamports: u64,
    pub escrow_overhead_lamports: u64,
}

impl Default for RiskCaps {
    fn default() -> Self {
        RiskCaps {
            max_fill_sol_lamports: DEFAULT_MAX_FILL_SOL_LAMPORTS,
            max_concurrent_escrows: DEFAULT_MAX_CONCURRENT_ESCROWS,
            max_daily_volume_lamports: DEFAULT_MAX_DAILY_VOLUME_LAMPORTS,
            min_sol_reserve_lamports: DEFAULT_MIN_SOL_RESERVE_LAMPORTS,
            escrow_overhead_lamports: DEFAULT_ESCROW_OVERHEAD_LAMPORTS,
        }
    }
}

impl RiskCaps {
    pub fn validate(&self) -> Result<(), Error> {
        if self.max_fill_sol_lamports == 0 {
            return Err(Error::Config("MAX_FILL_SOL must be > 0".into()));
        }
        if self.max_concurrent_escrows == 0 {
            return Err(Error::Config("MAX_CONCURRENT_ESCROWS must be >= 1".into()));
        }
        if self.max_daily_volume_lamports < self.max_fill_sol_lamports {
            return Err(Error::Config("MAX_DAILY_VOLUME_SOL must be >= MAX_FILL_SOL".into()));
        }
        if self.min_sol_reserve_lamports == 0 {
            return Err(Error::Config("MIN_SOL_RESERVE must be > 0".into()));
        }
        Ok(())
    }

    /// Computes the maximum single-fill `sol_lamports` we can safely quote right now.
    /// Returns `0` when capacity is exhausted or the circuit breaker is open.
    pub fn effective_max_fill_lamports(&self, snap: &RiskSnapshot) -> u64 {
        if snap.circuit_open || snap.active_escrows >= self.max_concurrent_escrows {
            return 0;
        }
        let rem_daily = self
            .max_daily_volume_lamports
            .saturating_sub(snap.daily_volume_lamports);
        // Wallet balance already reflects funded escrows on-chain; `pending_unfunded_lamports`
        // accounts for adopted swaps whose `init_escrow` has not landed on-chain yet.
        let required_reserve = self
            .min_sol_reserve_lamports
            .saturating_add(self.escrow_overhead_lamports)
            .saturating_add(snap.pending_unfunded_lamports);
        let available_sol = snap.wallet_balance_lamports.saturating_sub(required_reserve);
        self.max_fill_sol_lamports.min(rem_daily).min(available_sol)
    }

    /// Checks whether adopting a new fill of `sol_lamports` complies with every hard cap.
    pub fn check_new_fill(&self, snap: &RiskSnapshot, sol_lamports: u64) -> Result<(), RiskRejection> {
        if snap.circuit_open {
            return Err(RiskRejection::CircuitBreakerOpen);
        }
        if sol_lamports == 0 {
            return Err(RiskRejection::ZeroAmount);
        }
        if sol_lamports > self.max_fill_sol_lamports {
            return Err(RiskRejection::ExceedsMaxFill {
                requested: sol_lamports,
                cap: self.max_fill_sol_lamports,
            });
        }
        if snap.active_escrows >= self.max_concurrent_escrows {
            return Err(RiskRejection::MaxConcurrentEscrows {
                active: snap.active_escrows,
                cap: self.max_concurrent_escrows,
            });
        }
        let new_daily = snap.daily_volume_lamports.saturating_add(sol_lamports);
        if new_daily > self.max_daily_volume_lamports {
            return Err(RiskRejection::ExceedsDailyVolume {
                would_be: new_daily,
                cap: self.max_daily_volume_lamports,
            });
        }
        let needed = sol_lamports
            .saturating_add(self.min_sol_reserve_lamports)
            .saturating_add(self.escrow_overhead_lamports)
            .saturating_add(snap.pending_unfunded_lamports);
        if snap.wallet_balance_lamports < needed {
            return Err(RiskRejection::InsufficientSolReserve {
                balance: snap.wallet_balance_lamports,
                needed,
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiskSnapshot {
    pub circuit_open: bool,
    pub active_escrows: usize,
    /// SOL committed to swaps adopted in SQLite whose `init_escrow` is not yet confirmed on-chain.
    pub pending_unfunded_lamports: u64,
    pub daily_volume_lamports: u64,
    pub wallet_balance_lamports: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RiskRejection {
    #[error("oracle circuit breaker is open")]
    CircuitBreakerOpen,
    #[error("zero fill amount")]
    ZeroAmount,
    #[error("fill {requested} lamports exceeds MAX_FILL_SOL ({cap})")]
    ExceedsMaxFill { requested: u64, cap: u64 },
    #[error("active escrows {active} reached MAX_CONCURRENT_ESCROWS ({cap})")]
    MaxConcurrentEscrows { active: usize, cap: usize },
    #[error("daily volume {would_be} lamports would exceed MAX_DAILY_VOLUME_SOL ({cap})")]
    ExceedsDailyVolume { would_be: u64, cap: u64 },
    #[error("SOL balance {balance} < needed {needed} (fill + pending + reserve + overhead)")]
    InsufficientSolReserve { balance: u64, needed: u64 },
}

/// Pure UTC `YYYY-MM-DD` date key from unix seconds (Howard Hinnant civil-from-days algorithm).
pub fn utc_date_key(unix_secs: u64) -> String {
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}
