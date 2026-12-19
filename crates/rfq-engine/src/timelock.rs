use crate::{Error, Result};

/// Minimum `t1_claim_reveal_end - t1_cancel_start` (~10 min at 400 ms slots).
pub const MIN_CANCEL_WINDOW_SLOTS: u64 = 1_500;
/// Minimum `t2_slash_start - t1_claim_reveal_end` (~2 h): room to sweep Monero after a reveal.
pub const MIN_PUNISH_GAP_SLOTS: u64 = 18_000;
/// Bob must not broadcast `execute_refund` within this many slots of `t2_slash_start`,
/// or a slow-landing refund could race the slash path.
pub const BOB_REFUND_GUARD_SLOTS: u64 = 1_500;
/// Alice must not broadcast `finalize_claim` (the secret reveal) within this many slots of
/// `t1_claim_reveal_end`, nor `lock_claim` within this many slots of `t1_cancel_start`.
///
/// A reveal leaks the secret even if its transaction fails: failed transactions and RPC
/// preflight (simulation) still publish instruction data. So a reveal that lands late is
/// a free secret for the counterparty. Client rules that go with this guard:
/// - never bundle `lock_claim` with `finalize_claim` (or `lock_cancel` with
///   `execute_refund`) in one transaction;
/// - send the reveal only after the lock transaction is FINALIZED, not merely confirmed;
/// - preflight hands the secret to the RPC operator, so send reveals through a trusted
///   (ideally own) RPC.
pub const ALICE_REVEAL_GUARD_SLOTS: u64 = 300;
/// Monero ~120 s block / Solana ~400 ms slot.
pub const SLOTS_PER_XMR_CONF: u64 = 300;
/// Safety margin on top of the expected conf time (~10 min), absorbing Monero block-time
/// variance and RPC lag.
pub const DEFAULT_CONF_MARGIN_SLOTS: u64 = 1_500;

/// Expected Solana slots for `confs` Monero confirmations (mean block time; not a bound).
pub fn min_slots_for_confs(confs: u8) -> u64 {
    u64::from(confs) * SLOTS_PER_XMR_CONF
}

/// Escrow timelocks in Solana slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelockPlan {
    pub t1_cancel_start: u64,
    pub t1_claim_reveal_end: u64,
    pub t2_slash_start: u64,
}

impl TimelockPlan {
    /// Enforces `created_slot < t1_cancel_start < t1_claim_reveal_end < t2_slash_start`
    /// plus the minimum cancel window and punish gap.
    pub fn validate(&self, created_slot: u64) -> Result<()> {
        if created_slot >= self.t1_cancel_start {
            return Err(Error::Timelock("t1_cancel_start must be after created_slot"));
        }
        let cancel_window = self
            .t1_claim_reveal_end
            .checked_sub(self.t1_cancel_start)
            .ok_or(Error::Timelock("t1_claim_reveal_end before t1_cancel_start"))?;
        if cancel_window < MIN_CANCEL_WINDOW_SLOTS {
            return Err(Error::Timelock("cancel window shorter than 1_500 slots"));
        }
        let punish_gap = self
            .t2_slash_start
            .checked_sub(self.t1_claim_reveal_end)
            .ok_or(Error::Timelock("t2_slash_start before t1_claim_reveal_end"))?;
        // Implied by the 1_500 minimum; kept so the guard can never swallow the window.
        if cancel_window <= ALICE_REVEAL_GUARD_SLOTS {
            return Err(Error::Timelock("cancel window not longer than Alice reveal guard"));
        }
        if punish_gap < MIN_PUNISH_GAP_SLOTS {
            return Err(Error::Timelock("punish gap shorter than 18_000 slots"));
        }
        Ok(())
    }

    /// First slot at which Bob must no longer broadcast `execute_refund`.
    /// Saturates for an unvalidated plan; a validated plan never saturates.
    pub fn bob_refund_cutoff(&self) -> u64 {
        self.t2_slash_start.saturating_sub(BOB_REFUND_GUARD_SLOTS)
    }

    pub fn bob_may_broadcast_refund(&self, current_slot: u64) -> bool {
        current_slot < self.bob_refund_cutoff()
    }

    /// First slot at which Alice must no longer broadcast `finalize_claim`.
    /// Saturates for an unvalidated plan; a validated plan keeps it above `t1_cancel_start`.
    pub fn alice_finalize_cutoff(&self) -> u64 {
        self.t1_claim_reveal_end.saturating_sub(ALICE_REVEAL_GUARD_SLOTS)
    }

    /// Alice may send the reveal only once her claim lock is finalized and the reveal has
    /// [`ALICE_REVEAL_GUARD_SLOTS`] of headroom before `t1_claim_reveal_end`.
    pub fn alice_may_broadcast_finalize(
        &self,
        current_slot: u64,
        claim_lock_finalized: bool,
    ) -> bool {
        claim_lock_finalized && current_slot < self.alice_finalize_cutoff()
    }

    /// `lock_claim` must land well before `t1_cancel_start`, so Bob cannot race it with
    /// `lock_cancel`: true iff `current_slot + ALICE_REVEAL_GUARD_SLOTS < t1_cancel_start`.
    pub fn alice_may_broadcast_lock_claim(&self, current_slot: u64) -> bool {
        current_slot.saturating_add(ALICE_REVEAL_GUARD_SLOTS) < self.t1_cancel_start
    }

    /// The pre-cancel window (`created_slot .. t1_cancel_start`) is where the Monero lock
    /// must reach `confs` confirmations; require expected time plus `margin_slots`.
    pub fn check_conf_window(&self, created_slot: u64, confs: u8, margin_slots: u64) -> Result<()> {
        let window = self
            .t1_cancel_start
            .checked_sub(created_slot)
            .ok_or(Error::Timelock("t1_cancel_start before created_slot"))?;
        let need = min_slots_for_confs(confs)
            .checked_add(margin_slots)
            .ok_or(Error::Arithmetic)?;
        if window < need {
            return Err(Error::Timelock("t1 window too short for required Monero confs"));
        }
        Ok(())
    }
}
