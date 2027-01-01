import NeatV2.Constants

namespace NeatV2

/-!
# Neat m372 v3.10.0 Monero Mode B Reservation Ledger & Unified Nexus Cover Formal Verification

Zero-`sorry`, zero-custom-`axiom` Lean 4 machine-checked proofs (red-team hardened):
1. `SealedBridgeLedger` (`crates/neat-xmr-rofl/src/drivers.rs`):
   - Separate `(xmrBal, ltcBal)` multi-job state-transition solvency invariant across combined
     entry-bridge + Mode B exit-LTC reservations (`reservedBridge + reservedExitLtc`) and XMR reservations (`reservedXmr`).
   - `xmr_op_in_flight` mutex strictly serializing concurrent BasicSwap XMR withdrawals / bids.
2. Unified `m374 v4.8.x` & `m372 v3.10.0` Oasis Sapphire `batchFinalize` cover emitter
   (`XMR_BATCH_FINALIZE_MAX_ITEMS = 8`, `FIXED_BATCH_FINALIZE_GAS_LIMIT = 1_650_000`, `padGas(8) = 1_400_000`):
   - Emitted batch length is identically `8` AND pad gas `1_400_000` fits strictly inside the fixed `1_650_000` gas limit.
-/

structure XmrJobEntry where
  jobId : Nat
  reservedXmr : Nat
  reservedEntryLtc : Nat
  reservedExitLtc : Nat
  xmrOpInFlight : Bool
  deriving DecidableEq, Repr

structure SharedWalletState where
  xmrBal : Nat
  ltcBal : Nat
  entries : List XmrJobEntry
  deriving DecidableEq, Repr

def entryTotalLtc (e : XmrJobEntry) : Nat :=
  e.reservedEntryLtc + e.reservedExitLtc

def totalReservedXmr (entries : List XmrJobEntry) : Nat :=
  (entries.map (fun e => e.reservedXmr)).sum

def totalReservedLtc (entries : List XmrJobEntry) : Nat :=
  (entries.map entryTotalLtc).sum

/-- Exact model of `drivers.rs::total_reserved_xmr_for_other_jobs_scoped`. -/
def reservedXmrByOthers (myId : Nat) (entries : List XmrJobEntry) : Nat :=
  ((entries.filter (fun e => decide (e.jobId ≠ myId))).map (fun e => e.reservedXmr)).sum

/-- Exact model of `drivers.rs::total_reserved_bridge_for_other_jobs_scoped` (combined entry + Mode B exit LTC). -/
def reservedLtcByOthers (myId : Nat) (entries : List XmrJobEntry) : Nat :=
  ((entries.filter (fun e => decide (e.jobId ≠ myId))).map entryTotalLtc).sum

/-- Exact model of `drivers.rs::has_active_xmr_op_scoped`. -/
def hasOtherXmrOpInFlight (myId : Nat) (entries : List XmrJobEntry) : Bool :=
  entries.any (fun e => decide (e.jobId ≠ myId) && e.xmrOpInFlight)

/-- State-transition: job `myId` spends `xmrSpend` and `ltcSpend` only if each is bounded by
    wallet balance minus all OTHER jobs' reservations, clearing its own reservations upon spend. -/
def clearJobReservations (myId : Nat) (entries : List XmrJobEntry) : List XmrJobEntry :=
  entries.filter (fun e => decide (e.jobId ≠ myId))

def execJobSpend (st : SharedWalletState) (myId xmrSpend ltcSpend : Nat) : Option SharedWalletState :=
  let otherXmr := reservedXmrByOthers myId st.entries
  let otherLtc := reservedLtcByOthers myId st.entries
  if xmrSpend + otherXmr ≤ st.xmrBal ∧ ltcSpend + otherLtc ≤ st.ltcBal then
    some {
      xmrBal := st.xmrBal - xmrSpend,
      ltcBal := st.ltcBal - ltcSpend,
      entries := clearJobReservations myId st.entries
    }
  else
    none

/-- Multi-job solvency invariant: both shared wallets hold enough balance to cover every active job's reservation. -/
def walletSolvent (st : SharedWalletState) : Prop :=
  totalReservedXmr st.entries ≤ st.xmrBal ∧ totalReservedLtc st.entries ≤ st.ltcBal

/-- Theorem 42 (XMR-P0-1, H-2 Hardened): Multi-job inductive solvency preservation over separate
    `(xmrBal, ltcBal)` wallets covering BOTH entry-bridge LTC and Mode B exit LTC reservations —
    any admitted `execJobSpend` step strictly preserves `walletSolvent` for all remaining sibling jobs! -/
theorem xmr_ledger_no_cross_job_theft
    (st st' : SharedWalletState) (myId xmrSpend ltcSpend : Nat)
    (hStep : execJobSpend st myId xmrSpend ltcSpend = some st') :
    walletSolvent st' ∧
    st'.xmrBal ≥ reservedXmrByOthers myId st.entries ∧
    st'.ltcBal ≥ reservedLtcByOthers myId st.entries := by
  unfold execJobSpend walletSolvent totalReservedXmr totalReservedLtc
    reservedXmrByOthers reservedLtcByOthers clearJobReservations at *
  simp only [Option.ite_none_right_eq_some, Option.some.injEq] at hStep
  rcases hStep with ⟨⟨hx, hl⟩, rfl⟩
  dsimp only
  refine ⟨⟨?_, ?_⟩, ?_, ?_⟩ <;> omega

/-- Theorem 43 (XMR-P0-2): If ANY sibling active job (`e.jobId ≠ myId`) holds `xmrOpInFlight = true`,
    `hasOtherXmrOpInFlight myId entries = true`, strictly serializing concurrent BasicSwap XMR ops. -/
theorem xmr_inflight_lock_serializes_churn
    (myId : Nat) (entries : List XmrJobEntry) (other : XmrJobEntry)
    (hMem : other ∈ entries)
    (hOther : other.jobId ≠ myId)
    (hInFlight : other.xmrOpInFlight = true) :
    hasOtherXmrOpInFlight myId entries = true := by
  unfold hasOtherXmrOpInFlight
  rw [List.any_eq_true]
  exact ⟨other, hMem, by simp [hOther, hInFlight]⟩

/-- Exact model of unified `m374 v4.8.x` & `m372 v3.10.0` Nexus `batchFinalize` dummy padding
    and `NeatXmrJobQueue.sol` / `NeatZecJobQueue.sol` `padGas` target (`200k + n * 150k`). -/
def NEXUS_BATCH_FINALIZE_FIXED_SIZE : Nat := 8
def NEXUS_BATCH_FINALIZE_FIXED_GAS_LIMIT : Nat := 1_650_000

def padGasTarget (batchItems : Nat) : Nat :=
  200_000 + batchItems * 150_000

def paddedBatchFinalizeShape (realCount : Nat) : Nat × Nat :=
  let clampedReal := Nat.min realCount NEXUS_BATCH_FINALIZE_FIXED_SIZE
  let dummyCount := NEXUS_BATCH_FINALIZE_FIXED_SIZE - clampedReal
  (clampedReal, dummyCount)

/-- Theorem 44 (M-4 Hardened): For EVERY queue depth `realCount`, the emitted Oasis Sapphire
    `batchFinalize` call ALWAYS carries identically `real + dummy = 8` items, with constant
    Solidity pad-gas target `1_400_000` strictly below `FIXED_BATCH_FINALIZE_GAS_LIMIT (1_650_000)`
    (leaving `250_000` gas headroom for base tx + calldata). -/
theorem nexus_padded_batch_finalize_constant_size (realCount : Nat) :
    let (r, d) := paddedBatchFinalizeShape realCount
    r + d = NEXUS_BATCH_FINALIZE_FIXED_SIZE ∧
    r ≤ NEXUS_BATCH_FINALIZE_FIXED_SIZE ∧
    padGasTarget (r + d) = 1_400_000 ∧
    padGasTarget (r + d) + 250_000 = NEXUS_BATCH_FINALIZE_FIXED_GAS_LIMIT ∧
    (realCount ≤ NEXUS_BATCH_FINALIZE_FIXED_SIZE → r = realCount) := by
  unfold paddedBatchFinalizeShape padGasTarget
    NEXUS_BATCH_FINALIZE_FIXED_SIZE NEXUS_BATCH_FINALIZE_FIXED_GAS_LIMIT
  have hle : Nat.min realCount 8 ≤ 8 := Nat.min_le_right _ _
  have hsum : Nat.min realCount 8 + (8 - Nat.min realCount 8) = 8 := by omega
  refine ⟨hsum, hle, ?_, ?_, ?_⟩
  · rw [hsum]
  · rw [hsum]
  · intro h
    exact Nat.min_eq_left h

end NeatV2
