import NeatV2.Constants
import NeatV2.RailgunSolvency
import NeatV2.StateMachine

namespace NeatV2

/-!
  # Neat v2.2 Chained Multi-Wallet Randomized Split Formal Verification

  Proves 5 core safety, solvency, compliance, and isolation theorems for 1-deposit → N-wallet
  chained Railgun `01x02` unshields with randomized percentage allocations and staggered exit times:
  1. `chained_unshield_solvency` — Inductive conservation & per-leg funding across N chained unshields.
  2. `split_sum_exact_and_positive` — Randomized weight allocator preserves exact sum & floor bounds.
  3. `staggered_schedule_monotone_and_above_dwell` — Every staggered leg obeys the >= 3600s PPOI floor.
  4. `multi_leg_ppoi_fail_closed` — Flagged/unattested deposits execute 0 exit legs (strictly abort).
  5. `multi_leg_eoa_and_nonce_isolation` — Distinct per-leg exitEOAs, nonces, and digests prevent
     cross-leg replay and origin-address collisions.
-/

/-- Total gross Railgun unshield value required across a chain of N net-tranche legs. -/
def totalGrossUnshield : List Nat → Nat
  | [] => 0
  | leg :: rest => grossUnshieldForTranche leg + totalGrossUnshield rest

/-- Total Railgun 25 bps unshield fees paid across all N legs. -/
def totalUnshieldFees : List Nat → Nat
  | [] => 0
  | leg :: rest => railgunFee (grossUnshieldForTranche leg) + totalUnshieldFees rest

/-- Total net USDC delivered to all N `exitEOA`s across the chain. -/
def totalNetUnshield : List Nat → Nat
  | [] => 0
  | leg :: rest => railgunNetAfterFee (grossUnshieldForTranche leg) + totalNetUnshield rest

/-- Execute N sequential `01x02` unshields starting from `rem`, returning the final private change. -/
def execChainedChange (rem : Nat) : List Nat → Nat
  | [] => rem
  | leg :: rest => execChainedChange (rem - grossUnshieldForTranche leg) rest

/-- Predicate: every leg's net unshield output is >= its requested tranche. -/
def allLegsFunded : List Nat → Prop
  | [] => True
  | leg :: rest => railgunNetAfterFee (grossUnshieldForTranche leg) ≥ leg ∧ allLegsFunded rest

private theorem execChainedChange_eq (rem : Nat) (legs : List Nat)
    (hSolvent : rem ≥ totalGrossUnshield legs) :
    execChainedChange rem legs = rem - totalGrossUnshield legs := by
  induction legs generalizing rem with
  | nil =>
      simp [execChainedChange, totalGrossUnshield]
  | cons leg rest ih =>
      simp only [execChainedChange, totalGrossUnshield] at hSolvent ⊢
      have hRest : rem - grossUnshieldForTranche leg ≥ totalGrossUnshield rest := by omega
      rw [ih (rem - grossUnshieldForTranche leg) hRest]
      omega

private theorem chained_unshield_solvency_aux (postShieldValue : Nat) (legs : List Nat)
    (hSolvent : postShieldValue ≥ totalGrossUnshield legs) :
    totalNetUnshield legs + totalUnshieldFees legs + (postShieldValue - totalGrossUnshield legs) =
      postShieldValue ∧
    allLegsFunded legs := by
  induction legs generalizing postShieldValue with
  | nil =>
      simp [totalNetUnshield, totalUnshieldFees, totalGrossUnshield, allLegsFunded]
  | cons leg rest ih =>
      simp only [totalNetUnshield, totalUnshieldFees, totalGrossUnshield, allLegsFunded] at hSolvent ⊢
      have hSingle := unshield_change_solvency (grossUnshieldForTranche leg) leg (Nat.le_refl _)
      dsimp at hSingle
      have hRestSolvent : postShieldValue - grossUnshieldForTranche leg ≥ totalGrossUnshield rest := by
        omega
      have hRest := ih (postShieldValue - grossUnshieldForTranche leg) hRestSolvent
      constructor
      · omega
      · exact ⟨hSingle.2, hRest.2⟩

/-- Theorem 13 (Chained Multi-Leg Conservation & Solvency):
    For ANY number of destination wallets `legs : List Nat` and any initial shielded note
    `postShieldValue ≥ totalGrossUnshield legs`, executing N chained `01x02` unshields
    (each spending the prior private change UTXO) strictly conserves USDC across every hop
    (`totalNetUnshield + totalUnshieldFees + finalChange = postShieldValue`), funds every single
    wallet with `>= leg_i`, and leaves exact non-negative `finalChange`. -/
theorem chained_unshield_solvency (postShieldValue : Nat) (legs : List Nat)
    (hSolvent : postShieldValue ≥ totalGrossUnshield legs) :
    totalNetUnshield legs + totalUnshieldFees legs + execChainedChange postShieldValue legs =
      postShieldValue ∧
    allLegsFunded legs := by
  rw [execChainedChange_eq postShieldValue legs hSolvent]
  exact chained_unshield_solvency_aux postShieldValue legs hSolvent

/-- Sum of a list of natural numbers. -/
def sumList : List Nat → Nat
  | [] => 0
  | x :: xs => x + sumList xs

/-- Exact floor-plus-remainder randomized weight allocator:
    Every wallet `i` receives `minLeg + floor(distributable * w_i / totalWeight)`, and the final
    wallet absorbs the exact integer rounding remainder so `sum == total` with zero dust loss. -/
def allocateRemainderAux (remDist remWeight minLeg : Nat) : List Nat → List Nat
  | [] => []
  | [_] => [minLeg + remDist]
  | w :: rest =>
      let share := (remDist * w) / remWeight
      (minLeg + share) :: allocateRemainderAux (remDist - share) (remWeight - w) minLeg rest

def allocateRandomizedSplit (total minLeg : Nat) (weights : List Nat) : List Nat :=
  let baseTotal := minLeg * weights.length
  let dist := total - baseTotal
  allocateRemainderAux dist (sumList weights) minLeg weights

private theorem share_le_remDist (remDist w remWeight : Nat) (hw : w ≤ remWeight) :
    (remDist * w) / remWeight ≤ remDist := by
  by_cases h0 : remWeight = 0
  · subst h0; simp
  · have hpos : 0 < remWeight := Nat.pos_of_ne_zero h0
    have hmul : remDist * w ≤ remDist * remWeight := Nat.mul_le_mul_left remDist hw
    calc
      (remDist * w) / remWeight ≤ (remDist * remWeight) / remWeight := Nat.div_le_div_right hmul
      _ = remDist := Nat.mul_div_cancel remDist hpos

private theorem allocateRemainderAux_props (remDist minLeg : Nat) (weights : List Nat)
    (hne : weights ≠ []) :
    sumList (allocateRemainderAux remDist (sumList weights) minLeg weights) =
      minLeg * weights.length + remDist ∧
    (∀ a, a ∈ allocateRemainderAux remDist (sumList weights) minLeg weights → a ≥ minLeg) := by
  induction weights generalizing remDist with
  | nil => contradiction
  | cons w rest ih =>
      cases rest with
      | nil =>
          simp [allocateRemainderAux, sumList]
      | cons w2 rest2 =>
          have hRestNe : w2 :: rest2 ≠ [] := by simp
          simp only [allocateRemainderAux, sumList, List.length_cons]
          have hSubW : w + (w2 + sumList rest2) - w = w2 + sumList rest2 := Nat.add_sub_cancel_left w _
          rw [hSubW]
          have hShareLe : (remDist * w) / (w + (w2 + sumList rest2)) ≤ remDist :=
            share_le_remDist remDist w (w + (w2 + sumList rest2)) (by omega)
          have hRec :=
            ih (remDist - (remDist * w) / (w + (w2 + sumList rest2))) hRestNe
          simp only [sumList, List.length_cons] at hRec
          constructor
          · have hSumRec := hRec.1
            have hLen : minLeg * (rest2.length + 1 + 1) = minLeg + minLeg * (rest2.length + 1) := by
              rw [Nat.mul_succ]; omega
            rw [hSumRec, hLen]
            omega
          · intro a ha
            simp only [List.mem_cons] at ha
            cases ha with
            | inl hEq => rw [hEq]; exact Nat.le_add_right minLeg _
            | inr hIn => exact hRec.2 a hIn

/-- Theorem 14 (Randomized Percentage Allocation Exactness & Positivity):
    For any non-empty wallet list (`weights ≠ []`) and any `total ≥ minLeg * weights.length`,
    `allocateRandomizedSplit` partitions `total` with zero rounding loss (`sumList allocs = total`),
    guarantees every wallet receives `>= minLeg`, and no wallet exceeds `total`. -/
theorem split_sum_exact_and_positive (total minLeg : Nat) (weights : List Nat)
    (hne : weights ≠ [])
    (hEnough : total ≥ minLeg * weights.length) :
    let allocs := allocateRandomizedSplit total minLeg weights
    sumList allocs = total ∧
    (∀ a, a ∈ allocs → a ≥ minLeg) ∧
    (∀ a, a ∈ allocs → a ≤ total) := by
  dsimp [allocateRandomizedSplit]
  have hAux := allocateRemainderAux_props (total - minLeg * weights.length) minLeg weights hne
  have hSum : sumList (allocateRemainderAux (total - minLeg * weights.length) (sumList weights) minLeg weights) = total := by
    omega
  refine ⟨hSum, hAux.2, ?_⟩
  intro a ha
  have hMemLe : ∀ (xs : List Nat), a ∈ xs → a ≤ sumList xs := by
    intro xs
    induction xs with
    | nil => intro h; cases h
    | cons y ys ihy =>
        intro h
        simp only [List.mem_cons] at h
        simp only [sumList]
        cases h with
        | inl heq => omega
        | inr hin => have := ihy hin; omega
  have hLe := hMemLe _ ha
  omega

/-- Build cumulative staggered exit timestamps: `t_0 = baseTs`, `t_{k+1} = t_k + delay_k`. -/
def buildStaggeredSchedule (baseTs : Nat) : List Nat → List Nat
  | [] => [baseTs]
  | d :: rest => baseTs :: buildStaggeredSchedule (baseTs + d) rest

/-- Predicate: every timestamp in a schedule is >= `floor`. -/
def allAtLeast (floor : Nat) : List Nat → Prop
  | [] => True
  | t :: rest => t ≥ floor ∧ allAtLeast floor rest

/-- Predicate: a schedule is monotonically non-decreasing. -/
def isMonotone : List Nat → Prop
  | [] => True
  | [_] => True
  | a :: b :: rest => a ≤ b ∧ isMonotone (b :: rest)

/-- Theorem 15 (Staggered Multi-Wallet Exit Schedule Monotonicity & Mandatory PPOI Dwell Floor):
    If the initial exit time satisfies `baseTs ≥ shieldBlockTs + MIN_DWELL_SECS`, then for ANY
    sequence of non-negative randomized inter-wallet delays, the staggered schedule is monotonically
    non-decreasing and EVERY wallet's exit strictly respects the 3600s Railgun PPOI dwell floor. -/
theorem staggered_schedule_monotone_and_above_dwell
    (shieldBlockTs baseTs : Nat) (delays : List Nat)
    (hFloor : baseTs ≥ shieldBlockTs + MIN_DWELL_SECS) :
    let sched := buildStaggeredSchedule baseTs delays
    isMonotone sched ∧ allAtLeast (shieldBlockTs + MIN_DWELL_SECS) sched := by
  dsimp
  induction delays generalizing baseTs with
  | nil =>
      simp [buildStaggeredSchedule, isMonotone, allAtLeast, hFloor]
  | cons d rest ih =>
      have hNextFloor : baseTs + d ≥ shieldBlockTs + MIN_DWELL_SECS := by omega
      have hRec := ih (baseTs + d) hNextFloor
      cases rest with
      | nil =>
          simp only [buildStaggeredSchedule, isMonotone, allAtLeast]
          refine ⟨⟨by omega, trivial⟩, hFloor, hNextFloor, trivial⟩
      | cons d2 rest2 =>
          simp only [buildStaggeredSchedule, isMonotone, allAtLeast] at hRec ⊢
          exact ⟨⟨by omega, hRec.1⟩, hFloor, hRec.2⟩

/-- Multi-leg state machine tracking N chained exits under one shared Railgun PPOI gate. -/
structure MultiLegState where
  totalLegs : Nat
  executedLegs : Nat
  ppoiStatus : PpoiStatus
  phase : JobPhase
  deriving DecidableEq, Repr

inductive MultiStep : MultiLegState → MultiLegState → Prop where
  | shield {s : MultiLegState} :
      s.phase = JobPhase.Pending →
      MultiStep s { s with phase := JobPhase.Shielded }
  | enterDwell {s : MultiLegState} :
      s.phase = JobPhase.Shielded →
      MultiStep s { s with phase := JobPhase.Dwelling }
  | executeCleanLeg {s : MultiLegState} :
      s.phase = JobPhase.Dwelling →
      s.ppoiStatus = PpoiStatus.Clean →
      s.executedLegs < s.totalLegs →
      MultiStep s {
        s with
          executedLegs := s.executedLegs + 1
          phase := if s.executedLegs + 1 = s.totalLegs then JobPhase.Completed else JobPhase.Dwelling
      }
  | abortToOrigin {s : MultiLegState} :
      s.phase = JobPhase.Dwelling →
      (s.ppoiStatus = PpoiStatus.Flagged ∨ s.ppoiStatus = PpoiStatus.Unattested) →
      MultiStep s { s with phase := JobPhase.AbortedToOrigin }

inductive MultiReachable (totalLegs : Nat) (ppoi : PpoiStatus) : MultiLegState → Prop where
  | init : MultiReachable totalLegs ppoi
      { totalLegs := totalLegs, executedLegs := 0, ppoiStatus := ppoi, phase := JobPhase.Pending }
  | step {s s' : MultiLegState} :
      MultiReachable totalLegs ppoi s →
      MultiStep s s' →
      MultiReachable totalLegs ppoi s'

/-- Theorem 16 (Multi-Leg Fail-Closed PPOI Compliance Gate):
    If `ppoi ∈ {Flagged, Unattested}`, ZERO legs can ever execute `NeatExitRouter.executeWithAuth`
    (`s.executedLegs = 0`) and `JobPhase.Completed` is provably unreachable across all traces. -/
theorem multi_leg_ppoi_fail_closed (totalLegs : Nat) (ppoi : PpoiStatus) (s : MultiLegState)
    (hBadPpoi : ppoi = PpoiStatus.Flagged ∨ ppoi = PpoiStatus.Unattested)
    (hReach : MultiReachable totalLegs ppoi s) :
    s.executedLegs = 0 ∧ s.ppoiStatus = ppoi ∧ s.phase ≠ JobPhase.Completed := by
  induction hReach with
  | init =>
      refine ⟨rfl, rfl, ?_⟩
      intro h; cases h
  | step _ hStep ih =>
      rcases ih with ⟨hZero, hPpoi, _⟩
      cases hStep with
      | shield _ =>
          refine ⟨hZero, hPpoi, ?_⟩
          intro h; cases h
      | enterDwell _ =>
          refine ⟨hZero, hPpoi, ?_⟩
          intro h; cases h
      | executeCleanLeg _ hClean _ =>
          rw [hPpoi] at hClean
          cases hBadPpoi with
          | inl hf => rw [hf] at hClean; cases hClean
          | inr hu => rw [hu] at hClean; cases hClean
      | abortToOrigin _ _ =>
          refine ⟨hZero, hPpoi, ?_⟩
          intro h; cases h

/-- Per-leg cryptographic identity tuple `(exitEOA, authNonce, intentDigest)`. -/
structure LegIdentity where
  exitEOA : Nat
  authNonce : Nat
  intentDigest : Nat
  deriving DecidableEq, Repr

private theorem nodup_getElem_ne {α : Type} :
    ∀ (xs : List α), xs.Nodup →
      ∀ i j (hi : i < xs.length) (hj : j < xs.length), i ≠ j → xs[i]'hi ≠ xs[j]'hj
  | [], _, _, _, hi, _, _ => absurd hi (Nat.not_lt_zero _)
  | x :: rest, hnd, i, j, hi, hj, hne => by
      have hPair := List.nodup_cons.mp hnd
      cases i with
      | zero =>
          cases j with
          | zero => exact absurd rfl hne
          | succ j' =>
              intro heq
              have hMem : x ∈ rest := by
                have hEq' : x = rest[j']'(Nat.lt_of_succ_lt_succ hj) := heq
                rw [hEq']
                exact List.getElem_mem _
              exact hPair.1 hMem
      | succ i' =>
          cases j with
          | zero =>
              intro heq
              have hMem : x ∈ rest := by
                have hEq' : rest[i']'(Nat.lt_of_succ_lt_succ hi) = x := heq
                rw [← hEq']
                exact List.getElem_mem _
              exact hPair.1 hMem
          | succ j' =>
              have hne' : i' ≠ j' := fun h => hne (congrArg Nat.succ h)
              exact nodup_getElem_ne rest hPair.2 i' j'
                (Nat.lt_of_succ_lt_succ hi) (Nat.lt_of_succ_lt_succ hj) hne'

/-- Theorem 17 (Multi-Leg Key, Nonce, and Intent Replay Isolation):
    If a multi-wallet job has pairwise-distinct per-leg `(exitEOA, authNonce, intentDigest)` and
    every `exitEOA ≠ originAddr`, then no two distinct legs share an EOA, EIP-3009 nonce, or
    EIP-712 intent digest, and no leg can ever collide with `originAddr`. -/
theorem multi_leg_eoa_and_nonce_isolation
    (originAddr : Nat) (legs : List LegIdentity)
    (hOriginDisjoint : ∀ l, l ∈ legs → l.exitEOA ≠ originAddr)
    (hPairwiseEoa : (legs.map (·.exitEOA)).Nodup)
    (hPairwiseNonce : (legs.map (·.authNonce)).Nodup)
    (hPairwiseDigest : (legs.map (·.intentDigest)).Nodup) :
    (∀ i (hi : i < legs.length), (legs[i]'hi).exitEOA ≠ originAddr) ∧
    (∀ i j (hi : i < legs.length) (hj : j < legs.length), i ≠ j →
      (legs[i]'hi).exitEOA ≠ (legs[j]'hj).exitEOA ∧
      (legs[i]'hi).authNonce ≠ (legs[j]'hj).authNonce ∧
      (legs[i]'hi).intentDigest ≠ (legs[j]'hj).intentDigest) := by
  constructor
  · intro i hi
    exact hOriginDisjoint (legs[i]'hi) (List.getElem_mem hi)
  · intro i j hi hj hne
    have hNodupIdx : ∀ (f : LegIdentity → Nat), (legs.map f).Nodup →
        f (legs[i]'hi) ≠ f (legs[j]'hj) := by
      intro f hnd
      have hi' : i < (legs.map f).length := by simp [hi]
      have hj' : j < (legs.map f).length := by simp [hj]
      have hneMap := nodup_getElem_ne (legs.map f) hnd i j hi' hj' hne
      simpa using hneMap
    exact ⟨hNodupIdx (·.exitEOA) hPairwiseEoa,
      hNodupIdx (·.authNonce) hPairwiseNonce,
      hNodupIdx (·.intentDigest) hPairwiseDigest⟩

/-- Maximum destination wallets supported per single shielded deposit (`100`). -/
def MAX_MULTI_WALLETS : Nat := 100
/-- Compact seeded leg binary width (`32B dest + 8B tranche + 2B deltaDelay + 2B jitter = 44B`). -/
def COMPACT_SEEDED_LEG_BYTES : Nat := 44
/-- Upper bound on base64 expansion of `k` 44-byte legs: `((k * 44 + 2) / 3) * 4`. -/
def compactLegsBase64Len (extraLegs : Nat) : Nat :=
  ((extraLegs * COMPACT_SEEDED_LEG_BYTES + 2) / 3) * 4
/-- `NeatJobQueue.MAX_PAYLOAD_BYTES` (16 KiB). -/
def QUEUE_MAX_PAYLOAD_BYTES : Nat := 16384
/-- Conservative upper bound on base JSON payload + X25519/AES-GCM 61-byte overhead. -/
def BASE_PAYLOAD_PLUS_AEAD_BOUND : Nat := 2400

/-- Theorem 18 (100-Wallet Compact Seeded Payload Bound):
    For any multi-wallet transfer with `1 ≤ n ≤ 100` destination wallets (`n - 1` extra compact
    44-byte seeded legs), the total X25519-sealed ciphertext fits strictly within
    `NeatJobQueue.MAX_PAYLOAD_BYTES` (`16,384` bytes), leaving `> 8,000` bytes of headroom. -/
theorem compact_100_wallet_payload_bounded (n : Nat) (hRange : 1 ≤ n ∧ n ≤ MAX_MULTI_WALLETS) :
    BASE_PAYLOAD_PLUS_AEAD_BOUND + compactLegsBase64Len (n - 1) ≤ QUEUE_MAX_PAYLOAD_BYTES := by
  unfold BASE_PAYLOAD_PLUS_AEAD_BOUND compactLegsBase64Len COMPACT_SEEDED_LEG_BYTES
    QUEUE_MAX_PAYLOAD_BYTES MAX_MULTI_WALLETS at *
  omega

end NeatV2
