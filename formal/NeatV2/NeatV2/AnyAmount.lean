import NeatV2.Constants
import NeatV2.RailgunSolvency
import NeatV2.MultiSplit

namespace NeatV2

/-!
  # Neat v2.4.0 "True Any-Amount" Proportional Allocation & Auto-Staggered `1 → 1` Formal Proofs

  Proves 2 additional theorems (bringing NeatV2 to 20/20 verified theorems, standard axioms only):
  19. `proportional_any_amount_zero_dust_conservation` — Partitioning ANY actual on-chain shielded
      note `S` proportionally by basis points summing to `10_000` (giving integer rounding remainder
      to the final leg) strictly conserves `S` across all gross unshields, pays exact Railgun 25 bps
      fees + net payouts on every leg (`sum(net) + sum(fee) = S`), and leaves **0 stranded 0zk dust**.
  20. `auto_stagger_1to1_breaks_amount_match_and_conserves` — Auto-staggered `1 → 1` splits into
      `2` or `3` legs strictly conserve `S`, keep every leg `>= minLegGross`, and guarantee every
      individual unshield is strictly `< S` (breaking 1-to-1 shield/unshield amount matching on-chain).
-/

/-- Partition an actual shielded Railgun note `S` proportionally across `bps`, assigning any
    integer rounding remainder to the final leg (`allocate_proportional_gross_by_bps` in Rust). -/
def partitionGrossByBpsAux (rem S : Nat) : List Nat → List Nat
  | [] => []
  | [_] => [rem]
  | b :: rest =>
      let g := min ((S * b) / 10000) rem
      g :: partitionGrossByBpsAux (rem - g) S rest

def partitionGrossByBps (S : Nat) (bps : List Nat) : List Nat :=
  partitionGrossByBpsAux S S bps

/-- Total net USDC delivered across a list of gross unshields (`gross_i - floor(gross_i * 25 / 10000)`). -/
def totalGrossNet : List Nat → Nat
  | [] => 0
  | g :: rest => railgunNetAfterFee g + totalGrossNet rest

/-- Total Railgun unshield fees across a list of gross unshields. -/
def totalGrossFees : List Nat → Nat
  | [] => 0
  | g :: rest => railgunFee g + totalGrossFees rest

/-- Remaining private 0zk note after executing a sequence of gross unshields. -/
def execGrossChain (rem : Nat) : List Nat → Nat
  | [] => rem
  | g :: rest => execGrossChain (rem - g) rest

private theorem partitionGrossByBpsAux_sum (rem S : Nat) (bps : List Nat) (hne : bps ≠ []) :
    sumList (partitionGrossByBpsAux rem S bps) = rem := by
  induction bps generalizing rem with
  | nil => contradiction
  | cons b rest ih =>
      cases rest with
      | nil =>
          simp [partitionGrossByBpsAux, sumList]
      | cons b2 rest2 =>
          have hRestNe : b2 :: rest2 ≠ [] := by simp
          simp only [partitionGrossByBpsAux, sumList]
          have hLe : min ((S * b) / 10000) rem ≤ rem := Nat.min_le_right _ _
          have hRec := ih (rem - min ((S * b) / 10000) rem) hRestNe
          rw [hRec]
          omega

private theorem gross_chain_conservation_aux (rem : Nat) (gs : List Nat)
    (hExact : sumList gs = rem) :
    totalGrossNet gs + totalGrossFees gs = rem ∧ execGrossChain rem gs = 0 := by
  induction gs generalizing rem with
  | nil =>
      simp only [sumList] at hExact
      subst hExact
      simp [totalGrossNet, totalGrossFees, execGrossChain]
  | cons g rest ih =>
      simp only [sumList] at hExact
      simp only [totalGrossNet, totalGrossFees, execGrossChain]
      have hRestEq : sumList rest = rem - g := by omega
      have hRec := ih (rem - g) hRestEq
      have hFeeLe : railgunFee g ≤ g := by
        unfold railgunFee
        have hmul : g * RAILGUN_FEE_BPS ≤ g * BPS_DENOM :=
          Nat.mul_le_mul_left g (by decide)
        calc
          (g * RAILGUN_FEE_BPS) / BPS_DENOM ≤ (g * BPS_DENOM) / BPS_DENOM :=
            Nat.div_le_div_right hmul
          _ = g := Nat.mul_div_cancel g (by decide)
      have hSplit : railgunNetAfterFee g + railgunFee g = g := by
        unfold railgunNetAfterFee
        omega
      exact ⟨by omega, hRec.2⟩

/-- Theorem 19 (Proportional Any-Amount Exact Conservation & Zero Stranded Dust):
    For ANY actual shielded note `S` (arbitrary SOL/USD amount, with or without Leg 1 slippage)
    and ANY non-empty proportional basis-point allocation `bps ≠ []`, partitioning `S` with
    exact remainder to the final leg strictly conserves `S`:
    1. `sumList grossLegs = S`
    2. `totalGrossNet grossLegs + totalGrossFees grossLegs = S`
    3. `execGrossChain S grossLegs = 0` (zero stranded `0zk` dust!) -/
theorem proportional_any_amount_zero_dust_conservation (S : Nat) (bps : List Nat)
    (hne : bps ≠ []) :
    let grossLegs := partitionGrossByBps S bps
    sumList grossLegs = S ∧
    totalGrossNet grossLegs + totalGrossFees grossLegs = S ∧
    execGrossChain S grossLegs = 0 := by
  dsimp [partitionGrossByBps]
  have hSum := partitionGrossByBpsAux_sum S S bps hne
  have hCons := gross_chain_conservation_aux S (partitionGrossByBpsAux S S bps) hSum
  exact ⟨hSum, hCons.1, hCons.2⟩

/-- Theorem 20 (Auto-Staggered `1 → 1` Amount Decorrelation, Per-Leg Floor & Exact Conservation):
    For any single-recipient shielded note `S` partitioned into `2 ≤ weights.length ≤ 3`
    randomized legs using `allocateRandomizedSplit S minLegGross weights` with
    `minLegGross > 0` and `minLegGross * weights.length ≤ S`:
    1. `sumList grossLegs = S` and `execGrossChain S grossLegs = 0` (zero dust, 100% conserved)
    2. Every leg satisfies `g ≥ minLegGross` (meets the chain per-leg minimum floor)
    3. Every leg satisfies `g < S` strictly (breaks 1-to-1 Railgun shield/unshield amount matching). -/
theorem auto_stagger_1to1_breaks_amount_match_and_conserves
    (S minLegGross : Nat) (weights : List Nat)
    (hLenGe2 : weights.length ≥ 2)
    (hMinPos : minLegGross > 0)
    (hEnough : S ≥ minLegGross * weights.length) :
    let grossLegs := allocateRandomizedSplit S minLegGross weights
    sumList grossLegs = S ∧
    totalGrossNet grossLegs + totalGrossFees grossLegs = S ∧
    execGrossChain S grossLegs = 0 ∧
    (∀ g, g ∈ grossLegs → g ≥ minLegGross ∧ g < S) := by
  dsimp
  have hne : weights ≠ [] := by
    intro hNil; subst hNil; simp at hLenGe2
  have hSplit := split_sum_exact_and_positive S minLegGross weights hne hEnough
  have hSum : sumList (allocateRandomizedSplit S minLegGross weights) = S := hSplit.1
  have hCons := gross_chain_conservation_aux S (allocateRandomizedSplit S minLegGross weights) hSum
  have hLenAlloc :
      ∀ (remDist remW minL : Nat) (ws : List Nat),
        (allocateRemainderAux remDist remW minL ws).length = ws.length := by
    intro remDist remW minL ws
    induction ws generalizing remDist remW with
    | nil => rfl
    | cons w rest ih =>
        cases rest with
        | nil => rfl
        | cons w2 rest2 =>
            simp only [allocateRemainderAux, List.length_cons]
            exact congrArg (· + 1) (ih _ _)
  have hAllocLen : (allocateRandomizedSplit S minLegGross weights).length ≥ 2 := by
    unfold allocateRandomizedSplit
    rw [hLenAlloc]
    exact hLenGe2
  refine ⟨hSum, hCons.1, hCons.2, ?_⟩
  intro g hg
  refine ⟨hSplit.2.1 g hg, ?_⟩
  -- Since len >= 2 and every element >= minLegGross > 0, no single element can equal the total sum S.
  have hOtherPos : ∀ (xs : List Nat),
      xs.length ≥ 2 →
      (∀ x, x ∈ xs → x ≥ minLegGross) →
      ∀ x, x ∈ xs → x + minLegGross ≤ sumList xs := by
    intro xs hL hAll x hx
    induction xs with
    | nil => simp at hL
    | cons a rest ih =>
        cases rest with
        | nil => simp at hL
        | cons b rest2 =>
            simp only [List.mem_cons] at hx
            simp only [sumList]
            have ha := hAll a (by simp)
            have hb := hAll b (by simp)
            cases hx with
            | inl hEq =>
                subst hEq
                omega
            | inr hInRest =>
                have hMemLe : ∀ (ys : List Nat) (y : Nat), y ∈ ys → y ≤ sumList ys := by
                  intro ys y hy
                  induction ys with
                  | nil => cases hy
                  | cons u us ihu =>
                      simp only [List.mem_cons] at hy
                      simp only [sumList]
                      cases hy with
                      | inl he => omega
                      | inr hin => have := ihu hin; omega
                have hLeRest := hMemLe (b :: rest2) x (List.mem_cons.mpr hInRest)
                simp only [sumList] at hLeRest
                omega
  have hLt := hOtherPos _ hAllocLen hSplit.2.1 g hg
  omega

/-- Outcome of the enclave pre-shield Solana origin screening gate (OFAC SDN + GoPlus + KYT). -/
inductive SolanaOriginGate where
  | clean
  | blockedFlagged
  | transientUnavailable
  deriving DecidableEq, Repr

/-- Enclave pre-shield action decided from `SolanaOriginGate` and `refundAfter` timelock. -/
inductive PreShieldAction where
  | deployAndShield
  | waitForRetry
  | holdUntilRefundAfter
  | executeEmergencyRefund
  deriving DecidableEq, Repr

def decidePreShieldAction (gate : SolanaOriginGate) (nowUnix refundAfter : Nat) : PreShieldAction :=
  match gate with
  | .clean => .deployAndShield
  | .transientUnavailable => .waitForRetry
  | .blockedFlagged =>
      if nowUnix ≥ refundAfter then .executeEmergencyRefund else .holdUntilRefundAfter

/-- Theorem 21: Fail-Closed Solana Origin Screening Blocks Railgun Shielding.
    Whenever the enclave's Solana origin screening gate is NOT explicitly `.clean` (either
    `.blockedFlagged` on OFAC/hack/drainer exposure or `.transientUnavailable` on provider error),
    the enclave NEVER executes `.deployAndShield`; and once `nowUnix ≥ refundAfter`, a blocked
    deposit deterministically executes `.executeEmergencyRefund` back to the origin recovery address. -/
theorem solana_origin_screen_fail_closed_blocks_shield
    (gate : SolanaOriginGate) (nowUnix refundAfter : Nat) :
    (gate ≠ .clean → decidePreShieldAction gate nowUnix refundAfter ≠ .deployAndShield) ∧
    (gate = .blockedFlagged → nowUnix ≥ refundAfter →
      decidePreShieldAction gate nowUnix refundAfter = .executeEmergencyRefund) := by
  constructor
  · intro hNotClean
    cases gate with
    | clean => exact False.elim (hNotClean rfl)
    | transientUnavailable =>
        simp [decidePreShieldAction]
    | blockedFlagged =>
        simp only [decidePreShieldAction]
        split <;> simp
  · intro hBlocked hTime
    subst hBlocked
    simp [decidePreShieldAction, hTime]

/-- Guarded destination selector for automatic compliance refund back to the sender's Solana wallet.
    Returns `some originSol` ONLY when `originSol ≠ 0` and `originSol ∉ walletBs`. -/
def selectComplianceRefundSolanaDest (originSol : Nat) (walletBs : List Nat) : Option Nat :=
  if originSol = 0 then none
  else if originSol ∈ walletBs then none
  else some originSol

/-- Theorem 22: Compliance Refund Strictly Returns to Sender's Solana Origin Wallet, Never Wallet B.
    Whenever `selectComplianceRefundSolanaDest originSol walletBs = some dest`, `dest` equals the
    sender's non-zero Solana origin wallet `originSol` and is guaranteed disjoint from every
    destination recipient `wb ∈ walletBs`. -/
theorem compliance_refund_returns_to_solana_origin
    (originSol : Nat) (walletBs : List Nat) (dest : Nat)
    (h : selectComplianceRefundSolanaDest originSol walletBs = some dest) :
    dest = originSol ∧ dest ≠ 0 ∧ ∀ wb, wb ∈ walletBs → dest ≠ wb := by
  unfold selectComplianceRefundSolanaDest at h
  by_cases hZero : originSol = 0
  · simp [hZero] at h
  · by_cases hMem : originSol ∈ walletBs
    · simp [hZero, hMem] at h
    · simp [hZero, hMem] at h
      subst h
      refine ⟨rfl, hZero, ?_⟩
      intro wb hWb hEq
      subst hEq
      exact hMem hWb

/-!
  # Neat v2.5.0 Anti-Forensics Formal Proofs (Theorems 23–25)
  1. `quantized_unshield_conservation_and_band_collision`: Whole-dollar quantized gross unshielding
     strictly conserves `sum(grossLegs) + privateChange = S`, keeps `privateChange < totalStep`
     privately in Output `[0]`, enforces `legStep | g` on every leg, and collapses every shield in
     `[m * totalStep, (m + 1) * totalStep)` onto the identical quantized gross total.
  2. `per_leg_recovery_eoa_isolation`: Domain-separated per-leg Mayan SWIFT `trader`
     (`exit_recovery_eoa[i]`) is pairwise distinct across all legs `i ≠ j` and disjoint from all
     per-leg `exit_eoa[j]`.
  3. `epoch_aligned_dwell_band_uniformity`: Snapping dwell bases onto coarse UTC epochs
     `((t + minDwell) / epochSecs + 1) * epochSecs` maps all arrivals in the same UTC epoch window
     to the exact same wakeup distribution base while strictly preserving `epochBase ≥ t + minDwell`.
-/

def quantizeTotalGross (S totalStep : Nat) : Nat :=
  (S / totalStep) * totalStep

def quantizePrivateChange (S totalStep : Nat) : Nat :=
  S - quantizeTotalGross S totalStep

/-- Partition `remExtra` extra `legStep`-sized units proportionally across `bps`, adding `minUnits`
    base units to every leg and scaling each leg by `legStep` (`allocate_quantized_gross_by_bps`). -/
def allocateQuantizedUnitsAux (remExtra totalDist minUnits legStep : Nat) : List Nat → List Nat
  | [] => []
  | [_] => [(minUnits + remExtra) * legStep]
  | b :: rest =>
      let extra := min ((totalDist * b) / 10000) remExtra
      ((minUnits + extra) * legStep) ::
        allocateQuantizedUnitsAux (remExtra - extra) totalDist minUnits legStep rest

def allocateQuantizedGross (S totalStep legStep minUnits : Nat) (bps : List Nat) : List Nat :=
  let totalUnits := quantizeTotalGross S totalStep / legStep
  let dist := totalUnits - minUnits * bps.length
  allocateQuantizedUnitsAux dist dist minUnits legStep bps

private theorem allocateQuantizedUnitsAux_props
    (remExtra totalDist minUnits legStep : Nat) (bps : List Nat) (hne : bps ≠ []) :
    sumList (allocateQuantizedUnitsAux remExtra totalDist minUnits legStep bps) =
      (minUnits * bps.length + remExtra) * legStep ∧
    (∀ g, g ∈ allocateQuantizedUnitsAux remExtra totalDist minUnits legStep bps →
      g % legStep = 0 ∧ g ≥ minUnits * legStep) := by
  induction bps generalizing remExtra with
  | nil => contradiction
  | cons b rest ih =>
      cases rest with
      | nil =>
          simp only [allocateQuantizedUnitsAux, sumList, List.length_singleton, Nat.mul_one,
            Nat.add_zero, List.mem_singleton]
          refine ⟨trivial, ?_⟩
          intro g hg
          subst hg
          refine ⟨Nat.mul_mod_left _ _, ?_⟩
          exact Nat.mul_le_mul_right legStep (Nat.le_add_right _ _)
      | cons b2 rest2 =>
          have hRestNe : b2 :: rest2 ≠ [] := by simp
          simp only [allocateQuantizedUnitsAux, sumList, List.length_cons, List.mem_cons]
          let extra := min ((totalDist * b) / 10000) remExtra
          have hExtraLe : extra ≤ remExtra := Nat.min_le_right _ _
          have hRec := ih (remExtra - extra) hRestNe
          constructor
          · change (minUnits + extra) * legStep +
                sumList (allocateQuantizedUnitsAux (remExtra - extra) totalDist minUnits legStep (b2 :: rest2)) =
              (minUnits * (rest2.length + 1 + 1) + remExtra) * legStep
            rw [hRec.1]
            have hUnits :
                (minUnits + extra) + (minUnits * (rest2.length + 1) + (remExtra - extra)) =
                  minUnits * (rest2.length + 1 + 1) + remExtra := by
              have hMul : minUnits * (rest2.length + 1 + 1) =
                  minUnits * (rest2.length + 1) + minUnits := by
                rw [Nat.mul_add, Nat.mul_one]
              omega
            rw [← Nat.add_mul]
            simp only [List.length_cons]
            rw [hUnits]
          · intro g hg
            cases hg with
            | inl hEq =>
                subst hEq
                refine ⟨Nat.mul_mod_left _ _, ?_⟩
                exact Nat.mul_le_mul_right legStep (Nat.le_add_right _ _)
            | inr hIn =>
                exact hRec.2 g hIn

private theorem execGrossChain_sub (rem : Nat) (gs : List Nat) (hLe : sumList gs ≤ rem) :
    execGrossChain rem gs = rem - sumList gs := by
  induction gs generalizing rem with
  | nil =>
      simp [execGrossChain, sumList]
  | cons g rest ih =>
      simp only [sumList] at hLe
      simp only [execGrossChain, sumList]
      have hRestLe : sumList rest ≤ rem - g := by omega
      rw [ih (rem - g) hRestLe]
      omega

/-- Theorem 23 (Neat v2.5.0 Quantized Whole-Dollar Unshield Conservation & Band Collision):
    For any shielded note `S`, step schedule `totalStep = k * legStep` (`k > 0`, `legStep > 0`),
    non-empty `bps`, and `minUnits * bps.length ≤ quantizeTotalGross S totalStep / legStep`:
    1. `sumList grossLegs = quantizeTotalGross S totalStep`
    2. `sumList grossLegs + quantizePrivateChange S totalStep = S`
    3. `quantizePrivateChange S totalStep < totalStep`
    4. `execGrossChain S grossLegs = quantizePrivateChange S totalStep` (final Output `[0]`)
    5. Every leg satisfies `g % legStep = 0 ∧ g ≥ minUnits * legStep`
    6. Any two shields `S₁, S₂ ∈ [m * totalStep, (m + 1) * totalStep)` produce identical
       `quantizeTotalGross S₁ totalStep = quantizeTotalGross S₂ totalStep`. -/
theorem quantized_unshield_conservation_and_band_collision
    (S S1 S2 m k legStep minUnits : Nat) (bps : List Nat)
    (hkPos : k > 0)
    (hLegPos : legStep > 0)
    (hne : bps ≠ [])
    (hEnough : minUnits * bps.length ≤ quantizeTotalGross S (k * legStep) / legStep)
    (hBand1Lo : m * (k * legStep) ≤ S1)
    (hBand1Hi : S1 < (m + 1) * (k * legStep))
    (hBand2Lo : m * (k * legStep) ≤ S2)
    (hBand2Hi : S2 < (m + 1) * (k * legStep)) :
    let totalStep := k * legStep
    let grossLegs := allocateQuantizedGross S totalStep legStep minUnits bps
    let privChange := quantizePrivateChange S totalStep
    sumList grossLegs = quantizeTotalGross S totalStep ∧
    sumList grossLegs + privChange = S ∧
    privChange < totalStep ∧
    execGrossChain S grossLegs = privChange ∧
    (∀ g, g ∈ grossLegs → g % legStep = 0 ∧ g ≥ minUnits * legStep) ∧
    quantizeTotalGross S1 totalStep = quantizeTotalGross S2 totalStep := by
  dsimp only
  let totalStep := k * legStep
  have hStepPos : totalStep > 0 := Nat.mul_pos hkPos hLegPos
  have hQuantEqUnits : (quantizeTotalGross S totalStep / legStep) * legStep =
      quantizeTotalGross S totalStep := by
    unfold quantizeTotalGross
    have hAssoc : (S / totalStep) * totalStep = ((S / totalStep) * k) * legStep := by
      simp only [totalStep, Nat.mul_assoc]
    rw [hAssoc, Nat.mul_div_cancel _ hLegPos]
  have hProps :=
    allocateQuantizedUnitsAux_props
      (quantizeTotalGross S totalStep / legStep - minUnits * bps.length)
      (quantizeTotalGross S totalStep / legStep - minUnits * bps.length)
      minUnits legStep bps hne
  have hSum : sumList (allocateQuantizedGross S totalStep legStep minUnits bps) =
      quantizeTotalGross S totalStep := by
    unfold allocateQuantizedGross
    rw [hProps.1]
    have hAdd : minUnits * bps.length +
        (quantizeTotalGross S totalStep / legStep - minUnits * bps.length) =
        quantizeTotalGross S totalStep / legStep := Nat.add_sub_cancel' hEnough
    rw [hAdd, hQuantEqUnits]
  have hQuantLe : quantizeTotalGross S totalStep ≤ S := by
    unfold quantizeTotalGross
    rw [Nat.mul_comm]
    exact Nat.mul_div_le S totalStep
  have hCons : sumList (allocateQuantizedGross S totalStep legStep minUnits bps) +
      quantizePrivateChange S totalStep = S := by
    unfold quantizePrivateChange
    omega
  have hChangeBound : quantizePrivateChange S totalStep < totalStep := by
    unfold quantizePrivateChange quantizeTotalGross
    have hMod := Nat.mod_lt S hStepPos
    have hDivMod := Nat.div_add_mod S totalStep
    have hComm : totalStep * (S / totalStep) = (S / totalStep) * totalStep := Nat.mul_comm _ _
    omega
  have hExec : execGrossChain S (allocateQuantizedGross S totalStep legStep minUnits bps) =
      quantizePrivateChange S totalStep := by
    have hLe : sumList (allocateQuantizedGross S totalStep legStep minUnits bps) ≤ S := by omega
    rw [execGrossChain_sub S _ hLe, hSum]
    rfl
  have hBandEq : quantizeTotalGross S1 totalStep = quantizeTotalGross S2 totalStep := by
    unfold quantizeTotalGross
    have hDiv1 : S1 / totalStep = m := by
      have h1 : m ≤ S1 / totalStep := (Nat.le_div_iff_mul_le hStepPos).mpr hBand1Lo
      have h2 : S1 / totalStep < m + 1 := (Nat.div_lt_iff_lt_mul hStepPos).mpr hBand1Hi
      omega
    have hDiv2 : S2 / totalStep = m := by
      have h1 : m ≤ S2 / totalStep := (Nat.le_div_iff_mul_le hStepPos).mpr hBand2Lo
      have h2 : S2 / totalStep < m + 1 := (Nat.div_lt_iff_lt_mul hStepPos).mpr hBand2Hi
      omega
    rw [hDiv1, hDiv2]
  exact ⟨hSum, hCons, hChangeBound, hExec, hProps.2, hBandEq⟩

/-- Abstract domain-separated per-leg key derivation model (HKDF tag bit `0` = exit EOA,
    tag bit `1` = exit recovery EOA / Mayan SWIFT `trader`). -/
def domainTaggedLegKey (domainTag legIdx : Nat) : Nat :=
  2 * legIdx + domainTag

/-- Theorem 24 (Neat v2.5.0 Per-Leg Mayan `trader` / `exit_recovery_eoa` Isolation):
    Under domain-separated per-leg derivation (`domainTag = 0` for `exit_eoa`, `domainTag = 1`
    for `exit_recovery_eoa`), no two distinct legs share a recovery EOA (`i ≠ j → rec i ≠ rec j`)
    and no leg's recovery EOA collides with any leg's exit EOA (`rec i ≠ exit j`). -/
theorem per_leg_recovery_eoa_isolation (i j : Nat) :
    (i ≠ j → domainTaggedLegKey 1 i ≠ domainTaggedLegKey 1 j) ∧
    domainTaggedLegKey 1 i ≠ domainTaggedLegKey 0 j := by
  unfold domainTaggedLegKey
  constructor <;> omega

/-- Epoch-aligned dwell wakeup base (`((t + minDwell) / epochSecs + 1) * epochSecs`). -/
def epochAlignedDwellBase (t minDwell epochSecs : Nat) : Nat :=
  ((t + minDwell) / epochSecs + 1) * epochSecs

/-- Theorem 25 (Neat v2.5.0 Epoch-Aligned Dwell Band Uniformity & PPOI Floor):
    When `minDwell` is a multiple of `epochSecs` (`minDwell = d * epochSecs`, `epochSecs > 0`, e.g.
    `3600 = 2 * 1800` for Standard 1–2h or `28800 = 8 * 3600` for Deep 8–24h):
    1. Every arrival `t` strictly satisfies `epochAlignedDwellBase t minDwell epochSecs ≥ t + minDwell`
       (never violates Railgun's mandatory PPOI standby floor).
    2. Any two arrivals `t₁, t₂` in the same UTC epoch (`t₁ / epochSecs = t₂ / epochSecs`) share the
       EXACT same wakeup base (`epochAlignedDwellBase t₁ = epochAlignedDwellBase t₂`), eliminating
       FIFO arrival-time correlation inside the wave. -/
theorem epoch_aligned_dwell_band_uniformity
    (t1 t2 d epochSecs : Nat)
    (hEpochPos : epochSecs > 0)
    (hSameEpoch : t1 / epochSecs = t2 / epochSecs) :
    let minDwell := d * epochSecs
    epochAlignedDwellBase t1 minDwell epochSecs ≥ t1 + minDwell ∧
    epochAlignedDwellBase t1 minDwell epochSecs =
      epochAlignedDwellBase t2 minDwell epochSecs := by
  dsimp only
  unfold epochAlignedDwellBase
  constructor
  · have hDivMod := Nat.div_add_mod (t1 + d * epochSecs) epochSecs
    have hModLt := Nat.mod_lt (t1 + d * epochSecs) hEpochPos
    have hExpand : ((t1 + d * epochSecs) / epochSecs + 1) * epochSecs =
        epochSecs * ((t1 + d * epochSecs) / epochSecs) + epochSecs := by
      rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm]
    omega
  · rw [Nat.add_mul_div_right t1 d hEpochPos, Nat.add_mul_div_right t2 d hEpochPos, hSameEpoch]

end NeatV2
