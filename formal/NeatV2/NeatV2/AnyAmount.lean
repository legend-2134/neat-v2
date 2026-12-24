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

end NeatV2
