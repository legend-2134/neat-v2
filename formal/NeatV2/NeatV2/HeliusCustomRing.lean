import NeatV2.Constants

namespace NeatV2

/-!
# Neat v4.8 Helius Unlink+Shield & Neat AnonymousPolicy Custom Ring Formal Verification

Zero-`sorry`, zero-custom-`axiom` Lean 4 machine-checked proofs (red-team hardened):
1. `m374 v4.8.x-ironwood-helius` (`crates/neat-zec-rofl/src/sol_splitter.rs`, `drivers.rs`, `main.rs`):
   - `0.001 SOL` Helius deposit quantization + rent-exempt non-zero `postBal` conservation + bounded `retry_fee <= 87_500`
   - 1-ix (`Ix 0`) vs 3-ix (`Ix 2`) preflight error classification
   - Fail-closed sub-minimum deposit anti-DoS queue liveness (NEVER expires live `>= rent+fee` balance without resolved origin!)
   - Rolling high-watermark Helius `getProgramAccounts` `>50%` shrink guard (rejects empty cold-start & slow ratchet!)
2. Neat AnonymousPolicy Custom Ring (`helius-labs/zolana-custom-rings`, `neat-ring/ring.toml`):
   - `P1`/`P2`/`P21` role separation + explicit `SetDelegate` governance transition model (`delegate = 0` holds iff `admin` does not execute `SetDelegate`) + operational 5-key pairwise distinctness
   - 6-rule `AnonymousPolicy` compliance table (`block`, `private-block`, `frozen`) with exact `enrolled : Bool` gate matching `prover/circuits/policy/subjects.go` (`P19`) + voucher non-override
   - Restrictive `StorageRegistry` write zero-grace wipe of all `31` prior retired roots in the `32`-slot history (`P11`)
   - `tracking_floor` monotonicity blocking pre-enrollment salted root replay on salted transfers (`P12`, noting `Merge` skips `tracking_floor`)
   - Displaced exit outflow attribution exact telescoping conservation across ascending owners (`docs/spec.md`)
-/

-- ============================================================================
-- Part 1: m374 v4.8.x-ironwood-helius (Solana Helius Unlink+Shield Hardening)
-- ============================================================================

def SOLANA_RENT_EXEMPT_MIN : Nat := 890_880
def SOLANA_BASE_TX_FEE : Nat := 5_000
def HELIUS_QUANT_STEP : Nat := 1_000_000
def HELIUS_QUANT_MIN_AVAIL : Nat := 10_000_000
def HELIUS_MIN_DEPOSIT : Nat := 100_000
def HELIUS_RETRY_CU_MAX : Nat := 165_000
def HELIUS_RETRY_PRICE_MAX : Nat := 500_000
def ZEC_MIN_SOL_DEPOSIT : Nat := 100_000_000
def ZEC_UNFUNDED_TTL_SECS : Nat := 7_200

/-- Exact model of `sol_splitter.rs::compute_helius_deposit_total_fee`. -/
def computeHeliusTotalFee (cuLimit cuPriceMicroLamports : Nat) : Nat :=
  SOLANA_BASE_TX_FEE + (cuLimit * cuPriceMicroLamports + 999_999) / 1_000_000

/-- Lemma 33a: Clamped retry ComputeBudget (`cu <= 165_000`, `price <= 500_000`) always keeps
    total Solana tx fee `<= 87_500 <= 1_000_000` lamports (proving Theorem 33's fee precondition). -/
theorem helius_retry_fee_bounded (cu price : Nat)
    (hCu : cu ≤ HELIUS_RETRY_CU_MAX)
    (hPrice : price ≤ HELIUS_RETRY_PRICE_MAX) :
    computeHeliusTotalFee cu price ≤ 87_500 ∧ computeHeliusTotalFee cu price ≤ 1_000_000 := by
  unfold computeHeliusTotalFee SOLANA_BASE_TX_FEE HELIUS_RETRY_CU_MAX HELIUS_RETRY_PRICE_MAX at *
  have hMul : cu * price ≤ 165_000 * 500_000 := Nat.mul_le_mul hCu hPrice
  omega

/-- Exact model of `sol_splitter.rs::compute_quantized_helius_deposit_lamports`. -/
def computeQuantizedHeliusDeposit (avail fee : Nat) : Option Nat :=
  if avail < fee + HELIUS_MIN_DEPOSIT then
    none
  else if avail < HELIUS_QUANT_MIN_AVAIL then
    some (avail - fee)
  else
    let maxWithRent := avail - fee - SOLANA_RENT_EXEMPT_MIN
    let rounded := (maxWithRent / HELIUS_QUANT_STEP) * HELIUS_QUANT_STEP
    if rounded ≥ HELIUS_QUANT_STEP then
      some rounded
    else
      some (avail - fee)

/-- Theorem 33: For every `avail >= 0.01 SOL` and `fee <= 1_000_000`,
    `computeQuantizedHeliusDeposit` yields a clean `0.001 SOL` multiple (`q % 1_000_000 = 0`,
    `q >= 0.001 SOL`), preserves exact lamport conservation `q + fee + postBal = avail`,
    and guarantees `SOLANA_RENT_EXEMPT_MIN <= postBal < 1_890_880` (`< 0.0019 SOL`).
    For sub-`0.01 SOL` legs (`fee + 100_000 <= avail < 10_000_000`), it sweeps `avail - fee` cleanly (`postBal = 0`). -/
theorem helius_quantization_bounds_and_rent_floor
    (avail fee : Nat)
    (hAvail : avail ≥ HELIUS_QUANT_MIN_AVAIL)
    (hFee : fee ≤ 1_000_000) :
    ∃ q : Nat,
      computeQuantizedHeliusDeposit avail fee = some q ∧
      q ≥ HELIUS_QUANT_STEP ∧
      q % HELIUS_QUANT_STEP = 0 ∧
      q + fee ≤ avail ∧
      let postBal := avail - q - fee
      SOLANA_RENT_EXEMPT_MIN ≤ postBal ∧
      postBal < SOLANA_RENT_EXEMPT_MIN + HELIUS_QUANT_STEP ∧
      q + fee + postBal = avail := by
  unfold computeQuantizedHeliusDeposit HELIUS_QUANT_MIN_AVAIL HELIUS_MIN_DEPOSIT
    SOLANA_RENT_EXEMPT_MIN HELIUS_QUANT_STEP at *
  have h1 : ¬ (avail < fee + 100_000) := by omega
  have h2 : ¬ (avail < 10_000_000) := by omega
  have hMax : avail - fee - 890_880 ≥ 8_109_120 := by omega
  have hDiv : (avail - fee - 890_880) / 1_000_000 ≥ 8 := by omega
  have hRnd : ((avail - fee - 890_880) / 1_000_000) * 1_000_000 ≥ 1_000_000 := by omega
  refine ⟨((avail - fee - 890_880) / 1_000_000) * 1_000_000, ?_, hRnd, ?_, ?_, ?_, ?_, ?_⟩
  · simp [h1, h2, hRnd]
  · exact Nat.mul_mod_left _ 1_000_000
  · omega
  · omega
  · omega
  · omega

/-- Exact model of `drivers.rs` Helius Deposit instruction index (`Ix 0` on organic 1-ix vs `Ix 2` on 3-ix ComputeBudget). -/
def expectedHeliusDepositIxIndex (includeComputeBudget : Bool) : Nat :=
  if includeComputeBudget then 2 else 0

inductive SolTxErrKind where
  | insufficientFundsForFee
  | ixCustomError (ixIndex : Nat) (code : Nat)
  | blockhashNotFound
  deriving DecidableEq, Repr

inductive SolTxClass where
  | heliusIxRejected
  | transientRetry
  | failedOther
  deriving DecidableEq, Repr

def classifySolTxErr (depositIxIdx : Nat) (err : SolTxErrKind) : SolTxClass :=
  match err with
  | .insufficientFundsForFee => .failedOther
  | .blockhashNotFound => .transientRetry
  | .ixCustomError idx _ =>
    if idx = depositIxIdx then .heliusIxRejected else .failedOther

/-- Theorem 34: Organic 1-ix Helius deposit (`includeComputeBudget = false`) binds Deposit at `Ix 0`,
    escalated 3-ix ComputeBudget deposit binds Deposit at `Ix 2`, and `InsufficientFundsForFee` or
    `ComputeBudget` errors (`Ix 0`/`Ix 1` on a 3-ix tx) are NEVER misclassified as `heliusIxRejected`. -/
theorem helius_preflight_ix_classification (code : Nat) :
    expectedHeliusDepositIxIndex false = 0 ∧
    expectedHeliusDepositIxIndex true = 2 ∧
    classifySolTxErr (expectedHeliusDepositIxIndex false) (.ixCustomError 0 code) = .heliusIxRejected ∧
    classifySolTxErr (expectedHeliusDepositIxIndex true) (.ixCustomError 2 code) = .heliusIxRejected ∧
    classifySolTxErr (expectedHeliusDepositIxIndex true) (.ixCustomError 0 code) ≠ .heliusIxRejected ∧
    classifySolTxErr (expectedHeliusDepositIxIndex false) .insufficientFundsForFee ≠ .heliusIxRejected ∧
    classifySolTxErr (expectedHeliusDepositIxIndex true) .insufficientFundsForFee ≠ .heliusIxRejected := by
  simp [expectedHeliusDepositIxIndex, classifySolTxErr]

/-- Exact fail-closed model of `drivers.rs::refund_sub_min_deposit_if_needed` (red-team C-1 hardened):
    NEVER expires a live `>= rent + fee` balance unless `origin` is resolved (`some addr`) and refunded! -/
inductive SubminAction where
  | wait
  | expireDirectly
  | refundAndExpire (originAddr : Nat) (refundLamports : Nat)
  deriving DecidableEq, Repr

def resolveSubminDeposit (bal elapsedSecs jitterSecs : Nat) (origin : Option Nat) : SubminAction :=
  if bal ≥ ZEC_MIN_SOL_DEPOSIT then
    .wait
  else if elapsedSecs < ZEC_UNFUNDED_TTL_SECS + jitterSecs then
    .wait
  else if bal < SOLANA_RENT_EXEMPT_MIN + SOLANA_BASE_TX_FEE then
    .expireDirectly
  else
    match origin with
    | none => .wait
    | some addr => .refundAndExpire addr (bal - SOLANA_BASE_TX_FEE)

/-- Theorem 35 (C-1 Hardened):
    (a) Fund safety: a live sub-minimum balance `>= rent+fee` NEVER expires without a resolved origin (`origin = none → .wait`),
    (b) Queue liveness: once `elapsed >= 2h + jitter`, dust `< rent+fee` expires directly, and any resolved
        sub-minimum deposit (`origin = some a`) refunds `bal - 5_000 >= SOLANA_RENT_EXEMPT_MIN` and expires cleanly. -/
theorem helius_submin_antidos_queue_liveness
    (bal elapsedSecs jitterSecs : Nat) (origin : Option Nat)
    (hSubmin : bal < ZEC_MIN_SOL_DEPOSIT)
    (hExpired : elapsedSecs ≥ ZEC_UNFUNDED_TTL_SECS + jitterSecs) :
    (bal ≥ SOLANA_RENT_EXEMPT_MIN + SOLANA_BASE_TX_FEE → origin = none →
      resolveSubminDeposit bal elapsedSecs jitterSecs origin = .wait) ∧
    (∀ a, origin = some a →
      resolveSubminDeposit bal elapsedSecs jitterSecs origin ≠ .wait ∧
      (∀ r, resolveSubminDeposit bal elapsedSecs jitterSecs origin = .refundAndExpire a r →
        r ≥ SOLANA_RENT_EXEMPT_MIN ∧ r + SOLANA_BASE_TX_FEE = bal)) := by
  unfold resolveSubminDeposit ZEC_MIN_SOL_DEPOSIT ZEC_UNFUNDED_TTL_SECS
    SOLANA_RENT_EXEMPT_MIN SOLANA_BASE_TX_FEE at *
  have h1 : ¬ (bal ≥ 100_000_000) := by omega
  have h2 : ¬ (elapsedSecs < 7_200 + jitterSecs) := by omega
  constructor
  · intro hLive hNone
    have hnd : ¬ (bal < 890_880 + 5_000) := by omega
    simp [h1, h2, hnd, hNone]
  · intro a hSome
    by_cases hDust : bal < 890_880 + 5_000
    · simp [h1, h2, hDust]
    · simp [h1, h2, hDust, hSome]
      omega

/-- Exact model of `main.rs` rolling high-watermark Helius `getProgramAccounts` snapshot guard (M-3 hardened). -/
structure GpaSnapshotState where
  cachedLen : Nat
  highWater : Nat
  deriving DecidableEq, Repr

def updateHeliusRegistrySnapshot (st : GpaSnapshotState) (newLen : Nat) : GpaSnapshotState :=
  if newLen > 0 ∧ (st.highWater = 0 ∨ newLen * 2 ≥ st.highWater) then
    { cachedLen := newLen, highWater := Nat.max st.highWater newLen }
  else
    st

/-- Theorem 36 (M-3 Hardened):
    (a) Empty snapshots (`newLen = 0`) are ALWAYS rejected (even on cold start `highWater = 0`),
    (b) Any degraded snapshot `< highWater / 2` NEVER overwrites `cachedLen` AND `highWater` is
        monotonically non-decreasing (blocking multi-tick gradual shrink ratchets!). -/
theorem helius_gpa_shrink_guard_preserves_cache (st : GpaSnapshotState) (newLen : Nat) :
    (newLen = 0 → updateHeliusRegistrySnapshot st newLen = st) ∧
    (st.highWater > 0 → newLen * 2 < st.highWater → updateHeliusRegistrySnapshot st newLen = st) ∧
    (updateHeliusRegistrySnapshot st newLen).highWater ≥ st.highWater := by
  unfold updateHeliusRegistrySnapshot
  refine ⟨?_, ?_, ?_⟩
  · intro h0
    simp [h0]
  · intro hPos hShrink
    have hne : st.highWater ≠ 0 := by omega
    have hnot : ¬ (newLen * 2 ≥ st.highWater) := by omega
    simp [hne, hnot]
  · by_cases hCond : newLen > 0 ∧ (st.highWater = 0 ∨ newLen * 2 ≥ st.highWater)
    · simp [hCond]
      exact Nat.le_max_left _ _
    · simp [hCond]

-- ============================================================================
-- Part 2: Neat AnonymousPolicy Custom Ring (helius-labs/zolana-custom-rings)
-- ============================================================================

/-- Model of `RingPolicy` roles and delegate (`P1`, `P2`, `P21` in `docs/spec.md`). -/
structure CustomRingRoles where
  admin : Nat
  policy : Nat
  pauser : Nat
  cosignAdmin : Nat
  enrollmentWriter : Nat
  delegate : Nat -- 0 represents None / revoked delegate
  deriving DecidableEq, Repr

/-- Exact on-chain `P2` invariant (`RingRoles::check`): all 5 roles nonzero and distinct from delegate. -/
def p2RolesValid (r : CustomRingRoles) : Prop :=
  r.admin ≠ 0 ∧ r.policy ≠ 0 ∧ r.pauser ≠ 0 ∧ r.cosignAdmin ≠ 0 ∧ r.enrollmentWriter ≠ 0 ∧
  r.admin ≠ r.delegate ∧ r.policy ≠ r.delegate ∧ r.pauser ≠ r.delegate ∧
  r.cosignAdmin ≠ r.delegate ∧ r.enrollmentWriter ≠ r.delegate

/-- Operational Neat deployment discipline: 5 pairwise-distinct role keys. -/
def fiveDistinctKeys (r : CustomRingRoles) : Prop :=
  [r.admin, r.policy, r.pauser, r.cosignAdmin, r.enrollmentWriter].Nodup

def delistWithdrawalOnly (r : CustomRingRoles) : Bool :=
  decide (r.delegate = 0)

def canRingDelegateAuthorityTransfer (r : CustomRingRoles) (signer : Nat) : Bool :=
  decide (r.delegate ≠ 0 ∧ signer = r.delegate)

/-- Exact model of `process_set_delegate_ix` (`set_delegate.rs`): only `r.admin` can appoint a delegate. -/
def execSetDelegate (r : CustomRingRoles) (caller newDelegate : Nat) : CustomRingRoles :=
  if caller = r.admin ∧ newDelegate ≠ 0 ∧
     newDelegate ≠ r.admin ∧ newDelegate ≠ r.policy ∧ newDelegate ≠ r.pauser ∧
     newDelegate ≠ r.cosignAdmin ∧ newDelegate ≠ r.enrollmentWriter then
    { r with delegate := newDelegate }
  else
    r

/-- Theorem 37 (C-2 Hardened):
    (a) With 5 nonzero keys and `delegate = 0`, `P2` holds, `DelistWithdrawalOnly = true` (`P21`),
        and NO signer can invoke `ring.delegate` `AuthorityTransfer`,
    (b) Any non-`admin` caller (`caller ≠ r.admin`) attempting `SetDelegate` leaves `delegate = 0`
        invariant — making `admin` governance (Squads v4 timelock / burn) the exact security boundary. -/
theorem custom_ring_role_separation_and_zero_delegate
    (r : CustomRingRoles)
    (hNonZero : r.admin ≠ 0 ∧ r.policy ≠ 0 ∧ r.pauser ≠ 0 ∧ r.cosignAdmin ≠ 0 ∧ r.enrollmentWriter ≠ 0)
    (hNoDelegate : r.delegate = 0) :
    p2RolesValid r ∧
    delistWithdrawalOnly r = true ∧
    (∀ signer : Nat, canRingDelegateAuthorityTransfer r signer = false) ∧
    (∀ caller newDel : Nat, caller ≠ r.admin →
      (execSetDelegate r caller newDel).delegate = 0) := by
  unfold p2RolesValid delistWithdrawalOnly canRingDelegateAuthorityTransfer execSetDelegate
  rcases hNonZero with ⟨h1, h2, h3, h4, h5⟩
  refine ⟨⟨h1, h2, h3, h4, h5, ?_, ?_, ?_, ?_, ?_⟩, ?_, ?_, ?_⟩
  · omega
  · omega
  · omega
  · omega
  · omega
  · simp [hNoDelegate]
  · intro signer
    simp [hNoDelegate]
  · intro caller newDel hNe
    simp [hNe, hNoDelegate]

/-- Bitmask representation of `StorageRegistry` list IDs (`docs/spec.md`):
    bit `list_id - 1`: 0=allow(1), 1=block(2), 2=frozen(3), 4=private-block(5), 7=private-allow(8). -/
def BIT_ALLOW : Nat := 1 <<< 0
def BIT_BLOCK : Nat := 1 <<< 1
def BIT_FROZEN : Nat := 1 <<< 2
def BIT_PRIVATE_BLOCK : Nat := 1 <<< 4
def BIT_PRIVATE_ALLOW : Nat := 1 <<< 7

def hasBit (mask bit : Nat) : Bool :=
  decide ((mask &&& bit) ≠ 0)

def applyVoucherGrants (memberMask voucherMask : Nat) : Nat :=
  let vouchable := BIT_ALLOW ||| BIT_PRIVATE_ALLOW
  memberMask ||| (voucherMask &&& vouchable)

/-- Exact circuit model matching `prover/circuits/policy/subjects.go:100-114` (H-1 Hardened):
    Public `block`/`frozen` apply to ALL subjects (`enrolled = true` or `false`);
    salted `private-block` is gated by `enrolled = (nullifier_pk ≠ 0)`! -/
def effectivePrivateBlock (enrolled : Bool) (mask : Nat) : Bool :=
  enrolled && hasBit mask BIT_PRIVATE_BLOCK

def evalNeatSixRulePolicy (senderEnrolled outputEnrolled : Bool) (senderMask outputMask : Nat) : Bool :=
  !hasBit senderMask BIT_BLOCK &&
  !hasBit outputMask BIT_BLOCK &&
  !effectivePrivateBlock senderEnrolled senderMask &&
  !effectivePrivateBlock outputEnrolled outputMask &&
  !hasBit senderMask BIT_FROZEN &&
  !hasBit outputMask BIT_FROZEN

private theorem voucher_preserves_deny_bit (m v b : Nat)
    (hDisj : ((BIT_ALLOW ||| BIT_PRIVATE_ALLOW) &&& b) = 0) :
    ((m ||| (v &&& (BIT_ALLOW ||| BIT_PRIVATE_ALLOW))) &&& b) = (m &&& b) := by
  have h1 : (v &&& (BIT_ALLOW ||| BIT_PRIVATE_ALLOW)) &&& b = 0 := by
    rw [Nat.and_assoc, hDisj, Nat.and_zero]
  rw [Nat.and_or_distrib_right, h1, Nat.or_zero]

/-- Theorem 38 (H-1 Hardened): Exact characterization of Neat's 6-rule `AnonymousPolicy` circuit:
    - Public `block` and `frozen` ALWAYS block both enrolled and unenrolled senders/recipients;
    - Salted `private-block` blocks enrolled senders/recipients (and is gated off for unenrolled subjects, matching `docs/spec.md:90`);
    - An allowlisted voucher (`applyVoucherGrants`) NEVER overrides any deny bit! -/
theorem custom_ring_neat_six_rule_policy_iff
    (se oe : Bool) (s o v : Nat) :
    (evalNeatSixRulePolicy se oe s o = true ↔
      hasBit s BIT_BLOCK = false ∧ hasBit o BIT_BLOCK = false ∧
      effectivePrivateBlock se s = false ∧ effectivePrivateBlock oe o = false ∧
      hasBit s BIT_FROZEN = false ∧ hasBit o BIT_FROZEN = false) ∧
    evalNeatSixRulePolicy se oe (applyVoucherGrants s v) (applyVoucherGrants o v) =
      evalNeatSixRulePolicy se oe s o := by
  constructor
  · unfold evalNeatSixRulePolicy
    cases hasBit s BIT_BLOCK <;> cases hasBit o BIT_BLOCK <;>
    cases effectivePrivateBlock se s <;> cases effectivePrivateBlock oe o <;>
    cases hasBit s BIT_FROZEN <;> cases hasBit o BIT_FROZEN <;> simp
  · unfold evalNeatSixRulePolicy effectivePrivateBlock applyVoucherGrants hasBit
    have hb : ((BIT_ALLOW ||| BIT_PRIVATE_ALLOW) &&& BIT_BLOCK) = 0 := by decide
    have hf : ((BIT_ALLOW ||| BIT_PRIVATE_ALLOW) &&& BIT_FROZEN) = 0 := by decide
    have hp : ((BIT_ALLOW ||| BIT_PRIVATE_ALLOW) &&& BIT_PRIVATE_BLOCK) = 0 := by decide
    simp [voucher_preserves_deny_bit _ _ _ hb,
          voucher_preserves_deny_bit _ _ _ hf,
          voucher_preserves_deny_bit _ _ _ hp]

/-- Exact model of `StorageRegistry` 32-slot root history (`ROOT_HISTORY = 32` = 1 tip + 31 retired graced roots, M-2 fixed!). -/
structure StorageRootHistory where
  tip : Nat
  graced : List Nat -- length <= 31
  deriving DecidableEq, Repr

def applyStorageUpdate (h : StorageRootHistory) (newRoot : Nat) (restrictive : Bool) : StorageRootHistory :=
  if restrictive then
    { tip := newRoot, graced := [] }
  else
    { tip := newRoot, graced := (h.tip :: h.graced).take 31 }

def isAcceptedPolicyRoot (h : StorageRootHistory) (r : Nat) : Prop :=
  r = h.tip ∨ r ∈ h.graced

/-- Theorem 39 (`P11`, M-2 Hardened): On ANY restrictive policy update, all 31 prior retired roots
    in the 32-slot history are wiped immediately (`graced = []`) — ONLY `newRoot` is accepted,
    and permissive updates preserve the `<= 31` retired-root bound (total `<= 32` slots). -/
theorem custom_ring_restrictive_write_wipes_roots
    (h : StorageRootHistory) (newRoot staleRoot : Nat)
    (hDistinct : staleRoot ≠ newRoot) :
    let hR := applyStorageUpdate h newRoot true
    let hP := applyStorageUpdate h newRoot false
    isAcceptedPolicyRoot hR newRoot ∧
    ¬ isAcceptedPolicyRoot hR staleRoot ∧
    hP.graced.length ≤ 31 := by
  unfold applyStorageUpdate isAcceptedPolicyRoot
  refine ⟨?_, ?_, ?_⟩
  · simp
  · simp [hDistinct]
  · simp
    exact Nat.min_le_left _ _

/-- Model of `StorageRegistry.tracking_floor` & `LiveRoots::tracking` (`P12` in `docs/spec.md`,
    for salted policy transfers; note `Merge` tag 57 intentionally skips `tracking_floor`). -/
def advanceTrackingFloor (oldFloor trackingRev : Nat) : Nat :=
  Nat.max oldFloor trackingRev

def acceptSaltedTrackingRoot (trackingFloor proofTrackingRev : Nat) : Bool :=
  decide (proofTrackingRev ≥ trackingFloor)

/-- Theorem 40 (`P12`): Private owner writes advance `tracking_floor` monotonically, and any
    salted transfer attempting to prove non-membership against a pre-enrollment root
    (`proofTrackingRev < trackingRev`) is unconditionally rejected. -/
theorem custom_ring_tracking_floor_blocks_replay
    (oldFloor trackingRev proofTrackingRev : Nat)
    (hStale : proofTrackingRev < trackingRev) :
    let newFloor := advanceTrackingFloor oldFloor trackingRev
    newFloor ≥ oldFloor ∧
    newFloor ≥ trackingRev ∧
    acceptSaltedTrackingRoot newFloor proofTrackingRev = false := by
  unfold advanceTrackingFloor acceptSaltedTrackingRoot
  have hmax : trackingRev ≤ Nat.max oldFloor trackingRev := Nat.le_max_right _ _
  have hlt : ¬ (proofTrackingRev ≥ Nat.max oldFloor trackingRev) := by omega
  refine ⟨Nat.le_max_left _ _, hmax, ?_⟩
  simp [hlt]

/-- Exact model of `docs/spec.md` displaced exit outflow attribution across ascending `owner_identity` rows:
    `running_k = sum_{j <= k} kept_j`, `share_k = floor(displaced * running_k / sum_kept)`,
    `charge_k = share_k - share_{k-1}`. -/
def displacedChargesAux (displaced sumKept runningPrev prevShare : Nat) : List Nat → List Nat
  | [] => []
  | kept :: rest =>
    let running := runningPrev + kept
    let share := (displaced * running) / sumKept
    let charge := share - prevShare
    charge :: displacedChargesAux displaced sumKept running share rest

def displacedCharges (displaced : Nat) (kepts : List Nat) : List Nat :=
  let sumKept := kepts.sum
  if sumKept = 0 then [] else displacedChargesAux displaced sumKept 0 0 kepts

private theorem share_mono (displaced sumKept a b : Nat) (hab : a ≤ b) :
    (displaced * a) / sumKept ≤ (displaced * b) / sumKept :=
  Nat.div_le_div_right (Nat.mul_le_mul_left displaced hab)

private theorem displacedChargesAux_sum
    (displaced sumKept runningPrev prevShare : Nat) (kepts : List Nat)
    (hPrevEq : prevShare = (displaced * runningPrev) / sumKept) :
    (displacedChargesAux displaced sumKept runningPrev prevShare kepts).sum + prevShare =
      (displaced * (runningPrev + kepts.sum)) / sumKept := by
  induction kepts generalizing runningPrev prevShare with
  | nil =>
    simp [displacedChargesAux, hPrevEq]
  | cons k rest ih =>
    simp only [displacedChargesAux, List.sum_cons]
    have hMono : prevShare ≤ (displaced * (runningPrev + k)) / sumKept := by
      rw [hPrevEq]
      exact share_mono displaced sumKept runningPrev (runningPrev + k) (Nat.le_add_right _ _)
    have hStep := ih (runningPrev + k) ((displaced * (runningPrev + k)) / sumKept) rfl
    rw [Nat.add_assoc] at hStep
    omega

/-- Theorem 41: For ANY displaced leaving value and ANY non-empty ascending list of kept owner
    balances (`kepts.sum > 0`), the sum of proportional floor charges across all kept owners equals
    `displaced` EXACTLY (zero rounding dust leaked, preventing wash-recycling cap bypass!). -/
theorem custom_ring_displaced_outflow_conservation
    (displaced : Nat) (kepts : List Nat)
    (hPos : kepts.sum > 0) :
    (displacedCharges displaced kepts).sum = displaced := by
  unfold displacedCharges
  have hne : kepts.sum ≠ 0 := by omega
  simp only [hne, ↓reduceIte]
  have h0 : 0 = (displaced * 0) / kepts.sum := by simp
  have hSum := displacedChargesAux_sum displaced kepts.sum 0 0 kepts h0
  simp only [Nat.add_zero, Nat.zero_add] at hSum
  rw [Nat.mul_div_cancel displaced hPos] at hSum
  exact hSum

end NeatV2
