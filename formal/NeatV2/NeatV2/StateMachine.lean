import NeatV2.Constants

namespace NeatV2

/-- Lifecycle phases of a Neat v2 ROFL job. -/
inductive JobPhase where
  | Pending
  | Shielded
  | Dwelling
  | Completed
  | AbortedToOrigin
  | Expired
  deriving DecidableEq, Repr

/-- Railgun PPOI clean-set attestation outcome inside the enclave. -/
inductive PpoiStatus where
  | Clean
  | Flagged
  | Unattested
  deriving DecidableEq, Repr

/-- Immutable job configuration sealed at creation time. -/
structure JobSpec where
  targetDwellUnix : Nat
  exitJitterSecs : Nat
  exitEOA : Nat
  unshieldToOriginAddr : Nat
  mayanReferrer : Nat
  authNonce : Nat
  intentDigest : Nat
  trancheUsdc : Nat
  deriving DecidableEq, Repr

/-- Reachable enclave + on-chain state for a single Neat v2 job. -/
structure JobState where
  spec : JobSpec
  phase : JobPhase
  ppoiStatus : PpoiStatus
  shieldBlockTs : Nat
  completionTs : Nat
  routerExecuted : Bool
  consumedNonces : List Nat
  consumedDigests : List Nat
  deriving DecidableEq, Repr

/-- Initial pending state created upon sealed job submission. -/
def initJobState (spec : JobSpec) (ppoi : PpoiStatus)
    (priorNonces priorDigests : List Nat) : JobState :=
  { spec := spec
    phase := JobPhase.Pending
    ppoiStatus := ppoi
    shieldBlockTs := 0
    completionTs := 0
    routerExecuted := false
    consumedNonces := priorNonces
    consumedDigests := priorDigests }

/-- Exact operational transition relation enforced by `crates/neat-rofl` + `NeatExitRouter.sol`. -/
inductive Step : JobState → JobState → Prop where
  /-- Autonomous `ShieldForwarderFactory.deployAndShield` confirmed at `blockTs`. -/
  | shield {s : JobState} (blockTs : Nat) :
      s.phase = JobPhase.Pending →
      Step s { s with phase := JobPhase.Shielded, shieldBlockTs := blockTs }

  /-- Enter dwell monitoring after Railgun `Shield` event is anchored. -/
  | enterDwell {s : JobState} :
      s.phase = JobPhase.Shielded →
      Step s { s with phase := JobPhase.Dwelling }

  /-- Clean Mode B stealth exit via `RailgunSmartWallet.transact()` -> `NeatExitRouter.executeWithAuth`.
      Strictly gated by:
        1. `ppoiStatus = Clean` (hard-coded inside ROFL enclave)
        2. `nowTs >= max(targetDwellUnix, shieldBlockTs + MIN_DWELL_SECS)`
        3. `MIN_JITTER <= exitJitterSecs <= MAX_JITTER`
        4. `exitEOA != unshieldToOriginAddr`
        5. `mayanReferrer == 0`
        6. `trancheUsdc <= MAX_BETA_TRANCHE_USDC`
        7. `authNonce ∉ consumedNonces` and `intentDigest ∉ consumedDigests` (replay protection). -/
  | completeCleanExit {s : JobState} (nowTs : Nat) :
      s.phase = JobPhase.Dwelling →
      s.ppoiStatus = PpoiStatus.Clean →
      nowTs ≥ Nat.max s.spec.targetDwellUnix (s.shieldBlockTs + MIN_DWELL_SECS) →
      MIN_JITTER ≤ s.spec.exitJitterSecs →
      s.spec.exitJitterSecs ≤ MAX_JITTER →
      s.spec.exitEOA ≠ s.spec.unshieldToOriginAddr →
      s.spec.mayanReferrer = 0 →
      s.spec.trancheUsdc ≤ MAX_BETA_TRANCHE_USDC →
      s.spec.authNonce ∉ s.consumedNonces →
      s.spec.intentDigest ∉ s.consumedDigests →
      Step s {
        s with
          phase := JobPhase.Completed
          completionTs := nowTs
          routerExecuted := true
          consumedNonces := s.spec.authNonce :: s.consumedNonces
          consumedDigests := s.spec.intentDigest :: s.consumedDigests
      }

  /-- Hard-coded fail-closed compliance abort: flagged or unattested deposits can ONLY
      execute `unshieldToOrigin` back to `unshieldToOriginAddr` (`routerExecuted` remains `false`). -/
  | abortToOrigin {s : JobState} :
      s.phase = JobPhase.Dwelling →
      (s.ppoiStatus = PpoiStatus.Flagged ∨ s.ppoiStatus = PpoiStatus.Unattested) →
      Step s { s with phase := JobPhase.AbortedToOrigin, routerExecuted := false }

  /-- Pending job expires after 24h without sufficient deposit (funds sweepable via `emergencyRefund`). -/
  | expirePending {s : JobState} :
      s.phase = JobPhase.Pending →
      Step s { s with phase := JobPhase.Expired }

/-- Reflexive-transitive closure of `Step` from an initial `initJobState`. -/
inductive Reachable (spec : JobSpec) (ppoi : PpoiStatus)
    (priorNonces priorDigests : List Nat) : JobState → Prop where
  | init : Reachable spec ppoi priorNonces priorDigests
      (initJobState spec ppoi priorNonces priorDigests)
  | step {s s' : JobState} :
      Reachable spec ppoi priorNonces priorDigests s →
      Step s s' →
      Reachable spec ppoi priorNonces priorDigests s'

private theorem invariants_preserved {spec : JobSpec} {ppoi : PpoiStatus}
    {pn pd : List Nat} {s : JobState}
    (hReach : Reachable spec ppoi pn pd s) :
    s.ppoiStatus = ppoi ∧
    s.spec = spec ∧
    (s.routerExecuted = true → s.phase = JobPhase.Completed) ∧
    (∀ x, x ∈ pn → x ∈ s.consumedNonces) ∧
    (∀ y, y ∈ pd → y ∈ s.consumedDigests) := by
  induction hReach with
  | init =>
      refine ⟨rfl, rfl, ?_, fun _ hx => hx, fun _ hy => hy⟩
      intro h; cases h
  | step _ hStep ih =>
      rcases ih with ⟨hPpoi, hSpec, hRouterPhase, hPn, hPd⟩
      cases hStep with
      | shield _ hPend =>
          refine ⟨hPpoi, hSpec, ?_, hPn, hPd⟩
          intro hR
          have hComp := hRouterPhase hR
          rw [hPend] at hComp
          cases hComp
      | enterDwell hSh =>
          refine ⟨hPpoi, hSpec, ?_, hPn, hPd⟩
          intro hR
          have hComp := hRouterPhase hR
          rw [hSh] at hComp
          cases hComp
      | completeCleanExit _ _ _ _ _ _ _ _ _ _ _ =>
          exact ⟨hPpoi, hSpec, fun _ => rfl,
            fun x hx => List.mem_cons_of_mem _ (hPn x hx),
            fun y hy => List.mem_cons_of_mem _ (hPd y hy)⟩
      | abortToOrigin _ _ =>
          refine ⟨hPpoi, hSpec, ?_, hPn, hPd⟩
          intro h; cases h
      | expirePending hPend =>
          refine ⟨hPpoi, hSpec, ?_, hPn, hPd⟩
          intro hR
          have hComp := hRouterPhase hR
          rw [hPend] at hComp
          cases hComp

/-- Theorem 11 (Fail-Closed PPOI Compliance Gate):
    From ANY reachable trace where `ppoi ∈ {Flagged, Unattested}`, `NeatExitRouter.executeWithAuth`
    is provably unreachable (`s.routerExecuted = false` and `s.phase ≠ JobPhase.Completed`).
    If the job reaches a non-expired terminal phase, that phase MUST be `AbortedToOrigin`. -/
theorem ppoi_flagged_never_exits_to_router (spec : JobSpec) (ppoi : PpoiStatus)
    (pn pd : List Nat) (s : JobState)
    (hBadPpoi : ppoi = PpoiStatus.Flagged ∨ ppoi = PpoiStatus.Unattested)
    (hReach : Reachable spec ppoi pn pd s) :
    s.routerExecuted = false ∧
    s.phase ≠ JobPhase.Completed ∧
    ((s.phase = JobPhase.Completed ∨ s.phase = JobPhase.AbortedToOrigin) →
      s.phase = JobPhase.AbortedToOrigin) := by
  induction hReach with
  | init =>
      refine ⟨rfl, ?_, ?_⟩
      · intro h; cases h
      · intro h; cases h with
        | inl h1 => cases h1
        | inr h2 => cases h2
  | step hPrev hStep ih =>
      have hPpoiEq := (invariants_preserved hPrev).1
      cases hStep with
      | shield _ _ =>
          refine ⟨ih.1, ?_, ?_⟩
          · intro h; cases h
          · intro h; cases h with
            | inl h1 => cases h1
            | inr h2 => cases h2
      | enterDwell _ =>
          refine ⟨ih.1, ?_, ?_⟩
          · intro h; cases h
          · intro h; cases h with
            | inl h1 => cases h1
            | inr h2 => cases h2
      | completeCleanExit _ _ hClean _ _ _ _ _ _ _ _ =>
          rw [hPpoiEq] at hClean
          cases hBadPpoi with
          | inl hf => rw [hf] at hClean; cases hClean
          | inr hu => rw [hu] at hClean; cases hClean
      | abortToOrigin _ _ =>
          refine ⟨rfl, ?_, ?_⟩
          · intro h; cases h
          · intro _; rfl
      | expirePending _ =>
          refine ⟨ih.1, ?_, ?_⟩
          · intro h; cases h
          · intro h; cases h with
            | inl h1 => cases h1
            | inr h2 => cases h2

/-- Theorem 12 (Dwell Floor, Key Isolation, Zero Referrer & Replay Safety):
    No transition can reach `Completed` (or execute `NeatExitRouter`) unless:
      1. `completionTs >= max(targetDwellUnix, shieldBlockTs + 3600)`
      2. `exitEOA ≠ unshieldToOriginAddr`
      3. `mayanReferrer = 0`
      4. Neither `authNonce` nor `intentDigest` was already consumed in prior state `(pn, pd)`. -/
theorem dwell_floor_and_key_isolation (spec : JobSpec) (ppoi : PpoiStatus)
    (pn pd : List Nat) (s : JobState)
    (hReach : Reachable spec ppoi pn pd s)
    (hDone : s.phase = JobPhase.Completed ∨ s.routerExecuted = true) :
    s.completionTs ≥ Nat.max spec.targetDwellUnix (s.shieldBlockTs + MIN_DWELL_SECS) ∧
    spec.exitEOA ≠ spec.unshieldToOriginAddr ∧
    spec.mayanReferrer = 0 ∧
    spec.authNonce ∉ pn ∧
    spec.intentDigest ∉ pd := by
  induction hReach with
  | init =>
      cases hDone with
      | inl hc => cases hc
      | inr hr => cases hr
  | step hPrev hStep _ =>
      rcases invariants_preserved hPrev with ⟨_, hSpecEq, hRouterPhase, hPnSub, hPdSub⟩
      cases hStep with
      | shield _ hPend =>
          cases hDone with
          | inl hc => cases hc
          | inr hr =>
              have hComp := hRouterPhase hr
              rw [hPend] at hComp
              cases hComp
      | enterDwell hSh =>
          cases hDone with
          | inl hc => cases hc
          | inr hr =>
              have hComp := hRouterPhase hr
              rw [hSh] at hComp
              cases hComp
      | completeCleanExit _ _ _ hDwell _ _ hIso hRef _ hNotNonce hNotDigest =>
          rw [hSpecEq] at hDwell hIso hRef hNotNonce hNotDigest
          refine ⟨hDwell, hIso, hRef, ?_, ?_⟩
          · intro hIn; exact hNotNonce (hPnSub _ hIn)
          · intro hIn; exact hNotDigest (hPdSub _ hIn)
      | abortToOrigin _ _ =>
          cases hDone with
          | inl hc => cases hc
          | inr hr => cases hr
      | expirePending hPend =>
          cases hDone with
          | inl hc => cases hc
          | inr hr =>
              have hComp := hRouterPhase hr
              rw [hPend] at hComp
              cases hComp

end NeatV2
