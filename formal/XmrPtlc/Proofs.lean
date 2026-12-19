import XmrPtlc.Spec
namespace XmrPtlc

@[simp] theorem credit_esc (w : World) (id a : Nat) : (w.credit id a).esc = w.esc := by
  unfold World.credit; split <;> (try split) <;> rfl
@[simp] theorem credit_rent (w : World) (id a : Nat) : (w.credit id a).rent = w.rent := by
  unfold World.credit; split <;> (try split) <;> rfl
theorem credit_total (w : World) (id a : Nat) : (w.credit id a).total = w.total + a := by
  unfold World.credit
  by_cases h1 : id = w.aliceId
  · rw [ite_eq_left h1]; simp [World.total]; omega
  · rw [ite_eq_right h1]; by_cases h2 : id = w.bobId
    · rw [ite_eq_left h2]; simp [World.total]; omega
    · rw [ite_eq_right h2]; simp [World.total]; omega

theorem exact_lamport_conservation (w w' : World) (now : Nat) (ix : Ix)
    (h : step w now ix = .ok w') : w'.total = w.total := by
  cases ix <;> simp only [step, payout] at h <;> (repeat' split at h) <;>
    (try simp at h) <;> (try subst h) <;> (try rw [credit_total]) <;>
    simp_all [World.total, escBal] <;> omega


/-! ## Mutual exclusion and the two-phase lock -/

/-- `finalize_claim` can never succeed from `CancelLocked`, and
`execute_refund` can never succeed from `Open` or `ClaimLocked`. -/
theorem claim_cancel_mutual_exclusion (w : World) (e : Escrow) (now sig s : Nat)
    (he : w.esc = some e) :
    (e.state = .cancelLocked → ∃ err, step w now (.finalizeClaim sig s) = .error err) ∧
    ((e.state = .open_ ∨ e.state = .claimLocked) →
      ∃ err, step w now (.executeRefund sig s) = .error err) := by
  constructor
  · intro hs; simp only [step, he]
    by_cases h1 : sig ≠ e.alice
    · exact ⟨_, ite_eq_left h1⟩
    · rw [ite_eq_right h1, ite_eq_left (by rw [hs]; decide)]; exact ⟨_, rfl⟩
  · intro hs; simp only [step, he]
    by_cases h1 : sig ≠ e.bob
    · exact ⟨_, ite_eq_left h1⟩
    · rw [ite_eq_right h1, ite_eq_left (by rcases hs with hs | hs <;> rw [hs] <;> decide)]; exact ⟨_, rfl⟩

/-- Successful settlements come only from the matching lock state. -/
theorem finalize_requires_claim_lock (w w' : World) (now sig s : Nat)
    (h : step w now (.finalizeClaim sig s) = .ok w') :
    ∃ e, w.esc = some e ∧ e.state = .claimLocked := by
  simp only [step] at h; split at h
  · simp at h
  · rename_i e he; refine ⟨e, he, ?_⟩
    repeat' split at h
    all_goals first | simp at h | (simp_all [payout]) | skip
    all_goals (rename_i hc _ _ _; simpa using hc)

theorem refund_requires_cancel_lock (w w' : World) (now sig s : Nat)
    (h : step w now (.executeRefund sig s) = .ok w') :
    ∃ e, w.esc = some e ∧ e.state = .cancelLocked := by
  simp only [step] at h; split at h
  · simp at h
  · rename_i e he; refine ⟨e, he, ?_⟩
    repeat' split at h
    all_goals first | simp at h | (simp_all [payout]) | skip
    all_goals (rename_i hc _ _ _; simpa using hc)

/-- Boundary race: once Alice holds `ClaimLocked`, Bob's `lock_cancel` fails
at every slot. -/
theorem lock_cancel_blocked_after_claim_lock (w : World) (e : Escrow) (now sig : Nat)
    (he : w.esc = some e) (hs : e.state = .claimLocked) :
    ∃ err, step w now (.lockCancel sig) = .error err := by
  simp only [step, he]
  by_cases h1 : sig ≠ e.bob
  · exact ⟨_, ite_eq_left h1⟩
  · rw [ite_eq_right h1, ite_eq_left (by rw [hs]; decide)]; exact ⟨_, rfl⟩

/-! ## Reachability invariant -/

/-- Invariant of every live escrow reachable from an empty world. -/
def EscInv (rent : Nat) (e : Escrow) : Prop :=
  e.alice ≠ e.bob ∧ primeOrder e.sa = true ∧ primeOrder e.sb = true ∧
  (e.state.terminal = false → e.revealed = none ∧ e.bal = rent + e.amount) ∧
  (e.state = .claimed →
    (∃ s, e.revealed = some s ∧ canonical s = true ∧ mulG s = e.sa) ∧ e.bal = rent) ∧
  (e.state = .refunded →
    (∃ s, e.revealed = some s ∧ canonical s = true ∧ mulG s = e.sb) ∧ e.bal = rent) ∧
  (e.state = .slashed → e.revealed = none ∧ e.bal = rent)

def Inv (w : World) : Prop :=
  match w.esc with
  | none => True
  | some e => EscInv w.rent e

theorem inv_step (w w' : World) (now : Nat) (ix : Ix) (hi : Inv w)
    (h : step w now ix = .ok w') : Inv w' := by
  cases ix <;> simp only [step, payout] at h <;> (repeat' split at h) <;>
    (try simp at h) <;> (try subst h) <;>
    simp_all [Inv, EscInv, St.terminal] <;> omega

theorem inv_run (w w' : World) (sched : List (Nat × Ix)) (hi : Inv w)
    (h : run w sched = .ok w') : Inv w' := by
  induction sched generalizing w with
  | nil => simp [run] at h; subst h; exact hi
  | cons hd tl ih =>
    obtain ⟨now, ix⟩ := hd
    simp only [run] at h; split at h
    · rename_i w1 h1; exact ih w1 (inv_step w w1 now ix hi h1) h
    · simp at h

theorem inv_empty (w : World) (h : w.esc = none) : Inv w := by simp [Inv, h]

/-! ## No secret before lock -/

/-- `lock_claim`, `lock_cancel` and `expire_claim_lock` take no scalar
argument (see `Ix`) and never change the revealed secret or any balance. -/
theorem no_secret_before_lock (w w' : World) (now sig co : Nat)
    (ix : Ix) (hix : ix = .lockClaim sig co ∨ ix = .lockCancel sig ∨ ix = .expireClaimLock sig)
    (h : step w now ix = .ok w') :
    ∃ e e', w.esc = some e ∧ w'.esc = some e' ∧ e'.revealed = e.revealed ∧
      e'.bal = e.bal ∧ w'.balA = w.balA ∧ w'.balB = w.balB ∧ w'.ext = w.ext := by
  rcases hix with rfl | rfl | rfl <;> simp only [step] at h <;> split at h <;>
    (repeat' split at h) <;> (try simp at h) <;> (try subst h) <;> simp_all

/-- `slash_grief` never reveals a secret: Alice is paid without `s_a`. -/
theorem slash_reveals_nothing (w w' : World) (now sig : Nat) (hi : Inv w)
    (h : step w now (.slashGrief sig) = .ok w') :
    ∃ e', w'.esc = some e' ∧ e'.state = .slashed ∧ e'.revealed = none := by
  simp only [step, payout] at h; split at h <;> (repeat' split at h) <;>
    (try simp at h) <;> (try subst h) <;> simp_all [Inv, EscInv, St.terminal]

/-! ## Canonical scalars -/

theorem canonical_scalar_bounds (w w' : World) (now sig s : Nat) (ix : Ix)
    (hix : ix = .finalizeClaim sig s ∨ ix = .executeRefund sig s)
    (h : step w now ix = .ok w') :
    0 < s ∧ s < L ∧ ∃ e', w'.esc = some e' ∧ e'.revealed = some s := by
  rcases hix with rfl | rfl <;> simp only [step, payout] at h <;> split at h <;>
    (repeat' split at h) <;> (try simp at h) <;> (try subst h) <;>
    simp_all [canonical]

/-! ## Terminal states -/

/-- From `Claimed`, `Refunded` or `Slashed` the only successful instruction is
`close_escrow`, which deletes the account; `amount` is never paid twice. -/
theorem terminal_states_absorbing (w w' : World) (e : Escrow) (now : Nat) (ix : Ix)
    (he : w.esc = some e) (ht : e.state.terminal = true)
    (h : step w now ix = .ok w') :
    (∃ sig, ix = .closeEscrow sig ∧ w' = ({ w with esc := none }).credit sig e.bal) := by
  have hst : e.state = .claimed ∨ e.state = .refunded ∨ e.state = .slashed := by
    cases hs : e.state <;> simp_all [St.terminal]
  rcases hst with hs | hs | hs <;>
  cases ix <;> simp only [step, payout, he] at h <;> (repeat' split at h) <;>
    (try simp at h) <;> (try subst h) <;> simp_all [St.terminal]

/-- With the invariant, `close_escrow` pays out exactly the rent reserve. -/
theorem close_pays_only_rent (w w' : World) (now sig : Nat) (hi : Inv w)
    (h : step w now (.closeEscrow sig) = .ok w') :
    w' = ({ w with esc := none }).credit sig w.rent := by
  simp only [step] at h; split at h
  · simp at h
  · rename_i e he
    repeat' split at h
    all_goals (try simp at h)
    all_goals (try subst h)
    all_goals (rcases e with ⟨st⟩; cases st <;> simp_all [Inv, EscInv, St.terminal])

/-- After close the escrow is gone: every non-`init` instruction fails. -/
theorem closed_is_dead (w : World) (now : Nat) (ix : Ix) (he : w.esc = none)
    (hix : ∀ a b c d e f g h, ix ≠ .init a b c d e f g h) :
    step w now ix = .error .invalidAccount := by
  cases ix with
  | init a b c d e f g k => exact absurd rfl (hix a b c d e f g k)
  | _ => simp [step, he]

/-! ## close_escrow preserves secret availability -/

theorem close_escrow_preserves_secret_availability (w w' : World) (now sig : Nat)
    (hi : Inv w) (h : step w now (.closeEscrow sig) = .ok w') :
    w'.esc = none ∧ ∃ e, w.esc = some e ∧
      ((e.state = .claimed ∧ sig = e.bob ∧ ∃ s, e.revealed = some s ∧ mulG s = e.sa) ∨
       (e.state = .refunded ∧ sig = e.alice ∧ ∃ s, e.revealed = some s ∧ mulG s = e.sb) ∨
       (e.state = .slashed ∧ sig = e.alice)) := by
  simp only [step] at h; split at h
  · simp at h
  · rename_i e he
    repeat' split at h
    all_goals (try simp at h)
    all_goals (try subst h)
    all_goals (rcases e with ⟨st⟩; cases st <;> simp_all [Inv, EscInv, St.terminal])
    all_goals (obtain ⟨_, _, _, ⟨s, hs, _, hm⟩, _⟩ := hi; exact ⟨s, hs, hm⟩)

/-- `close_escrow` is impossible before terminal settlement. -/
theorem close_requires_terminal (w : World) (e : Escrow) (now sig : Nat)
    (he : w.esc = some e) (ht : e.state.terminal = false) :
    step w now (.closeEscrow sig) = .error .badState := by
  simp [step, he, ht]

/-! ## Anti-griefing liveness -/

/-- From any funded non-terminal escrow:
* once `slot ≥ t2_slash_start`, Alice can `slash_grief` WITHOUT any secret and
  receives exactly `amount`, leaving the rent reserve in the PDA;
* before `t2_slash_start`, Bob (knowing `s_b`) can always reach `Refunded`
  — revealing `s_b` — via `lock_cancel`/`expire_claim_lock` + `execute_refund`,
  except in the window where Alice holds `ClaimLocked` and may still reveal. -/
theorem anti_griefing_liveness (w : World) (e : Escrow) (now : Nat)
    (hi : Inv w) (he : w.esc = some e) (hnt : e.state.terminal = false) :
    (e.t2 ≤ now → step w now (.slashGrief e.alice) =
        .ok (({ w with esc := some { e with state := .slashed, revealed := none,
                                            bal := w.rent } }).credit e.alice e.amount)) ∧
    (∀ sbs, canonical sbs = true → mulG sbs = e.sb →
      (e.state = .open_ ∧ e.t1c ≤ now ∧ now < e.t2) ∨
      (e.state = .claimLocked ∧ e.t1r ≤ now ∧ now < e.t2) ∨
      (e.state = .cancelLocked ∧ now < e.t2) →
      ∃ sched w', run w sched = .ok w' ∧ (∀ p ∈ sched, p.1 = now) ∧
        ∃ e', w'.esc = some e' ∧ e'.state = .refunded ∧ e'.revealed = some sbs) := by
  simp only [Inv, he, EscInv] at hi
  obtain ⟨_, _, _, hlive, _⟩ := hi
  obtain ⟨hrev, hbal⟩ := hlive hnt
  constructor
  · intro hnow
    simp [step, he, hnt, payout, hbal, hrev, Nat.not_lt.mpr hnow]
  · intro sbs hc hm hcase
    have hnl : ¬ (w.rent + e.amount < e.amount) := by omega
    rcases hcase with ⟨hs, h1, h2⟩ | ⟨hs, h1, h2⟩ | ⟨hs, h2⟩
    · refine ⟨[(now, .lockCancel e.bob), (now, .executeRefund e.bob sbs)],
        ({ w with esc := some { e with state := .refunded, revealed := some sbs, bal := e.bal - e.amount } }).credit e.bob e.amount,
        ?_, by simp,
        { e with state := .refunded, revealed := some sbs, bal := e.bal - e.amount },
        by simp [World.credit]; split <;> (try split) <;> rfl, rfl, rfl⟩
      simp [run, step, he, hs, Nat.not_lt.mpr h1, Nat.not_le.mpr h2, hc, hm, payout, hbal, hnl]
    · refine ⟨[(now, .expireClaimLock e.bob), (now, .executeRefund e.bob sbs)],
        ({ w with esc := some { e with state := .refunded, revealed := some sbs, bal := e.bal - e.amount } }).credit e.bob e.amount,
        ?_, by simp,
        { e with state := .refunded, revealed := some sbs, bal := e.bal - e.amount },
        by simp [World.credit]; split <;> (try split) <;> rfl, rfl, rfl⟩
      simp [run, step, he, hs, Nat.not_lt.mpr h1, Nat.not_le.mpr h2, hc, hm, payout, hbal, hnl]
    · refine ⟨[(now, .executeRefund e.bob sbs)],
        ({ w with esc := some { e with state := .refunded, revealed := some sbs, bal := e.bal - e.amount } }).credit e.bob e.amount,
        ?_, by simp,
        { e with state := .refunded, revealed := some sbs, bal := e.bal - e.amount },
        by simp [World.credit]; split <;> (try split) <;> rfl, rfl, rfl⟩
      simp [run, step, he, hs, Nat.not_le.mpr h2, hc, hm, payout, hbal, hnl]

/-! ## Key recovery -/

/-- `(s_a + s_b) mod L` is the discrete log of `P_swap = S_a + S_b`. -/
theorem key_recovery (a b : Nat) : mulG ((a + b) % L) = addPt (mulG a) (mulG b) := by
  simp [mulG, addPt, Nat.add_mod]

/-- A successful `execute_refund` publishes an `s` with `s·G = S_b`, so Alice
(holding `s_a`) recovers the full Monero spend key of `P_swap`. Symmetrically
`finalize_claim` publishes `s_a` for Bob. -/
theorem settlement_enables_recovery (w w' : World) (e : Escrow) (now sig s x : Nat)
    (he : w.esc = some e) :
    (step w now (.executeRefund sig s) = .ok w' → mulG x = e.sa →
      mulG ((x + s) % L) = addPt e.sa e.sb) ∧
    (step w now (.finalizeClaim sig s) = .ok w' → mulG x = e.sb →
      mulG ((s + x) % L) = addPt e.sa e.sb) := by
  constructor
  · intro h hx
    simp only [step, he, payout] at h; (repeat' split at h) <;> (try simp at h)
    rename_i hm _ _; rw [key_recovery, hx]; simp_all
  · intro h hx
    simp only [step, he, payout] at h; (repeat' split at h) <;> (try simp at h)
    rename_i hm _ _; rw [key_recovery, hx]; simp_all

/-! ## Bob's approval gate (claim path) -/

/-- `lock_claim` succeeds only when co-signed by the escrow's Bob, so Alice can
never reach `ClaimLocked` (and hence `Claimed`) without Bob's approval, which
he gives only after verifying her XMR lock. -/
theorem claim_requires_bob_approval (w w' : World) (now sig co : Nat)
    (h : step w now (.lockClaim sig co) = .ok w') :
    ∃ e, w.esc = some e ∧ sig = e.alice ∧ co = e.bob ∧ e.state = .open_ := by
  simp only [step] at h; split at h
  · simp at h
  · rename_i e he; refine ⟨e, he, ?_⟩
    repeat' split at h
    all_goals (try simp at h)
    rename_i h1 h2 h3
    simp only [not_or, Classical.not_not] at h1
    exact ⟨h1.1, h1.2, by simpa using h2⟩

/-- Reachable `Claimed` escrows went through a Bob-approved `lock_claim`:
`finalize_claim` is only possible from `ClaimLocked`. -/
theorem claimed_implies_approved_lock (w w' : World) (now sig s : Nat)
    (h : step w now (.finalizeClaim sig s) = .ok w') :
    ∃ e, w.esc = some e ∧ e.state = .claimLocked :=
  finalize_requires_claim_lock w w' now sig s h

end XmrPtlc
