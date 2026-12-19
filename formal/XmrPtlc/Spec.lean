/-!
# XMR ↔ SOL Ed25519 PTLC escrow — executable specification

This file is the single source of truth for the on-chain state machine in
`programs/xmr-ptlc`. The Rust program must agree with `step` on every vector
exported by `GenVectors.lean` (same accept/reject decision, same error code,
same resulting state, balances and revealed secret).

Group model: the prime-order subgroup ⟨G⟩ of Ed25519 is cyclic of prime order
`L`, hence isomorphic to `ZMod L`. We represent the subgroup element `k·G` by
`Point.sub k` with `k < L` (so the encoding is canonical, as compressed Edwards
points are). Points outside the subgroup are modelled explicitly so that the
on-chain validation rules are part of the spec:
* `Point.torsion k ord` — `k·G + T` with `T` a torsion point of order `ord ∈ {2,4,8}`
* `Point.offCurve`      — 32 bytes that do not decode to a curve point
-/

namespace XmrPtlc

/-- Order of the Ed25519 prime-order subgroup. -/
def L : Nat := 2 ^ 252 + 27742317777372353535851937790883648493

/-- Minimum gap (slots) between `t1_cancel_start` and `t1_claim_reveal_end`. -/
def CLAIM_WINDOW_MIN : Nat := 1500
/-- Minimum gap (slots) between `t1_claim_reveal_end` and `t2_slash_start`. -/
def SLASH_GAP_MIN : Nat := 18000

inductive Point where
  | sub (k : Nat)
  | torsion (k : Nat) (ord : Nat)
  | offCurve
  deriving DecidableEq, Repr

/-- `s·G` for a canonical scalar (the syscall rejects non-canonical scalars;
callers check canonicity first). -/
def mulG (s : Nat) : Point := .sub (s % L)

/-- Group addition restricted to the subgroup (all we need for the spec). -/
def addPt : Point → Point → Point
  | .sub a, .sub b => .sub ((a + b) % L)
  | _, _ => .offCurve

/-- On-chain prime-order check: decodes (`validate_point`), is not the
identity, and `(L-1)·P + P = 𝒪`. Exactly the canonical subgroup elements
other than the identity pass. -/
def primeOrder : Point → Bool
  | .sub k => decide (0 < k ∧ k < L)
  | _ => false

/-- `0 < s < L` (strict little-endian compare on-chain, no reduction). -/
def canonical (s : Nat) : Bool := decide (0 < s ∧ s < L)

inductive St where
  | open_ | claimLocked | cancelLocked | claimed | refunded | slashed
  deriving DecidableEq, Repr

def St.code : St → Nat
  | .open_ => 0 | .claimLocked => 1 | .cancelLocked => 2
  | .claimed => 3 | .refunded => 4 | .slashed => 5

def St.terminal : St → Bool
  | .claimed | .refunded | .slashed => true
  | _ => false

/-- Error codes; identical numbering to `ProgramError::Custom(n)` on-chain. -/
inductive Err where
  | wrongSigner        -- 1
  | badState           -- 2
  | tooEarly           -- 3
  | tooLate            -- 4
  | badTimelocks       -- 5
  | zeroAmount         -- 6
  | sameParty          -- 7
  | badPoint           -- 8
  | nonCanonicalScalar -- 9
  | secretMismatch     -- 10
  | insufficientFunds  -- 11
  | degeneratePair     -- 12
  | invalidAccount     -- 14 (escrow is not a live program account)
  deriving DecidableEq, Repr

def Err.code : Err → Nat
  | .wrongSigner => 1 | .badState => 2 | .tooEarly => 3 | .tooLate => 4
  | .badTimelocks => 5 | .zeroAmount => 6 | .sameParty => 7 | .badPoint => 8
  | .nonCanonicalScalar => 9 | .secretMismatch => 10
  | .insufficientFunds => 11 | .degeneratePair => 12 | .invalidAccount => 14

structure Escrow where
  state : St
  alice : Nat
  bob : Nat
  sa : Point
  sb : Point
  revealed : Option Nat
  amount : Nat
  t1c : Nat   -- t1_cancel_start
  t1r : Nat   -- t1_claim_reveal_end
  t2 : Nat    -- t2_slash_start
  bal : Nat   -- escrow PDA lamports
  deriving DecidableEq, Repr

/-- A single-swap world. `aliceId`/`bobId` are the two parties whose balances
we track; `ext` collects lamports paid to any other key (zero in honest runs).
`rent` is the rent-exempt minimum for the escrow account read from the `Rent`
sysvar. -/
structure World where
  aliceId : Nat
  bobId : Nat
  balA : Nat
  balB : Nat
  ext : Nat
  rent : Nat
  esc : Option Escrow
  deriving DecidableEq, Repr

inductive Ix where
  | init (signer alice : Nat) (sa sb : Point) (amount t1c t1r t2 : Nat)
  | lockClaim (signer cosigner : Nat)
  | finalizeClaim (signer : Nat) (s : Nat)
  | expireClaimLock (signer : Nat)
  | lockCancel (signer : Nat)
  | executeRefund (signer : Nat) (s : Nat)
  | slashGrief (signer : Nat)
  | closeEscrow (signer : Nat)
  deriving DecidableEq, Repr

/-- Credit `amt` lamports to account `id`. -/
def World.credit (w : World) (id amt : Nat) : World :=
  if id = w.aliceId then { w with balA := w.balA + amt }
  else if id = w.bobId then { w with balB := w.balB + amt }
  else { w with ext := w.ext + amt }

def escBal : Option Escrow → Nat
  | some e => e.bal
  | none => 0

/-- Total lamports across (escrow, alice, bob, everyone else). -/
def World.total (w : World) : Nat := w.balA + w.balB + w.ext + escBal w.esc

/-- Pay `e.amount` out of the escrow to `to`, moving to state `st` and
recording `rev`. The escrow keeps `e.bal - e.amount ≥ rent`. -/
def payout (w : World) (e : Escrow) (to : Nat) (st : St) (rev : Option Nat) :
    Except Err World :=
  if e.bal < e.amount then .error .insufficientFunds
  else .ok ({ w with esc := some { e with state := st, revealed := rev,
                                          bal := e.bal - e.amount } }.credit to e.amount)

/-- One instruction executed at slot `now`. -/
def step (w : World) (now : Nat) : Ix → Except Err World
  | .init signer alice sa sb amount t1c t1r t2 =>
    if signer ≠ w.bobId then .error .wrongSigner
    else if w.esc.isSome then .error .badState
    else if alice = signer then .error .sameParty
    else if amount = 0 then .error .zeroAmount
    else if ¬ (now < t1c ∧ t1r ≥ t1c ∧ t1r - t1c ≥ CLAIM_WINDOW_MIN ∧
               t2 ≥ t1r ∧ t2 - t1r ≥ SLASH_GAP_MIN) then .error .badTimelocks
    else if ¬ (primeOrder sa ∧ primeOrder sb) then .error .badPoint
    else if sa = sb ∨ addPt sa sb = .sub 0 then .error .degeneratePair
    else if w.balB < w.rent + amount then .error .insufficientFunds
    else .ok { w with
      balB := w.balB - (w.rent + amount)
      esc := some { state := .open_, alice, bob := signer, sa, sb, revealed := none,
                    amount, t1c, t1r, t2, bal := w.rent + amount } }
  | .lockClaim signer cosigner =>
    -- Bob co-signs only after verifying Alice's XMR lock (amount + confirmations):
    -- without this gate Alice could claim Bob's SOL without ever locking XMR.
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if signer ≠ e.alice ∨ cosigner ≠ e.bob then .error .wrongSigner
      else if e.state ≠ .open_ then .error .badState
      else if now ≥ e.t1c then .error .tooLate
      else .ok { w with esc := some { e with state := .claimLocked } }
  | .finalizeClaim signer s =>
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if signer ≠ e.alice then .error .wrongSigner
      else if e.state ≠ .claimLocked then .error .badState
      else if now ≥ e.t1r then .error .tooLate
      else if ¬ canonical s then .error .nonCanonicalScalar
      else if mulG s ≠ e.sa then .error .secretMismatch
      else payout w e e.alice .claimed (some s)
  | .expireClaimLock signer =>
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if signer ≠ e.bob then .error .wrongSigner
      else if e.state ≠ .claimLocked then .error .badState
      else if now < e.t1r then .error .tooEarly
      else .ok { w with esc := some { e with state := .cancelLocked } }
  | .lockCancel signer =>
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if signer ≠ e.bob then .error .wrongSigner
      else if e.state ≠ .open_ then .error .badState
      else if now < e.t1c then .error .tooEarly
      else if now ≥ e.t2 then .error .tooLate
      else .ok { w with esc := some { e with state := .cancelLocked } }
  | .executeRefund signer s =>
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if signer ≠ e.bob then .error .wrongSigner
      else if e.state ≠ .cancelLocked then .error .badState
      else if now ≥ e.t2 then .error .tooLate
      else if ¬ canonical s then .error .nonCanonicalScalar
      else if mulG s ≠ e.sb then .error .secretMismatch
      else payout w e e.bob .refunded (some s)
  | .slashGrief signer =>
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if signer ≠ e.alice then .error .wrongSigner
      else if e.state.terminal then .error .badState
      else if now < e.t2 then .error .tooEarly
      else payout w e e.alice .slashed e.revealed
  | .closeEscrow signer =>
    match w.esc with
    | none => .error .invalidAccount
    | some e =>
      if ¬ e.state.terminal then .error .badState
      else if signer ≠ (if e.state = .claimed then e.bob else e.alice) then .error .wrongSigner
      else .ok ({ w with esc := none }.credit signer e.bal)

/-- Run a schedule of `(slot, ix)` pairs, stopping at the first error. -/
def run (w : World) : List (Nat × Ix) → Except Err World
  | [] => .ok w
  | (now, ix) :: rest => match step w now ix with
    | .ok w' => run w' rest
    | .error err => .error err

end XmrPtlc
