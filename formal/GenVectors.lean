import XmrPtlc.Spec
import Lean.Data.Json

/-!
Exports `vectors.json`: deterministic differential test vectors produced by
executing `XmrPtlc.step`. A failed instruction leaves the world unchanged (as
a failed Solana transaction does) and the trace continues.
-/

open XmrPtlc Lean

def ALICE : Nat := 1
def BOB : Nat := 2
def MALLORY : Nat := 3

/-- Rent-exempt minimum for the 232-byte escrow account under the default
`Rent` sysvar; the Rust harness asserts it reads the same value on-chain. -/
def RENT : Nat := 2505600

def SA : Nat := 1234567890123456789012345678901234567890123456789012345678901234567890
def SB : Nat := 987654321098765432109876543210987654321098765432109876543210987654321
def AMT : Nat := 1000000000
def T1C : Nat := 1000
def T1R : Nat := 2500    -- T1C + 1500 (minimum claim window)
def T2 : Nat := 20500    -- T1R + 18000 (minimum slash gap)

def world0 : World :=
  { aliceId := ALICE, bobId := BOB, balA := 5000000000, balB := 20000000000,
    ext := 0, rent := RENT, esc := none }

def okInit : Ix := .init BOB ALICE (.sub SA) (.sub SB) AMT T1C T1R T2

def ptJson : Point → Json
  | .sub k => Json.mkObj [("kind", "sub"), ("k", toString k)]
  | .torsion k o => Json.mkObj [("kind", "torsion"), ("k", toString k), ("ord", o)]
  | .offCurve => Json.mkObj [("kind", "offCurve")]

def ixJson : Ix → Json
  | .init s a sa sb amt t1c t1r t2 => Json.mkObj [("op", "init"), ("signer", s), ("alice", a),
      ("sa", ptJson sa), ("sb", ptJson sb), ("amount", amt), ("t1c", t1c), ("t1r", t1r), ("t2", t2)]
  | .lockClaim s c => Json.mkObj [("op", "lock_claim"), ("signer", s), ("cosigner", c)]
  | .finalizeClaim s x => Json.mkObj [("op", "finalize_claim"), ("signer", s), ("secret", toString x)]
  | .expireClaimLock s => Json.mkObj [("op", "expire_claim_lock"), ("signer", s)]
  | .lockCancel s => Json.mkObj [("op", "lock_cancel"), ("signer", s)]
  | .executeRefund s x => Json.mkObj [("op", "execute_refund"), ("signer", s), ("secret", toString x)]
  | .slashGrief s => Json.mkObj [("op", "slash_grief"), ("signer", s)]
  | .closeEscrow s => Json.mkObj [("op", "close_escrow"), ("signer", s)]

def worldJson (w : World) : Json :=
  Json.mkObj [("balA", w.balA), ("balB", w.balB), ("ext", w.ext),
    ("escrow", match w.esc with
      | none => Json.null
      | some e => Json.mkObj [("state", e.state.code), ("bal", e.bal), ("amount", e.amount),
          ("revealed", match e.revealed with | some s => toString s | none => Json.null)])]

def trace (w : World) : List (Nat × Ix) → List Json
  | [] => []
  | (now, ix) :: rest =>
    match step w now ix with
    | .ok w' => Json.mkObj [("slot", now), ("ix", ixJson ix),
        ("expect", Json.mkObj [("ok", true)]), ("after", worldJson w')] :: trace w' rest
    | .error e => Json.mkObj [("slot", now), ("ix", ixJson ix),
        ("expect", Json.mkObj [("ok", false), ("code", e.code)]), ("after", worldJson w)] :: trace w rest

def scenario (name : String) (sched : List (Nat × Ix)) (w : World := world0) : Json :=
  Json.mkObj [("name", name), ("balA", w.balA), ("balB", w.balB), ("steps", Json.arr (trace w sched).toArray)]

def scenarios : List Json := [
  scenario "happy_claim" [
    (100, okInit),
    (150, .finalizeClaim ALICE SA),            -- not ClaimLocked yet
    (160, .lockCancel BOB),                    -- before t1_cancel_start
    (200, .lockClaim BOB BOB),                 -- wrong signer
    (200, .lockClaim ALICE ALICE),             -- no Bob approval
    (200, .lockClaim ALICE MALLORY),           -- wrong co-signer
    (200, .lockClaim ALICE BOB),
    (210, .lockClaim ALICE BOB),                   -- replay
    (1500, .lockCancel BOB),                   -- boundary race: blocked after lock_claim
    (1500, .executeRefund BOB SB),             -- refund from ClaimLocked
    (1600, .finalizeClaim BOB SA),             -- wrong signer
    (1600, .finalizeClaim ALICE 0),            -- zero scalar
    (1600, .finalizeClaim ALICE (SA + L)),     -- non-canonical s + L
    (1600, .finalizeClaim ALICE L),            -- s = L
    (1600, .finalizeClaim ALICE SB),           -- wrong secret
    (2499, .finalizeClaim ALICE SA),           -- last valid slot
    (2600, .finalizeClaim ALICE SA),           -- replay on terminal
    (2600, .slashGrief ALICE),                 -- terminal
    (2600, .closeEscrow ALICE),                -- secret-erasure attempt by the wrong party
    (2700, .closeEscrow BOB),
    (2800, .closeEscrow BOB),                  -- double close
    (2800, .lockClaim ALICE BOB)],                 -- dead account
  scenario "refund_two_step" [
    (100, okInit),
    (999, .lockCancel BOB),                    -- too early
    (1000, .lockCancel ALICE),                 -- wrong signer
    (1000, .lockCancel BOB),
    (1001, .lockClaim ALICE BOB),                  -- blocked after lock_cancel
    (1001, .finalizeClaim ALICE SA),           -- claim from CancelLocked
    (1002, .executeRefund BOB SA),             -- wrong secret
    (1002, .executeRefund BOB 0),
    (1002, .executeRefund BOB (SB + L)),
    (1003, .executeRefund BOB SB),
    (1004, .executeRefund BOB SB),             -- replay
    (1005, .closeEscrow BOB),                  -- wrong party: Alice still needs s_b
    (1006, .closeEscrow ALICE)],
  scenario "alice_lock_and_vanish" [
    (100, okInit),
    (500, .lockClaim ALICE BOB),
    (2499, .expireClaimLock BOB),              -- too early
    (2500, .expireClaimLock ALICE),            -- wrong signer
    (2500, .expireClaimLock BOB),
    (2600, .finalizeClaim ALICE SA),           -- too late: CancelLocked
    (2600, .executeRefund BOB SB),
    (2700, .closeEscrow ALICE)],
  scenario "claim_window_expired" [
    (100, okInit),
    (500, .lockClaim ALICE BOB),
    (2500, .finalizeClaim ALICE SA)],          -- t1_claim_reveal_end reached
  scenario "bob_passive_open_slash" [
    (100, okInit),
    (20499, .slashGrief ALICE),                -- too early
    (20500, .slashGrief BOB),                  -- wrong signer
    (20500, .slashGrief ALICE),
    (20600, .closeEscrow BOB),                 -- wrong party
    (20600, .closeEscrow ALICE)],
  scenario "bob_open_never_cancels" [
    (100, okInit),
    (1000, .lockClaim ALICE BOB),                  -- too late to lock claim
    (20500, .lockCancel BOB),                  -- too late to lock cancel
    (20500, .slashGrief ALICE),
    (20501, .closeEscrow ALICE)],
  scenario "cancel_locked_ransom" [
    (100, okInit),
    (1000, .lockCancel BOB),
    (20500, .executeRefund BOB SB),            -- too late
    (20500, .slashGrief ALICE),
    (20501, .executeRefund BOB SB),            -- terminal
    (20502, .closeEscrow ALICE)],
  scenario "claim_locked_slash" [
    (100, okInit),
    (900, .lockClaim ALICE BOB),
    (20500, .slashGrief ALICE),
    (20501, .closeEscrow ALICE)],
  scenario "late_refund_boundary" [
    (100, okInit),
    (20499, .lockCancel BOB),
    (20499, .executeRefund BOB SB),
    (20500, .slashGrief ALICE),
    (20500, .closeEscrow ALICE)],
  scenario "max_canonical_secret" [
    (100, .init BOB ALICE (.sub (L - 1)) (.sub SB) AMT T1C T1R T2),
    (200, .lockClaim ALICE BOB),
    (300, .finalizeClaim ALICE (L - 1)),
    (400, .closeEscrow BOB)],
  scenario "init_validation" [
    (50, .lockClaim ALICE BOB),                                         -- no escrow
    (100, .init ALICE ALICE (.sub SA) (.sub SB) AMT T1C T1R T2),     -- wrong signer
    (100, .init BOB BOB (.sub SA) (.sub SB) AMT T1C T1R T2),         -- same party
    (100, .init BOB ALICE (.sub SA) (.sub SB) 0 T1C T1R T2),         -- zero amount
    (1000, .init BOB ALICE (.sub SA) (.sub SB) AMT T1C T1R T2),      -- now = t1c
    (100, .init BOB ALICE (.sub SA) (.sub SB) AMT T1C (T1C + 1499) (T1C + 1499 + 18000)),
    (100, .init BOB ALICE (.sub SA) (.sub SB) AMT T1C T1R (T1R + 17999)),
    (100, .init BOB ALICE (.sub SA) (.sub SB) AMT T1C (T1C - 1) T2),
    (100, .init BOB ALICE (.sub 0) (.sub SB) AMT T1C T1R T2),        -- identity
    (100, .init BOB ALICE (.torsion SA 2) (.sub SB) AMT T1C T1R T2), -- cofactor torsion
    (100, .init BOB ALICE (.torsion SA 4) (.sub SB) AMT T1C T1R T2),
    (100, .init BOB ALICE (.torsion SA 8) (.sub SB) AMT T1C T1R T2),
    (100, .init BOB ALICE (.sub SA) (.torsion SB 8) AMT T1C T1R T2),
    (100, .init BOB ALICE (.torsion 0 8) (.sub SB) AMT T1C T1R T2),  -- pure torsion point
    (100, .init BOB ALICE (.sub SA) .offCurve AMT T1C T1R T2),
    (100, .init BOB ALICE (.sub SA) (.sub SA) AMT T1C T1R T2),       -- S_a = S_b
    (100, .init BOB ALICE (.sub SA) (.sub (L - SA)) AMT T1C T1R T2), -- S_a + S_b = O
    (100, .init BOB ALICE (.sub SA) (.sub SB) 19998000000 T1C T1R T2), -- rent + amount > balance
    (100, okInit),
    (101, okInit)]                                                  -- re-init
]

def main : IO Unit := do
  let out := Json.mkObj [
    ("spec", "formal/XmrPtlc/Spec.lean"),
    ("L", toString L),
    ("rent", RENT),
    ("parties", Json.mkObj [("alice", ALICE), ("bob", BOB), ("mallory", MALLORY)]),
    ("scenarios", Json.arr scenarios.toArray)]
  IO.FS.writeFile "vectors.json" (out.pretty ++ "\n")
  let n := scenarios.foldl (fun acc s => acc + ((s.getObjValD "steps").getArr?.toOption.map (·.size)).getD 0) 0
  IO.println s!"wrote vectors.json: {scenarios.length} scenarios, {n} steps"
