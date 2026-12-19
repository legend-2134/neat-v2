# xmr-sol-ptlc — build state

Zero-custody Monero ↔ Solana Ed25519 PTLC engine. LOCAL ONLY: no remotes, no
devnet/mainnet deploys.

## Layout

| Path | What |
|---|---|
| `formal/` | Lean 4 spec (`XmrPtlc/Spec.lean`), proofs (`XmrPtlc/Proofs.lean`), vector exporter (`GenVectors.lean`), gate script `check.sh`, output `vectors.json` |
| `programs/xmr-ptlc/` | Pinocchio `no_std` SBPFv3 escrow. **Separate Cargo workspace** (own `Cargo.lock`), built by platform-tools rustc 1.84 |
| `crates/xmr-core/` | Monero keys/address, Schnorr PoK, shared 2-of-2 keys, L1 output crypto, vault, LWS, Split & Sweep planner (host + wasm32) |
| `crates/rfq-engine/` | Signed Maker RFQ, tiered conf pricing, ranking, disjoint-maker selection, timelock safety |
| `apps/swap-sim/` | LiteSVM harness: Lean differential replay, red-team suite, end-to-end simulator |

## Phase 0 — environment (2026-12-18)

| Tool | Version | Notes |
|---|---|---|
| rustc / cargo (host) | 1.96.0 | |
| rustup targets | aarch64-apple-darwin, wasm32-unknown-unknown | wasm32 added: `rustup target add wasm32-unknown-unknown` |
| solana-cli / cargo-build-sbf | 2.3.13 (Agave) | `--arch v0..v3` supported |
| platform-tools | v1.48 (rustc 1.84.1-dev) | constrains on-chain deps: pinocchio 0.10.x (MSRV 1.84), pinocchio-system 0.5.0 |
| Lean / Lake | 4.37.1 / 5.0.0 | installed via elan: `elan-init.sh -y --default-toolchain leanprover/lean4:stable --no-modify-path` |
| LiteSVM (host tests) | 0.17.0 | 0.18.x needs rustc 1.97.1 |
| monerod | MISSING | Phase 5 uses deterministic Monero L1 output crypto (`xmr-core::l1`) instead of regtest |
| wasm-pack | MISSING | not needed; `cargo check --target wasm32-unknown-unknown` is the gate |

No Mathlib: the formalisation uses Lean core only (`omega`, `simp`, `split`).

## Phase 1 — Lean 4 formal spec — GATE 1 GREEN

Command: `./formal/check.sh` → exit 0.

* Source audit: no `sorry` / `admit` / `axiom` in any Lean source.
* `lake build`: 0 errors, 0 warnings.
* `#print axioms` on all 20 theorems: only `propext`, `Classical.choice`, `Quot.sound`.
* `vectors.json`: 11 scenarios, 94 steps (valid + invalid transitions).

### Model
* Subgroup ⟨G⟩ ≅ ℤ/L, `Point.sub k` = k·G with k < L (canonical encoding). Torsion
  (`k·G + T`, ord(T) ∈ {2,4,8}) and off-curve encodings are explicit constructors so
  `init_escrow` validation is part of the spec. `mulG s = sub (s mod L)` is exactly the
  group isomorphism, so vectors carry real 256-bit scalars that the Rust harness lifts
  to real Ed25519 points with curve25519-dalek (off-chain only).
* World: Alice/Bob/other balances + optional escrow (state, parties, points, revealed
  secret, amount, timelocks, PDA lamports) + dynamic `rent`.
* 8 instructions; a failed instruction leaves the world unchanged (like a failed tx).
* Error codes (`ProgramError::Custom`): 1 WrongSigner, 2 BadState, 3 TooEarly,
  4 TooLate, 5 BadTimelocks, 6 ZeroAmount, 7 SameParty, 8 BadPoint, 9 NonCanonicalScalar,
  10 SecretMismatch, 11 InsufficientFunds, 12 DegeneratePair, 14 InvalidAccount
  (escrow is not a live program account). Rust-only: 13 InvalidInstruction, 15 Overflow.
* Check order is part of the spec (Rust must match): escrow exists → signer → state →
  slot → scalar canonical → discrete log. `init`: signer → not-initialised → alice≠bob →
  amount>0 → timelocks → prime-order → degenerate pair → Bob's funds.
  `close_escrow`: state terminal → correct closer.

### Theorems (`formal/XmrPtlc/Proofs.lean`)
| Directive name | Lean theorem(s) |
|---|---|
| claim_cancel_mutual_exclusion | `claim_cancel_mutual_exclusion`, `finalize_requires_claim_lock`, `refund_requires_cancel_lock`, `lock_cancel_blocked_after_claim_lock` |
| no_secret_before_lock | `no_secret_before_lock` (lock_claim / lock_cancel / expire take no scalar, change no secret and no balance), `slash_reveals_nothing` |
| anti_griefing_liveness | `anti_griefing_liveness` (≥ t2: Alice slashes, paid exactly `amount`, rent stays; < t2: Bob reaches `Refunded` revealing s_b from Open/ClaimLocked/CancelLocked within the windows) |
| close_escrow_preserves_secret_availability | `close_escrow_preserves_secret_availability`, `close_requires_terminal`, `close_pays_only_rent`, `closed_is_dead` |
| terminal_states_absorbing | `terminal_states_absorbing` (only `close_escrow` succeeds; `amount` never paid twice) |
| exact_lamport_conservation | `exact_lamport_conservation` (all 8 instructions, unconditional), `credit_total` |
| canonical_scalar_bounds | `canonical_scalar_bounds` |
| (extra) | `inv_step`/`inv_run`/`inv_empty` reachability invariant (rent separation: live ⇒ bal = rent + amount, terminal ⇒ bal = rent, Claimed/Refunded ⇒ valid revealed secret), `key_recovery`, `settlement_enables_recovery` |

### Edge cases / decisions
* The directive's layout list sums to **232 bytes**, not ≤ 200: 8 header + 6×32 + 4×8.
  Kept the specified layout (all fields are needed); recorded the discrepancy here.
* `slash_grief` from `ClaimLocked` after t2 is allowed (per directive): Bob had ≥ 18 000
  slots to `expire_claim_lock` + refund.
* Tx fees are outside the model; the LiteSVM harness uses a separate fee payer so the
  (escrow, alice, bob) conservation is checked exactly.
* Re-`init` after `close_escrow` with the same `swap_id` is possible (account gone). It
  creates a brand-new escrow funded by Bob, which hurts nobody. Clients must never reuse
  `swap_id`.

## Phase 2 — program — pending
## Phase 3 — xmr-core — pending
## Phase 4 — rfq-engine — pending
## Phase 5 — red team + simulator — pending
