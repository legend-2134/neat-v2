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

## Phase 2 — Pinocchio SBPFv3 program — GATE 2 GREEN

Commands:
```
./scripts/build-program.sh          # cargo build-sbf --tools-version v1.59 --arch v3 --sbf-out-dir ../../target/deploy
(cd programs/xmr-ptlc && cargo test)   # host unit tests: 3 passed, 0 warnings
cargo test -p swap-sim --test differential --test constants -- --nocapture
```

| Metric | Value |
|---|---|
| `target/deploy/xmr_ptlc.so` | **19,720 bytes** (< 25,600 hard; stretch < 16,384 not reached) |
| ELF | EM_BPF, e_flags 0x3 (SBPFv3), 3 program headers: R @ 0x0, X @ 0x1_0000_0000 |
| Deploy rent (SIMD-0437 step 3) | (19,720 + 173) × 2,575 + 422,300 = **51,646,775 lamports** (≈ 0.0516 SOL) |
| Escrow rent-exempt minimum (232 B, Rent sysvar) | 2,505,600 lamports, read dynamically on-chain |
| Compiler warnings | 0 (SBF build), 0 (host build/test) |
| Lean differential replay | **94/94 steps, 11/11 scenarios exact** (verdict, error code, balances, escrow state/lamports/amount/revealed secret) under `LiteSVM::with_mainnet_features()` (snapshot 2026-09-27, SBPFv3 active) |
| On-chain deps (`programs/xmr-ptlc/Cargo.lock`) | five8, five8_const, five8_core, pinocchio 0.10.2, pinocchio-system 0.5.0, solana-account-view, solana-address 2.5.0, solana-define-syscall, solana-instruction-view, solana-program-error. **No curve25519-dalek, no borsh** (script fails if either appears) |

CU per instruction (successful steps of the vector replay, `target/cu_report.json`):

| instruction | CU |
|---|---|
| init_escrow | 10,337 – 14,837 (varies with the PDA bump search in `try_find_program_address`; includes 2× subgroup checks + System CreateAccount CPI) |
| lock_claim | 301 |
| finalize_claim | 2,623 – 2,902 |
| expire_claim_lock | 304 |
| lock_cancel | 308 |
| execute_refund | 2,629 |
| slash_grief | 326 |
| close_escrow | 232 – 233 |

### Implementation notes
* `#![no_std]`, `no_allocator!()`, `nostd_panic_handler!()` (location-only `sol_panic_`, no `core::fmt` in our code), no `msg!`, explicit `ProgramError::Custom(n)` codes identical to Lean.
* Profile: opt-level "z", lto "fat", codegen-units 1, panic "abort", strip "symbols".
* Curve checks use only `sol_curve_validate_point` / `sol_curve_group_op` (ADD, MUL) on CURVE25519_EDWARDS.
* Rent: raw `sol_get_sysvar(Rent)` read + integer math (threshold 2.0 or 1.0/SIMD-0194). Pinocchio's
  `try_minimum_balance` was avoided: it links a soft-float fallback.
* PDA `[b"ptlc", swap_id, bob]` with canonical bump (`try_find_program_address`) so there is exactly one escrow per (swap, maker).
* Pre-funded-PDA griefing: if the PDA already holds lamports, init uses Transfer + Allocate + Assign instead of CreateAccount.
* Payouts move exactly `amount`; the escrow keeps its rent reserve until `close_escrow` zeroes data, pays all lamports to the authorised closer and closes the account.

### Edge cases discovered
1. **Non-canonical point encodings (found while implementing, not in the Lean abstraction).** `validate_point` (dalek
   `decompress`) accepts y ≥ p aliases and the sign-bit-set identity `[1,0,…,0,0x80]`. The latter decodes to 𝒪, differs
   from the `[1,0,…,0]` byte check, and *passes* `(L−1)·P + P = 𝒪`. Separately, a non-canonical `S_a` makes `MUL(s,G) == S_a`
   byte-equality unsatisfiable, so a malicious Bob could brick Alice's claim. Fix: a pure-byte canonical-encoding check
   (masked y < p and y ≠ 1) runs before the subgroup check. Byte equality of stored points is then exactly point equality.
   Covered by red-team tests (Phase 5).
2. **Toolchain: platform-tools v1.48 (cargo-build-sbf 2.3.13 default) emits a pre-final SBPFv3 ELF** (EM_SBPF=263, text @0,
   6 segments). Mainnet's strict v3 loader (solana-sbpf 0.21) rejects it ("invalid file header"). v1.52 dropped the
   `sbpfv3-solana-solana` triple. **v1.59 (2026-12-17) emits the final layout** and works with cargo-build-sbf 2.3.13 via
   `--tools-version v1.59`. The global Solana CLI was left at 2.3.13 (other projects depend on it).
3. Host test toolchain: LiteSVM 0.17/0.18 pull agave 4.3+/4.4 (rustc ≥ 1.97.1); pinned **LiteSVM 0.16.0** (agave 4.2.2,
   solana-sbpf 0.21.1, still carries the mainnet feature snapshot with SBPFv3). `.cargo/config.toml` sets
   `incompatible-rust-versions = "fallback"` with workspace `rust-version = "1.96"`.
4. `solana-address` pinned to 2.5.0 in the program lockfile (2.6+ needs rustc 1.89; kept after moving to v1.59 for lockfile stability).
## Phase 3 — xmr-core — pending
## Phase 4 — rfq-engine — pending
## Phase 5 — red team + simulator — pending
