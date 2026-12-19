# xmr-sol-ptlc — build state

Zero-custody Monero ↔ Solana Ed25519 PTLC engine. LOCAL ONLY: no remotes, no
devnet/mainnet deploys.

## Layout

| Path | What |
|---|---|
| `formal/` | Lean 4 spec (`XmrPtlc/Spec.lean`), proofs (`XmrPtlc/Proofs.lean`), vector exporter (`GenVectors.lean`), gate script `check.sh`, output `vectors.json` |
| `programs/xmr-ptlc/` | Pinocchio `no_std` SBPFv3 escrow. **Separate Cargo workspace** (own `Cargo.lock`), built by platform-tools v1.59 |
| `crates/xmr-core/` | Monero keys/address, Schnorr PoK, shared 2-of-2 keys, L1 output crypto, vault, LWS, Split & Sweep planner (host + wasm32) |
| `crates/rfq-engine/` | Signed Maker RFQ, tiered conf pricing, ranking, disjoint-maker selection, timelock safety |
| `apps/swap-sim/` | LiteSVM harness: Lean differential replay, red-team suite, end-to-end simulator |

## Phase 0 — environment (2026-12-18)

| Tool | Version | Notes |
|---|---|---|
| rustc / cargo (host) | 1.96.0 | |
| rustup targets | aarch64-apple-darwin, wasm32-unknown-unknown | wasm32 added: `rustup target add wasm32-unknown-unknown` |
| solana-cli / cargo-build-sbf | 2.3.13 (Agave) | `--arch v0..v3` supported |
| platform-tools | v1.48 default (rustc 1.84.1-dev); **v1.59 used** (rustc 1.95.0-dev) via `--tools-version v1.59` | v1.48 emits a pre-final SBPFv3 ELF (see Phase 2). On-chain deps kept at pinocchio 0.10.2 / pinocchio-system 0.5.0 |
| Lean / Lake | 4.37.1 / 5.0.0 | installed via elan: `elan-init.sh -y --default-toolchain leanprover/lean4:stable --no-modify-path` |
| LiteSVM (host tests) | 0.16.0 | 0.17/0.18 pull agave ≥ 4.3 (rustc ≥ 1.97.1) |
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
## Phase 3 — xmr-core (Monero crypto, vault, LWS, Split & Sweep) — GATE 3 GREEN

Commands: `cargo test -p xmr-core` → **41 passed**; `cargo check -p xmr-core --target wasm32-unknown-unknown` → ok;
`cargo build` / `cargo clippy --all-targets` → 0 warnings.

| Module | Contents | Tests |
|---|---|---|
| `scalar` | `L_BYTES`, `L_MINUS_1_BYTES` (checked vs dalek), strict `canonical_nonzero` (no reduction), `decode_prime_order_point` (canonical encoding, non-identity, torsion-free) | 5 |
| `monero` | Keccak-256 (original Keccak, vectors), `H_s`, seed → spend `b = sc_reduce32(seed)`, view `a = H_s(b)`, Monero Base58 (8→11 blocks), standard address encode/decode with checksum for mainnet/testnet/stagenet; decodes + re-encodes the real General Fund address | 6 |
| `pok` | Schnorr PoK, Fiat–Shamir over `"xmr-sol-ptlc/pok/v1" ‖ swap_id ‖ alice_sol ‖ bob_sol ‖ S_a ‖ S_b ‖ role ‖ S ‖ R`; hedged nonce; strict verification | 5 |
| `swap` | per-swap ephemeral `PartyKeys`, two-round handshake (announce points, then PoK + view share), `verify_counterparty` (rogue-key, S_a = S_b, S_a + S_b = 𝒪, view share opens V), `P_swap`, `v_swap`, shared address, `reconstruct_spend_key` with `x·G == P_swap` check; explicit rogue-key attack test | 4 |
| `l1` | CryptoNote/RingCT output crypto: `R = rG`, `D = 8rV`, `P_out = H_s(D‖i)G + P_swap`, ecdh amount, mask, `C = mask·G + amount·H`; view-only scan verifies exact Pedersen amount; one-time spend key `x_out·G == P_out`; `Confirmations` | 6 |
| `vault` | CSPRNG seed (never from a wallet signature), Argon2id(len-prefixed PIN ‖ domain ‖ wallet-sig entropy [‖ PRF]), AES-256-GCM with header AAD, versioned `XSPV` blob, hex recovery export/import with Keccak checksum, `Zeroizing` throughout | 7 |
| `lws` | `LwsClient` trait (login / get_address_info / get_unspent_outs), `HttpTransport` trait, `LwsConfig` refuses Solana RPC URLs/hosts and `.onion` without Tor, `LocalLwsStub` that scans with the real view key, client-side re-verification of server outputs | 4 |
| `split` | 2-leg Split & Sweep planner: leg 1 → one maker; K ∈ [2, 8] randomized, dust-floored, exactly-conserving leg-2 splits to distinct makers (leg-1 maker excluded), fresh outputs, jitter schedule; `audit()` over explicit (maker, disclosed address) records | 4 |

Caveats (honest):
* No externally published seed → keys → address vector was available offline. Derivation is checked for internal
  consistency plus a real-address decode/checksum round trip only. The build agent's attempt to cross-check with the Python
  `monero` package was denied by the permission system and was not retried.
* Monero `H` is checked as a valid prime-order point ≠ G, not re-derived via `hash_to_point`. Output crypto follows
  Monero's construction but was not checked against a real mainnet transaction (no monerod locally).
* LWS `rct` field layout is a documented local format; the API is a subset of monero-lws. No concrete HTTP transport is bundled.
## Phase 4 — rfq-engine (Maker RFQ, fast-fill tiers) — GATE 4 GREEN

Commands: `cargo test -p rfq-engine` → **16 passed**; 0 rustc / clippy warnings. Deps: ed25519-dalek 2.2 (`verify_strict`), sha2 0.10.

* `QuoteRequest { direction, base_amount, max_slippage_bps, desired_tier, request_id }` carries **no addresses** (a test destructures
  every field, so adding one fails to compile).
* `SignedQuote` is signed over fixed-width LE fields with domain `"xmr-sol-ptlc/rfq/quote/v1"` (189-byte wire format).
  A test flips every single bit of every tier's quote and checks that verification rejects it.
* Tiers: `Instant` (SOL→XMR; maker locks XMR on FINALIZED `init_escrow`), `FastTrack` (XMR→SOL ≤ `fast_fill_cap`, 1–2 confs,
  base + premium), `WhaleStandard` (> cap, 10 confs, base spread). FastTrack requested above the cap is rejected, not downgraded.
* Exact integer pricing (`Price { num, den }` u128, floor in the maker's favour). `MAX_ALL_IN_BPS = 35` including router fee (≤ 5).
* Deterministic ranking (output ↓, confs ↑, fee ↑, maker key ↑, quote_id ↑) and `select_disjoint` for Split & Sweep (leg-1 maker
  excluded from leg 2, all leg-2 makers distinct, backtracking).
* `TimelockPlan::validate` (1,500 / 18,000-slot gaps), `bob_refund_cutoff = t2 − 1,500`, conf-window check at 300 slots per conf.

Design choices to note: `fee_bps` is capped but not re-derived from a router mid (an honest maker with a slightly different mid
would otherwise be rejected); the taker is protected by the all-in slippage bound.
## Phase 5 — red team + simulator — pending
