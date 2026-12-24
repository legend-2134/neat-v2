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
* `#print axioms` on all **22** theorems: only `propext`, `Classical.choice`, `Quot.sound`.
* `vectors.json`: 11 scenarios, **96** steps (valid + invalid transitions).
* (Numbers updated after the audit remediation: `lock_claim` now takes Bob's co-signature; see **Audit remediation**.)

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
| (added, audit C1) Bob's approval gate | `claim_requires_bob_approval`, `claimed_implies_approved_lock` |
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
| `target/deploy/xmr_ptlc.so` | **20,112 bytes** after the co-sign gate (19,720 before) — < 25,600 hard; stretch < 16,384 not reached |
| ELF | EM_BPF, e_flags 0x3 (SBPFv3), 3 program headers: R @ 0x0, X @ 0x1_0000_0000 |
| Deploy rent (SIMD-0437 step 3) | (20,112 + 173) × 2,575 + 422,300 = **52,656,175 lamports** (≈ 0.0527 SOL) |
| Escrow rent-exempt minimum (232 B, Rent sysvar) | 2,505,600 lamports, read dynamically on-chain |
| Compiler warnings | 0 (SBF build), 0 (host build/test) |
| Lean differential replay | **96/96 steps, 11/11 scenarios exact** (verdict, error code, balances, escrow state/lamports/amount/revealed secret) under `LiteSVM::with_mainnet_features()` (snapshot 2026-09-27, SBPFv3 active) |
| On-chain deps (`programs/xmr-ptlc/Cargo.lock`) | five8, five8_const, five8_core, pinocchio 0.10.2, pinocchio-system 0.5.0, solana-account-view, solana-address 2.5.0, solana-define-syscall, solana-instruction-view, solana-program-error. **No curve25519-dalek, no borsh** (script fails if either appears) |

CU per instruction (successful steps of the vector replay, `target/cu_report.json`):

| instruction | CU |
|---|---|
| init_escrow | 10,335 – 14,835 (varies with the PDA bump search in `try_find_program_address`; includes 2× subgroup checks + System CreateAccount CPI) |
| lock_claim (Alice + Bob co-sign) | 348 |
| finalize_claim | 2,626 – 2,905 |
| expire_claim_lock | 306 |
| lock_cancel | 308 |
| execute_refund | 2,632 |
| slash_grief | 331 |
| close_escrow | 236 – 237 |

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

Commands: `cargo test -p xmr-core` → **45 passed** (41 + 4 remediation tests); `cargo check -p xmr-core --target wasm32-unknown-unknown` → ok;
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

Commands: `cargo test -p rfq-engine` → **22 passed** (16 + 6 remediation tests); 0 rustc / clippy warnings. Deps: ed25519-dalek 2.2 (`verify_strict`), sha2 0.10.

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
## Audit remediation (independent security review after Gates 3/4)

A read-only security-auditor pass over the program, xmr-core and rfq-engine found the following. All fixed, with tests:

| ID | Severity | Finding | Fix |
|---|---|---|---|
| **C1** | **Critical** | **Alice could claim Bob's SOL without ever locking XMR.** The directive's `lock_claim` is signed by Alice alone and gated only by `t1_cancel_start`; nothing tied the claim path to the XMR lock. With Bob funding first (the order the refund path assumes), Alice could `lock_claim` + `finalize_claim(s_a)` with no XMR, or with an unconfirmed lock she then double-spends. Alice locking first instead lets Bob ransom her XMR with no recourse. The Lean proofs held because the model has no XMR side. (Also found independently while building Split & Sweep.) | **Deviation from the directive's instruction list:** `lock_claim` now requires **Bob's co-signature** (accounts `[alice, escrow, bob]`). Bob co-signs only after verifying the XMR lock (exact amount via shared view key, required confirmations). No new state; the 5-state machine, timelocks and every other arm are unchanged. Alice stays protected: if Bob never approves, he must `lock_cancel` + `execute_refund` (revealing `s_b`, so she recovers her XMR) or she slashes at t2. Lean: `Ix.lockClaim signer cosigner`, theorems `claim_requires_bob_approval`, `claimed_implies_approved_lock`; vectors add no-approval / wrong-co-signer cases; red-team `alice_cannot_claim_without_bobs_approval`. |
| H1 | High | Late or failed reveals leak secrets: a `finalize_claim` landing at ≥ t1r (or a bundled `lock_claim`+`finalize_claim` landing at ≥ t1c) fails yet publishes `s_a` in instruction data, and RPC preflight shows it to the RPC operator. The Bob-side mirror is at t2. | Client guards in `rfq-engine::TimelockPlan`: `ALICE_REVEAL_GUARD_SLOTS = 300`, `alice_finalize_cutoff`, `alice_may_broadcast_finalize(slot, claim_lock_finalized)`, `alice_may_broadcast_lock_claim`, plus the existing `bob_refund_cutoff = t2 − 1,500`. Rules documented: never bundle a lock with a reveal; reveal only after the lock is FINALIZED; use your own RPC for reveals. e2e `late_reveal_guards_close_the_failed_tx_leak` demonstrates the leak and the guard. |
| M1 | Medium | The second mover in round 2 could choose `v_b = c − v_a` and force a known shared view key (privacy). | `Announcement {S, V}` in round 1; `verify_counterparty` requires round 2 to match it (`Error::AnnouncementMismatch`); `derive_shared` rejects `v_swap = 0`. |
| M2 | Medium | LWS re-verification did not dedupe one-time keys and cannot prove on-chain inclusion. | Dedupe by one-time key; doc: Bob's approval must check inclusion/depth against an independent node or headers, not LWS alone. |
| M3 | Medium | `select_disjoint` backtracking was exponential (makers can sign many quotes). | Keep each maker's best quote per leg; lexicographic-greedy with a Kuhn bipartite-matching feasibility check (polynomial). Checked against brute force on 400 random instances; 9 legs × 8 makers × 10 quotes returns in < 1 s. |
| L1 | Low | Router fee not counted in the all-in slippage check. | Taker output net of router fee is used. |
| L2 | Low | Split amounts sum to the leg-1 output, so subset-sum linkage by a chain observer is possible. | **Documented, not fixed** (inherent to exact conservation with public escrow amounts). Per-maker disjointness holds; Sybil makers are out of scope. |
| L3 | Low | Vault accepted weak seal params; hostile headers could request 4 GiB × 64 passes; test params were public. | `seal` requires m ≥ 19,456 KiB, t ≥ 2; headers capped at 256 MiB / t ≤ 10 / p ≤ 4 before Argon2; low-cost params behind the `insecure-test-kdf` feature (enabled only by swap-sim). |
| L4 | Low | A torsioned tx pubkey (valid in Monero) aborted the stub scan. | `scan_output` accepts canonical non-identity R (8·v·R clears torsion); the stub skips bad outputs. |

## Phase 5 — red team + end-to-end simulator — GATE 5 GREEN

Command: `./scripts/verify-all.sh` → `ALL GATES GREEN` (Lean check + no Lean warnings, SBPFv3 build + size/lockfile audit,
program host tests, `cargo test --workspace`, wasm32 check, `cargo clippy --workspace --all-targets` with 0 warnings).

Monero side: no `monerod` locally, so L1 is the deterministic CryptoNote/RingCT output crypto in `xmr-core::l1`, served
through `LocalLwsStub` and verified with the shared view key (exact Pedersen amount + confirmation depth).

### Red-team suite (`apps/swap-sim/tests/redteam.rs`, 14 tests, all attacks fail)
| Attack | Result |
|---|---|
| Rogue key `S_b = s'G − S_a`: no PoK / forged PoK with s' / replayed honest proof | `MissingPok` / `InvalidPok` / `InvalidPok` in the handshake (bare-sum attack shown to work first) |
| **Claim without XMR lock (C1)**: lock_claim alone, Bob listed unsigned, sock-puppet co-signer, self co-sign; finalize from Open | `WrongSigner` ×4, `BadState`; Bob cancels + refunds safely |
| Cofactor torsion: `S_a+T` and `S_b+T` for all 7 non-trivial T ∈ E[8], pure torsion, identity | `BadPoint` on-chain |
| Non-canonical encodings: sign-bit identity `[1,0…,0x80]` (shown to decode to 𝒪 and be torsion-free in dalek), every decodable `y+p` alias, off-curve | `BadPoint` on-chain |
| Degenerate pairs: `S_a = S_b`, `S_b = −S_a` | `DegeneratePair` |
| Scalars `0`, `s_a + L` (same point mod L, shown), `L`, `2^256−1`; canonical wrong secret | `NonCanonicalScalar` ×4, `SecretMismatch`; escrow untouched |
| Boundary races: refund from Open, lock_claim at t1c, lock_cancel/refund after ClaimLocked at 4 slots up to t2−1, expire at t1r−1 | `BadState` / `TooLate` / `BadState` / `TooEarly` |
| Secret-erasure closes: Open/ClaimLocked/CancelLocked by anyone; Claimed by Alice/Mallory; Refunded by Bob/Mallory; Slashed by Bob | `BadState` / `WrongSigner`; revealed secret still readable |
| Alice lock-and-vanish | Bob `expire_claim_lock` + `execute_refund`; Alice reconstructs her one-time key from `s_b`, closes |
| Bob passive-Open and CancelLocked ransom | slash at t2 (`TooEarly` at t2−1, `WrongSigner` for Bob); `revealed_secret` stays zero; Alice paid `amount`, closes |
| Terminal replay / double payout / re-init over terminal / double close / ops on dead account | `BadState` ×6, then `InvalidAccount` ×3 |
| Account substitution: forged escrow copy owned by system program, read-only escrow, unsigned Alice, malformed data ×4 | `InvalidAccount` ×2, `WrongSigner`, `InvalidInstruction` ×4 |
| init with another maker's PDA | `InvalidAccount` |
| Pre-funded PDA grief | init still succeeds (Transfer + Allocate + Assign); closer receives rent + dust; exact conservation |

### End-to-end (`tests/e2e.rs`, 6 tests; `tests/split_sweep.rs`, 1 test)
* **Happy claim:** signed RFQ quote (FastTrack, 2 confs, ≤ 35 bps) → `init_escrow` → Alice verifies escrow bytes → Alice locks
  1 XMR → both watch it via LWS with the shared view key (1 conf rejected, 2 accepted) → Bob co-signs `lock_claim` → `finalize_claim(s_a)`
  → Bob reads `s_a` on-chain, reconstructs `x = (s_a + s_b) mod L` with `x·G = P_swap`, derives the one-time key with `x_out·G = P_out` →
  Bob `close_escrow`. **Net rent burned: 0** (Bob is down exactly `amount`).
* **Two-step refund:** `lock_cancel` at t1c → `execute_refund(s_b)` → Alice reconstructs the key and the one-time key → Alice closes.
* **Anti-griefing slash:** from passive Open and from stalled CancelLocked (refund at t2 → `TooLate`); no secret revealed; Alice closes.
* **Late-reveal guard (H1)** and exact `(s_a + s_b) mod L` reconstruction / mainnet address checks.
* **Split & Sweep:** 5 makers quote; leg-1 SOL→XMR to the best maker; plan 3 randomized splits (dust floor 0.05 XMR, jitter
  30–600 s); leg-2 quotes per split; `select_disjoint` picks makers; the plan is re-bound and re-audited; all 4 PTLCs run on the real
  escrow; the user sweeps leg-1 XMR into a sealed/unsealed `HotVault` and funds 3 leg-2 locks from it. Verified on-chain: **4 distinct
  makers, each saw exactly one user address** (leg-1 maker only `sol_in`, each leg-2 maker only its fresh `sol_out_k`); **SOL conserved
  exactly** across all participants, `sol_in` down exactly 10 SOL (all rent returned); **XMR conserved exactly** (leg-1 output =
  sweep fee + Σ splits + 3 lock fees). Sample run: 10 SOL in → 9.949 SOL out over 3 wallets; per-leg fees 20 bps (leg 1) and 30–32 bps
  (leg 2). Each leg is within the 20–35 bps target, so the two-leg round trip costs ≈ 51 bps.

## Final verification report

| Item | Result |
|---|---|
| Lean | 22 theorems, 0 `sorry`/`admit`/`axiom`, axioms ⊆ {propext, Classical.choice, Quot.sound}, 0 warnings, 96 vectors |
| Program | `xmr_ptlc.so` 20,112 B (SBPFv3, final ELF layout, EM_BPF), deploy rent 52,656,175 lamports, no dalek/borsh on-chain |
| Differential | 96/96 Lean steps exact on the real program under the mainnet feature set |
| Tests | xmr-core 45, rfq-engine 22, swap-sim 26 (constants 4, differential 1, e2e 6, redteam 14, split_sweep 1), program host 3 → **96 tests, 0 failures** |
| Warnings | 0 (rustc, clippy `--all-targets`, Lean, SBF build) |
| wasm32 | `cargo check -p xmr-core --target wasm32-unknown-unknown` clean |
| Remote | none: no GitHub remote, no devnet/mainnet deploy |

### Open items / honest limits
* **Directive deviation (C1):** `lock_claim` takes Bob's co-signature. Reverting to Alice-only reintroduces a theft vector.
* No external seed → address vector and no real-transaction check for Monero output crypto (offline; no monerod). `H` is not re-derived via hash-to-point.
* LWS answers are not proof of inclusion. Before co-signing, a production Bob must check the lock against his own node or verified headers.
* Stretch binary target (< 16 KB) not reached: 20,112 B. Remaining weight is mostly Pinocchio CPI glue and two inlined subgroup checks.
* Split & Sweep amounts are subset-sum linkable by a chain observer (L2); maker disjointness is ID-based (Sybil makers out of scope).

---

# Phases 6–9 (directive 2, 2026-12-19)

## Phase 6.1 — program security diff-audit

**Premise correction:** there was **no 16 KB shrink pass**. The stretch target was never reached (Phase 2 recorded it as missed).
The size work (integer rent instead of Pinocchio's soft-float `try_minimum_balance`, `read_unaligned` field reads instead of
bounds-checked slicing, `try_find_program_address` instead of the panicking variant, `#[inline(never)]` on two curve helpers,
platform-tools v1.59) all happened inside the Phase 2 commit `8c13568`, so there is no separate diff. The program has changed in
two commits since: `e1f775e` (C1 co-sign, +8 lines) and this phase (`checked_sub` in two places). This audit therefore covers the
**entire current source** (`programs/xmr-ptlc/src/{processor,curve,state}.rs`), not just a diff.

| # | Requirement | Status | Where (current source) |
|---|---|---|---|
| 1 | Signers: Bob on init (`bob.is_signer()`), expire, lock_cancel, execute_refund; **Alice AND Bob** on lock_claim; Alice on finalize, slash; exact closer on close (Bob iff Claimed, else Alice) | ✅ intact | processor.rs:258 (init), :101–105 (lock_claim co-sign), :118 (finalize), :141/:154/:171 (Bob ops), :194 (slash), :214–215 (close). The signer helper `is` (:95) requires `is_signer()` AND an exact 32-byte key match |
| 2 | Escrow owned by program_id, exactly 232 bytes, writable, version == 1 on every non-init instruction; init derives the canonical PDA `[b"ptlc", swap_id, bob]` and checks writable + not already owned | ✅ intact | :86 (owner/len/writable), :92 (version), :263–270 (PDA, writable, re-init guard). PDA is not re-derived after init, by design: only this program can write data into accounts it owns, so a self-assigned account (System Allocate + Assign) has `version = 0` and is rejected. **New red-team test** `self_assigned_program_owned_account_rejected` proves it for all 7 ops, plus a 231-byte variant |
| 3 | Canonical encoding (masked y < p, y ≠ 1) → `validate_point` → P ≠ 𝒪 → `MUL(L−1,P) + P == 𝒪`; scalars strictly `0 < s < L` before `MUL(s,G)` | ✅ intact | curve.rs:58 (encoding), :115–121 (subgroup), :48 (scalar); processor.rs:128/:181 (scalar), :131/:184 (dlog), :288 (both points), :292 (degenerate pair) |
| 4 | Checked arithmetic; dynamic Rent | ✅, hardened this phase: the two guarded raw subtractions became `checked_sub` (payout :233, timelock gaps :280–281) | rent from `sol_get_sysvar(Rent)` at :42–57 (integer math, thresholds 2.0 and 1.0 only); `checked_add` at :221, :236, :296 |
| 5 | Size / rent | `xmr_ptlc.so` **20,120 bytes** (+8 B from `checked_sub`); SIMD-0437 step-3 deploy rent (20,120 + 173) × 2,575 + 422,300 = **52,676,775 lamports** | `./scripts/build-program.sh` |

Re-verified after the change: 96/96 Lean vectors, e2e 6/6, red-team **15/15**.

## Phase 6.2 — official Monero reference vectors — GATE 6 GREEN

Commands: `cargo test -p xmr-core` → **83 passed** (50 unit + 21 `tests/monero_vectors.rs` + 12 `tests/node_rpc.rs`);
`cargo check -p xmr-core --target wasm32-unknown-unknown` clean; `cargo clippy -p xmr-core --all-targets` 0 warnings.
`./formal/check.sh` still green; `cargo test -p swap-sim` unchanged-green (constants 4, differential 1 = 96 vectors, e2e 6, red-team 15, split 1).

Vendored verbatim from **monero-project/monero @ ac5ef17c0a7e0a857e8ee3a575487d5108469190** and **monero-docs @ 6cf6005d**
into `crates/xmr-core/tests/vectors/` (README lists exact files and line ranges). Nothing is invented.

| Check | Upstream source | Result |
|---|---|---|
| Keccak-256 (0x01 padding) | `tests/hash/tests-fast.txt` (cn_fast_hash) | 321/321 match; all 321 differ from SHA3-256 |
| Monero Base58 blocks / full strings / addresses / negatives | `tests/unit_tests/base58.cpp` | all 202 cases + `test_serialized_keys` → `4AzKEX…` |
| Spend key → view key = H_s(spend) → both pubkeys → 95-char address | `tests/functional_tests/wallet.py` | exact (`42ey…`) |
| Address classes + all 9 prefixes (standard/integrated/subaddress × main/test/stage) | `validate_address.py`, `integrated_address.py`, `cryptonote_config.h` | classify + round-trip; `parse_thorchain_destination` accepts only standard 0x12 / 0x18 and rejects integrated, subaddress and testnet with distinct errors |
| `check_scalar`, `check_key`, `hash_to_scalar`, `secret_key_to_public_key`, `generate_key_derivation` (8·r·V), `derive_public_key`, `derive_secret_key`, `derive_view_tag`, `hash_to_point`, `hash_to_ec`, `generate_key_image` | `tests/crypto/tests.txt` (3,090 lines incl. rejection cases) | all pass |
| Swap recovery `x = H_s(8·v_swap·R‖i) + s_a + s_b`, `x·G = P`, `I = x·H_p(P)` | composed from the above; also official `derive_secret_key` bases split into two shares | pass |

New code: `xmr-core::field` (pure-Rust GF(2^255−19), no new deps), `xmr-core::crypto` (Monero's `ge_fromfe_frombytes_vartime`
hash_to_ec with constants from `crypto-ops-data.c`, each checked by squaring; `key_image`), view tags in `l1`/`lws`
(`TxOutput.view_tag: Option<u8>`, tag checked first; pre-HF15 untagged outputs still scan).

**monerod / monero-wallet-rpc: not installed** → `xmr-core::node_rpc::MoneroNodeRpc<T: HttpTransport>` (`get_info`,
`get_block_header_by_height`, `/get_transactions` with `decode_as_json`) and `verify_lock_inclusion(network, tx_hash, one_time_key, view_tag)`.
This is the independent-node check Bob runs before co-signing `lock_claim` (closes the audit M2 caveat). It requires status OK, not
`untrusted`, matching nettype, a synced node, a mined tx (not in pool / missed / double-spend seen), an expected output + tag,
and a non-orphan block; confirmations are capped by `min(height − block_height, reported)`. Tested with a mock transport built from
the official RPC docs examples (12 tests; success-path heights are edited, with every edit commented, because the docs examples
disagree with each other; the verbatim truncated example must be rejected). No real regtest lock/sweep was possible.

Not sourced (honest): mnemonic (25-word) → spend key decoding not implemented; testnet/stagenet keys are not derived from official
keys (only address strings exist upstream). Key images match today's mainnet (`biased_hash_to_ec`); the planned FCMP++/Carrot
key-image generator is not implemented.

## Phase 7 — `crates/thorchain-router` (THORChain SOL↔XMR affiliate router + hybrid xmr-ptlc fallback) — GATE 7 GREEN

Commands: `cargo test -p thorchain-router` → **65 passed** + 3 `#[ignore]` live probes (they pass with `-- --ignored`);
`cargo clippy -p thorchain-router --all-targets` 0 warnings; core wasm check
`cargo check -p thorchain-router --target wasm32-unknown-unknown --no-default-features` (no ureq/getrandom in the wasm tree).
Upstream ground truth: thornode `develop` @ `c9c38916e841629154d282f49089aab8d7b932c4` (tag v3.22.0, live node 3.22.3),
recorded in `crates/thorchain-router/SOURCES.md`. Fixtures in `tests/fixtures/` are trimmed **real** mainnet responses.

### Live read-only probe (2026-12-19), the facts that shape launch
* **`XMR.XMR` does not exist on THORChain mainnet**: no pool, no `XMR` inbound entry; Mimir `HALTXMRCHAIN=1`, `HALTSCANNERXMR=1`;
  a SOL→XMR quote returns HTTP 400 "pool does not exist". The router therefore routes everything to the **xmr-ptlc P2P fallback** today.
* `SOL.SOL` pool is `Available`, chain not halted, dust 100,000 (1e8 units).
* Memoless constants live: `HALTMEMOLESS=0`, `MemolessTxnTTL` 3600 blocks, ref count 99,999 (5-digit references), MaxUse 1.
* **`thornode.ninerealms.com` and `stagenet-thornode.ninerealms.com` no longer resolve (NXDOMAIN).** Mainnet works via the built-in
  fallback `gateway.liquify.com/chain/thorchain_api`. No public stagenet THORNode was reachable, so stagenet is **unprobed**.
* The SOL inbound vault changed between two probes minutes apart, which confirms `fresh_inbound` must never cache (it doesn't).

### What was built
* `ThorClient<T: Transport, C: Clock>`: base-URL fallback on transport error / 429 / 5xx, ≤ 1 req/s limiter on `/quote/swap`,
  typed `pools`, `pool`, `inbound_addresses` + `fresh_inbound` (errors if halted / global or chain trading paused), `quote/swap` with
  all params (`affiliate_bps` 0..=1000; refund address mandatory whenever XMR is involved; stricter than upstream, which only
  requires it when XMR is the source), `lastblock`, `mimir/key`, `constants`, `memo/{asset}/{reference}`, `memo/{hash}`,
  `memo/check/{asset}/{amount}`. Native `UreqTransport` behind the default `native-http` feature.
* Units (u128 only, exhaustive tests): native → 1e8 floors (the user never sends more than intended); dust is checked on the floored value.
* `build_sol_inbound_tx`: unsigned legacy message = System transfer (exact lamports to the freshly fetched vault) + SPL Memo (quote memo);
  checks memo ≤ 250 B and upstream `ValidateMemoCharacters`, quote expiry (with margin), vault == fresh inbound, dust,
  `recommended_min_amount_in`, halts. Serialization is byte-identical to solana-message 3.1.0 (cross-checked in tests).
* Memoless engine: `=:SOL.SOL:<dest>/<xmr_refund>:<limit>/<interval>/<qty>:<affiliate>:<bps>` memo; `MemolessRegistrar` trait;
  polling `/memo/{hash}`; `preflight` (expiry, usage < max_use, strictly-later block, `HALTMEMOLESS`); trailing-digit reference
  encoding: reference length = digits of `MemolessTxnRefCount`, THORChain reads `amount_1e8 mod 10^len` (0 invalid). We choose
  **the largest amount ≤ desired** ending in the reference (the docs example adds; we round down so the user never overpays),
  then ×10,000 to piconero exactly; `BroadcastGuard` refuses < 30 min TTL (6 s blocks; both parameters).
* `HybridRouter`: THORChain when the XMR pool is Available, unhalted and `total_bps ≤ max_slippage_bps` (upstream `total_bps`
  already includes the liquidity fee / slippage, so it isn't added twice); otherwise P2P when (a) pool absent / halted / paused,
  (b) trade > 2% of pool depth (configurable), (c) a *verified* RFQ quote beats THORChain net output by ≥ 25 bps, or THORNode is unreachable.

### Discrepancies vs the directive (implemented to upstream reality)
1. **No HTTP reference-registration API exists upstream.** Registering a reference is a RUNE-paying THORChain tx
   (`MsgDeposit "REFERENCE:ASSET:MEMO"` / `MsgReferenceMemo`). `RelayServiceRegistrar` and `WhitelabelRegistrar` therefore use JSON
   contracts we define (documented; mock-tested only). A self-hosted relay must hold RUNE and sign that tx. Polling uses the real
   `/thorchain/memo/{hash}`.
2. **THORChain accepts only Monero *mainnet* addresses (standard 18 / subaddress 42), even on THORChain stagenet.** The router's
   policy is mainnet standard only. `xmr-core::parse_thorchain_destination` (Phase 6, per directive) still also accepts stagenet 0x18
   for the wallet's own use, but THORChain flows go through the router's mainnet-only check.
3. Quote JSON naming: `warning` (singular), no top-level `slippage_bps`, `total_swap_seconds` omitted when 0, `new_swaps_paused`
   defaults to false (absent on live mainnet). MR 5037/5111 could not be verified by number; behaviour follows the code at the commit above.

### Phase 8 groundwork in this commit
* `xmr-core::journal` (8.1): AES-256-GCM journal for memoless and xmr-ptlc swaps, keyed by `HotVault::journal_key()`
  (Keccak-domain-separated from the seed), authenticated `seq` (stale-backup rollback refused), `record_before_broadcast`,
  redacted Debug, 4 tests.
* `crates/xmr-wasm` core bindings (vault, recovery, journal, XMR destination check, PoK session, escrow PDA, co-signed `lock_claim`),
  3 native tests. `apps/swap-sim/tests/wasm_bindings.rs` checks the wasm PDA against `solana-address` (64 random cases), and a
  wasm-built `lock_claim` is accepted by the real program.
* `./scripts/verify-all.sh` → ALL GATES GREEN after these changes (0 regressions, 0 clippy warnings).

## Phase 8 — crash-safe journal, `crates/xmr-wasm`, `apps/web` — GATE 8 GREEN

* **Journal (8.1)** in `xmr-core::journal`, see the Phase 7 entry. Memoless entries carry registration hash, reference, memo, XMR
  refund address, encoded piconero, inbound address and expiry height; ptlc entries carry swap_id, role, `s_local`/`v_local`
  (zeroized on drop, redacted in Debug and in the web "pending" view), PDA and timelocks. The web app calls `journalRecord` and
  persists the sealed blob **before** showing any send instruction.
* **`crates/xmr-wasm`** (wasm-bindgen 0.2.130; `wasm-bindgen-cli 0.2.130` installed locally via `cargo install --locked`; wasm-pack
  not needed). Exports: `Vault` (create with CSPRNG seed / unlock / importRecovery / exportRecoveryHex / address / lwsRequest /
  journalLoad / journalRecord / journalImport / journalPending), `PtlcSession` (announce → handshakeMessage → verify, journalEntry),
  `escrowPda`, `lockClaimInstruction` (co-signed), `validateXmrDestination`, and THORChain helpers: `thorPoolsPath`, `thorInboundPath`,
  `thorQuoteSwapPath` (validated), `thorPoolStatus`, `thorSummarizeQuote`, `thorValidateXmrAddress`, `lamportsToThor1e8`,
  `piconerosToThor1e8`, `buildSolToXmrTx`, `xmrToSolMemo`, `encodeMemolessAmount`, `decodeMemolessReference`, `memolessPreflight`,
  `routeDecision` (HybridRouter on pre-fetched THORNode bodies). u64 amounts cross JS as decimal strings. Every export wraps a
  pure-Rust function: 5 native tests + 2 swap-sim cross-checks (PDA == solana-address on 64 random inputs; wasm-built co-signed
  `lock_claim` accepted by the real program). `cargo check -p xmr-wasm --target wasm32-unknown-unknown`: 0 warnings. wasm 829 KB (306 KB gzip).
* **`apps/web`** (Vite 8 + TypeScript 7, strict; zero Solana JS deps; Wallet Standard `solana:signAndSendTransaction` with
  wasm-serialized transaction bytes; blockhash via raw JSON-RPC). Panels: wallets + vault (PIN, one-click seed backup, staging
  hot-vault warning), swap card (SOL→XMR / XMR→SOL, mainnet/stagenet THORNode toggle, `XMR pool LIVE / PAUSED / PENDING LAUNCH` pill,
  route pill THORChain vs xmr-ptlc P2P fallback, fee breakdown: liquidity / outbound / affiliate bps / total bps / est. time),
  settings (Solana RPC and **separate** Monero LWS/node URL, rejected if it shares a host; memoless relay URL; affiliate from
  `VITE_AFFILIATE_THORNAME` / `VITE_AFFILIATE_BPS`), pending-swap journal. Copy: "Non-custodial Solana ↔ Monero wallet & THORChain
  swap interface" (strictly non-custodial positioning).
  * SOL→XMR: fresh quote + fresh inbound + blockhash immediately before signing → `buildSolToXmrTx` → wallet signs → poll
    `/thorchain/tx/status/{txid}` → LWS balance refresh.
  * XMR→SOL: refund = vault mainnet address → memo → relay registration → poll `/thorchain/memo/{hash}` → encode exact amount →
    `/memo/check` + height → `memolessPreflight` (TTL ≥ 30 min) → journal → show exact amount, inbound address, minutes left.
  * Commands: `npm run wasm` (cargo build + wasm-bindgen), `npm run typecheck`, `npx vitest run` (4 tests: integer amounts,
    base58, LWS/RPC host separation, THORNode fallback), `npm run build` → 0 errors.

**Honest limits of Phase 8**
* The embedded vault does **not build or sign Monero transactions** (no RingCT/CLSAG/FCMP++ tx construction exists in this codebase).
  XMR→SOL shows the exact reference-encoded amount and inbound address; the user sends from a Monero wallet that can build
  transactions. The UI says so.
* "Incoming XMR" uses the user's LWS `get_address_info` total (server-reported, labelled as such); outputs are not re-verified in
  the browser yet (the Rust `verify_unspent_outs` / `node_rpc` checks exist but are not exposed to wasm).
* **No in-browser runtime smoke test was run** (two Chrome profiles are connected and choosing one needs the owner). Verified:
  typecheck, unit tests, production build, and `vite preview` serving HTTP 200. Live THORChain flows cannot be exercised
  end-to-end because `XMR.XMR` does not exist on mainnet.
* The P2P fallback in the web app reports "no maker connected": maker discovery/transport is not part of this build.

## Phase 9 — one-command verification

`./scripts/verify-all.sh` now runs Gate 1 (Lean), Gate 2 (SBPFv3 build < 25 KB + no dalek/borsh + host tests + 96 vectors), Gate 3
(xmr-core incl. official Monero vectors + wasm32), Gate 4 (rfq-engine), Gate 5 (15 red-team, 6 e2e, split & sweep, wasm-binding
cross-checks), Gate 7 (thorchain-router + wasm32 core), Gate 8 (xmr-wasm + wasm32 + apps/web wasm-bindgen/typecheck/tests/build),
and clippy over the workspace → **ALL GATES GREEN, 0 failures, 0 warnings** (2026-12-19).

Test totals: Lean 22 theorems / 96 vectors; program host 3; xmr-core 87 (54 + 21 + 12); rfq-engine 22; swap-sim 29
(constants 4, differential 1, e2e 6, red-team 15, split 1, wasm 2); thorchain-router 65 (+3 ignored live); xmr-wasm 5; web 4 → **215 automated tests**.

## Launch Readiness Checklist (manual steps, none done)
1. **Blocker: THORChain `XMR.XMR` must exist and be `Available`.** Today there is no pool, and Mimir has `HALTXMRCHAIN=1` and `HALTSCANNERXMR=1`.
   Until then every swap routes to the xmr-ptlc P2P fallback, which needs makers.
2. Register a short THORName (`^[a-zA-Z0-9-]{1,30}$`) for affiliate fees (see `scripts/thor-bootstrap`, dry-run first).
3. Set `VITE_AFFILIATE_THORNAME` and `VITE_AFFILIATE_BPS` (0–1000) for the web build.
4. If self-hosting memoless registration: fund a small RUNE relay wallet (separate hot wallet) and run a relay implementing
   `POST /v1/memoless/register {asset, memo} → {registration_hash}` (registration is a RUNE-paying `MsgDeposit "REFERENCE:XMR.XMR:<memo>"`).
5. Pick reachable THORNode endpoints: the ninerealms hostnames are NXDOMAIN. Liquify works for mainnet; no stagenet endpoint was reachable.
6. Optional `xmr-ptlc` mainnet deploy: 20,120-byte program ≈ 0.0527 SOL deploy rent (SIMD-0437 step 3), plus the upgrade
   authority decision. Re-run `./scripts/verify-all.sh` before deploying, and get an external audit first (the program and protocol
   had one internal audit pass; C1 was found and fixed).
7. A Monero transaction builder (or wallet integration) for the embedded vault, before advertising one-click XMR→SOL from the vault.

## thor-bootstrap CLI (`scripts/thor-bootstrap`, owner directive 2026-12-19)

Node/TS (cosmjs, hand-built Solana tx byte-identical to @solana/web3.js v3). `npm test` → 72 passed (+6 live tests, which pass with
`LIVE=1`); `npm run typecheck` clean. Commands: `init-wallets`, `check-name`, `bridge-sol-to-rune` (dry-run default, hard cap
0.40 SOL = 400,000,000 lamports enforced before any network call), `register-thorname` (dry-run default; 3 sequential txs),
`write-public`, `stagenet-address`. Secrets are ONLY in `~/.config/xmr-sol-ptlc/secrets/` (dir 700, files 600, re-checked on every read,
refused if inside the repo). The repo `.gitignore` gained defense-in-depth entries, and the CLI refuses to run if they are removed.

Executed 2026-12-19 (public values only):
* `init-wallets` → owner `thor1x94mtgd4e3t4dpyyyycfk4ajck8y5t4nunstqp`, relay `thor1ede6r0xgfgclygmaychkex2v3y3uq90xamtkwx`.
* `bridge-sol-to-rune --amount-sol 0.32 --sol-pubkey 2iVcXi6…opak` (default Solana CLI key): **aborted, balance 0.00457653 SOL**.
  Re-run with `--offline-sol` (quote only): 32,000,000 (1e8) in → expected **41.3765727 RUNE** to the owner, fees 0.04141799 RUNE
  (9 bps), vault `DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA` (matched fresh inbound), memo `=:r:thor1x94m…tqp:4054904124`,
  quote expiry 889 s. Nothing signed or broadcast.

Upstream discrepancies vs the directive (from `scripts/thor-bootstrap/SOURCES.md`):
* THORName memo field 7 `<MULTIPLIER>` is `PreferredAssetOutboundFeeMultiplier` (−1..10000; live mimir default 200): it controls
  how much affiliate RUNE accrues before auto-swapping to SOL. It is **not** an affiliate fee (bps come from swap memos).
* TNS fees live: 10 RUNE registration + 20 base units/block (1.0512 RUNE/year) plus one free year; `(10+years)` RUNE ≈ 2.9 years.
  The alias-only update can carry amount 0 (the 0.02 native fee is charged anyway).
* Live SOL inbound/quote has no `router` field (direct transfer + SPL Memo); the tool aborts if one ever appears.
* `--execute` paths (Solana broadcast; THORNode `POST /cosmos/tx/v1beta1/txs` via liquify) are untested by design.

## Phase 10 — in-browser Monero signer + memoless RUNE relay — GATE 10 GREEN

### 10.1 `crates/xmr-signer-wasm`
`cargo test -p xmr-signer-wasm` → **34 tests + 2 compile_fail doctests** (5 unit, 2 distribution, 19 adversarial decoy, 6 signing);
wasm32 check clean; clippy 0 warnings; xmr-core still green. Library: **monero-wallet =0.2.0** (monero-oxide: monero-oxide 0.1,
monero-clsag 0.1, monero-bulletproofs 0.1), `default-features = false, features = ["std"]` (no RPC client, generators built lazily
at runtime). No networking crates in the wasm tree. The only JS import is the crypto RNG.
* **Sizes** (release, no wasm-opt): after wasm-bindgen `xmr_signer_wasm_bg.wasm` **951,724 B raw / 340,742 B gzip -9**
  (+ JS glue 17,106 / 4,127). Raw cargo artefact 1,519,149 / 449,406.
* **Decoys:** wallet2 `gamma_picker` (monero @ ac5ef17, `src/wallet/wallet2.cpp` l.1091–1156, 75-count l.9958/9999): gamma shape
  19.28, **scale 1/1.61** (the directive's "rate = 1/1.61" is wallet2's scale; implemented as wallet2), exp, 1200 s unlock shift or
  1800 s recent window, average output time over the last year, 10-block spendable rule. 75 candidates per input (incl. the real one),
  all inputs merged + deduplicated + **sorted ascending into ONE `/get_outs` body** that the caller sends verbatim.
* **Fail-closed, 0 retries:** `DecoyRequest` is not `Clone` and `select(self, …)` consumes it (the compile_fail doctests prove reuse
  cannot compile; in JS the plan is consumed by `buildAndSign`). Typed abort on empty / short / long / reordered (checked via
  per-index block heights) / non-OK / `untrusted` / any `unlocked:false` / any non-canonical, identity or torsioned key or mask /
  a real output whose key or commitment differs from the wallet's record. Every adversarial test asserts the mock node saw **exactly 1 request**.
* **Signing:** `SignableTransaction` (CLSAG + Bulletproofs+, ring 16), payment + change to the vault primary address; THORChain intent
  requires a Monero mainnet standard address, PTLC lock a standard address on the intent network. Fee from `get_fee_estimate` (priority
  1–4, rate cap). Key material `Zeroizing` / `ZeroizeOnDrop`. The spend key exists only inside the WASM call (vault unsealed from
  sealed blob + PIN). Output `{tx_hex, tx_hash, key_images, fee, weight, change}`.
* **Verification:** each signed tx is re-parsed with monero-oxide and checked directly against the library: CLSAG per input,
  Bulletproofs+, commitment balance `Σpseudo == ΣoutPk + fee·H`, key images == xmr-core `key_image` (itself checked against the
  official vectors), and recipient and change scanned with xmr-core l1. Bit-flip and wrong-ring-member tampering fails verification.
  Distribution check over 50,000 draws: recent fraction 0.0570 vs 0.0572 theory; CDF at the theoretical median 0.4983.
* **Limits:** no monerod → no regtest/consensus acceptance, synthetic rings, wallet2 `tx_sanity_check` not exercised. **Zero tolerance
  for locked entries is per the directive, but locked *spares* (never placed in a ring) also abort, which is estimated at ~10% of real
  attempts; owner decision.** No subaddress inputs/change; no payment proofs (random per-signing outgoing view key); production-cost
  Argon2 inside the worker not timed.

### 10.2 `apps/memoless-relay` (Cloudflare Worker, not deployed)
`npm test` → **81 passed** (6 files); `tsc --noEmit` clean. Every refusal happens before RUNE is spent:
* CORS allowlist → per-IP sliding window (5 / 10 min, Durable Object `RelayLimiter`, sqlite migration) → 4 KB strict JSON
  (any memo field → `memo_not_allowed`, unknown fields rejected) → SOL (32-byte base58) and XMR (mainnet standard only, Keccak checksum,
  distinct errors per class, prime-order key check) validation → Turnstile siteverify (dev bypass only with
  `RELAY_MODE=dev` + `TURNSTILE_DEV_BYPASS=1` + ≥ 16-char constant-time token; refuses to start if either is set in prod).
* Server-built memo with OUR affiliate + bps from env (refuses to start if unset), ≤ 250 bytes incl. `REFERENCE:XMR.XMR:`.
* Availability gate (halt mimirs, XMR inbound, `XMR.XMR` pool Available, TTL) → clean 503 before spending. Live check via
  `wrangler dev --local` (read-only GETs to liquify) returned `503 xmr_unavailable (HALTXMRCHAIN=1)`; the 6th request got 429.
* Atomic daily RUNE cap (2.0 RUNE default) with reservation refund on every pre-acceptance failure; per-registration cost =
  deposit + native fee + memoless cost (live `MEMOLESSTXNCOST=2000000` with a slope, budgeted at 4× base ≈ 0.10 RUNE).
* Signs MsgDeposit with `RELAY_MNEMONIC` (`wrangler secret`; the thor-relay wallet only, never the owner) → polls `/memo/{hash}` →
  encodes the largest amount ≤ requested → waits for a strictly later block → preflight (`memo/check`, `memo/XMR.XMR/{ref}`,
  HaltMemoless) → fresh XMR inbound → `{registration_hash, reference, inbound_address, exact_piconeros, amount_1e8, expiry_height, ttl_seconds}`.
* MsgDeposit and TxRaw are byte-identical to protobufjs built from the upstream .proto and to the cosmjs `signDirect` pipeline.
* **Owner decision:** upstream (`handler_reference_memo.go`) charges `MemolessTxnCost` from the signer's balance separately, and a
  `REFERENCE:` deposit's own coin appears to go to Asgard, so `REGISTRATION_DEPOSIT_1E8 = 0` by default (configurable). Confirm on a live network
  before go-live. No sequence manager yet: two concurrent registrations can collide (the second refunds its reservation and returns 502).

## Phase 11 — live P2P OTC board + full web integration — GATE 11 GREEN

### 11.1 `apps/otc-board` (Rust axum 0.8 + rusqlite 0.37 bundled) and `apps/maker-daemon`
`cargo test -p otc-board -p maker-daemon` → **25 tests** (board 19 incl. `web_fixture`; daemon 6); clippy 0 warnings.
* Zero custody, zero keys. Routes under `/api/otc`: `GET /health`, `POST/GET/DELETE /offers`, `POST /swaps` (take),
  `GET /swaps[?party=]`, `GET /swaps/{id}`, `POST/GET /swaps/{id}/messages` (long-poll; reads signed with
  `x-otc-pubkey/-timestamp/-signature`, parties only). Every payload is Ed25519-signed (`verify_strict`) over domain-separated LE bytes:
  `otc/offer/v1` (126 B), `otc/cancel/v1` (±120 s), `otc/take/v1`, `otc/msg/v1` (sha256(body)), `otc/read/v1`.
* Anti-spam: XMR_TO_SOL makers must hold ≥ `max_sol_lamports`, SOL_TO_XMR makers ≥ 0.25 SOL (`getBalance`), checked on post, on read
  after 60 s and by a background pruner (an RPC outage never deletes offers); per-maker / per-IP / per-taker rate limits; ≤ 20 offers per maker,
  ≤ 5 open rooms per taker; single-use swap ids.
* Handshake relay: R1 announce → R2 PoK + view share (the board runs `xmr_core::swap::verify_counterparty` on public data: R2 == R1,
  PoK bound to swap/role, v·G = V) → R3 `escrow_init` (PDA, amount, timelocks ≥ program minimums) / `xmr_lock` / `lock_claim_partial`
  (exact tx shape `[alice payer, bob, escrow, program]`, data `[1]`, Bob's signature valid, Alice's slot empty) / `finalize_notice` / `close_notice`.
* **Secret rejection runs before any parsing.** Secret field names are refused, and every 32-byte window of every hex / base58 / base64 / byte-array
  decoding (LE + BE) that is a canonical scalar is tested against S_a, S_b and P_swap → `422 secret_rejected`. The test smuggles the real s_a,
  plus s_b in base58/base64/bytes/BE hex and s_a + s_b, and none reach the DB. Rooms expire 1 h before `escrow_init`, otherwise at `t2_slash_start`.
* **End-to-end (LiteSVM + real `xmr_ptlc.so` + mocked monerod):** maker daemon and taker over real HTTP. The maker waits for 10 confs on its
  OWN node (`verify_lock_inclusion` + its own tx parse, `unlock_time == 0`, shared-view-key scan) before co-signing; co-signed `lock_claim`
  accepted, `finalize_claim` succeeds, the maker reconstructs the exact one-time spend key and closes the escrow; the journal is encrypted and
  Settled; no DB row contains s_a / s_b / x / x_out in any encoding. Refund and time-locked-lock paths also pass.
* Limits: the board sees the view shares (watch-only, deleted with the room); the daemon makes only XMR_TO_SOL offers and does not build the
  XMR sweep tx (it stores the recovered one-time key); the board does not check transactions on-chain (parties do); no CORS, so serve it same-origin.

### 11.2 `apps/web`
* **1-click XMR→SOL (THORChain rail):** relay `POST /api/memoless/register` (structured input; affiliate server-side) → client-side
  re-preflight (`/memo/{hash}`, `/memo/check`, height) → journal (Prepared) → **zero-network WebWorker** (wasm bytes transferred in;
  `fetch` / `XMLHttpRequest` / `WebSocket` / `EventSource` / `importScripts` / `WebTransport` deleted; signing refused if that fails) →
  LWS unspent outputs → ONE `/get_outs` → CLSAG + BP+ signing → `send_raw_transaction` on the user's own monerod → journal
  (Broadcast) → SOL arrival tracking. **"Or send from Feather / Cake Wallet (QR + exact amount)"** toggle (`monero:` URI QR,
  `qrcode-generator`, no other deps). Separate settings for Monero LWS and monerod (each refused if it shares a host with the Solana RPC).
* **P2P OTC rail:** live signed offers fetched in parallel with the THORChain quote (bad signatures dropped); the panel
  "Zero-Slippage P2P OTC (Lean-Verified Solana PTLC)" appears when XMR.XMR is not LIVE, THORChain is unroutable, or THORChain returns
  less SOL. It shows offers (rate, size range, output, conf tier, maker), Take, and a 7-step execution bar. `runTaker` (all
  dependencies injected) checks the offer signature and re-derives room terms; ignores unsigned / forged messages; verifies the escrow
  on-chain (`getAccountInfo` + `decodeEscrow`: state Open, points, amount, timelocks); requires time for the conf tier before locking; locks XMR
  via the worker (`ptlc_lock` to the shared address); verifies the maker's partial `lock_claim` byte-for-byte, co-signs via Wallet Standard
  `signTransaction`, waits for finalized; checks the reveal guard twice (refused at `t1r − 300`) before `finalize_claim`; journal at every step.
* New xmr-wasm exports: board-exact R1/R2 bodies, `finalizeClaimTx`, `decodeEscrow`, `verifyLockClaimPartial` / `verifyLockClaimSigned`,
  `ed25519Verify`, `journalEntryStatus` (9 native tests; swap-sim `wasm_bindings` 4 tests: decodeEscrow == chain, co-signed lock_claim
  and wasm-built finalize_claim accepted by the real program).
* Web tests: 19 (+1 smoke). `otc.test.ts` checks byte layouts against a Rust-generated fixture
  (`apps/otc-board/tests/web_fixture.rs`). **Smoke (`OTC_SMOKE=1`, in verify-all):** builds and runs the real `otc-board` binary +
  mock Solana RPC; the TS client posts a WebCrypto-signed offer (tampered copy → 401), lists and verifies it, takes it, posts R1/R2 from
  both sides with real wasm sessions, reads back with signed reads; an outsider gets 403, a reused swap_id 409.
* **Security headers** (`scripts/headers.mjs` → `public/_headers` + `vercel.json`, generated at build): CSP `default-src 'self'`,
  `script-src 'self' 'wasm-unsafe-eval'` (Turnstile origin only with `CSP_TURNSTILE=1`), `worker-src 'self'`, `frame-ancestors 'none'`,
  `connect-src` = explicit allowlists `CSP_SOLANA_RPC`, `CSP_THORNODE`, `CSP_MONERO` (build fails if it shares a host with Solana),
  `CSP_SERVICES` (relay, OTC board); COOP/COEP/CORP, HSTS, no-referrer, nosniff, locked Permissions-Policy. No analytics, no CDNs.
* **Honest limits:** no browser run with a real wallet (Phantom/Solflare `signMessage`/`signTransaction` behaviour untested; the in-browser
  smoke needs the owner to pick a Chrome profile); wallet prompts per OTC swap ≈ 6 (reads are pre-signed for ~3.5 min); no in-app crash
  resume or refund recovery (the shares are in the journal); OTC taker supports XMR_TO_SOL only; set `VITE_XMR_PTLC_PROGRAM_ID` (otherwise
  the board's `/health` program id is trusted).

## Phase 12 — full-stack verification — GATE 12 GREEN

`./scripts/verify-all.sh` (2026-12-19) runs: Gate 1 Lean (22 theorems, standard axioms, 0 warnings, 96 vectors) · Gate 2 SBPFv3 program
20,120 B (< 25 KB, no dalek/borsh) + host tests + 96/96 LiteSVM vectors · Gate 3 xmr-core 87 (official Monero vectors) + wasm32 · Gate 4
rfq-engine 22 · Gate 5 red-team 15 + e2e 6 + split & sweep + wasm cross-checks 4 · Gate 7 thorchain-router 65 + wasm32 · Gate 10
xmr-signer-wasm 34 + 2 doctests + wasm32 + memoless-relay 81 · Gate 11 otc-board/maker-daemon 25 + real-binary OTC smoke · thor-bootstrap 72
· Gate 8 xmr-wasm 9 + wasm32 + apps/web (wasm-bindgen ×2, typecheck, 19 tests, production build) · `cargo clippy --workspace --all-targets`
→ **ALL GATES GREEN, 0 failures, 0 warnings. ≈ 450 automated tests + 22 machine-checked theorems.**

* `xmr-signer-wasm`: **951,724 B raw / 340,742 B gzip** (post-bindgen; 345 KB gzip as served by Vite).
* Single-shot sorted `get_outs` **fails closed with 0 retries** (19 adversarial tests assert exactly one request; the plan is
  consumed by signing and cannot be reused, proven by compile_fail doctests; the web orchestrator test also asserts one `/get_outs` and no retry).

### Local → production deployment commands (documented, NOT executed)
```bash
# 0. gate
./scripts/verify-all.sh

# 1. xmr-ptlc program (≈ 0.0527 SOL deploy rent for 20,120 B; decide the upgrade authority first; external audit recommended)
solana-keygen new -o ~/.config/xmr-sol-ptlc/secrets/xmr_ptlc-program.json   # program id keypair, outside the repo
solana program deploy target/deploy/xmr_ptlc.so \
  --program-id ~/.config/xmr-sol-ptlc/secrets/xmr_ptlc-program.json --url mainnet-beta

# 2. memoless relay (Cloudflare Worker; thor-RELAY wallet only, never the owner)
cd apps/memoless-relay
npx wrangler secret put RELAY_MNEMONIC          # paste the thor-relay mnemonic
npx wrangler secret put TURNSTILE_SECRET
#   set AFFILIATE_THORNAME / AFFILIATE_BPS / CORS_ALLOWLIST / THORNODE_BASES / MAX_DAILY_RUNE in wrangler.toml [vars]
npx wrangler deploy

# 3. OTC board (Rust; serve same-origin behind the web app's reverse proxy, since it sends no CORS headers)
cargo build --release -p otc-board
./target/release/otc-board --bind 127.0.0.1:8787 --db /var/lib/otc-board/board.db \
  --solana-rpc https://<your-rpc> --program-id <XMR_PTLC_PROGRAM_ID>
#   (maker side) cargo build --release -p maker-daemon && ./target/release/maker-daemon --otc-board-url ... --solana-rpc ... \
#                --monerod-url ... --keypair ... --offer "side=XMR_TO_SOL,..."   # dry-run unless --live

# 4. web app
cd apps/web
VITE_AFFILIATE_THORNAME=<name> VITE_AFFILIATE_BPS=<bps> VITE_MEMOLESS_RELAY_URL=https://<relay> \
VITE_OTC_BOARD_URL=https://<app-origin> VITE_XMR_PTLC_PROGRAM_ID=<id> VITE_TURNSTILE_SITEKEY=<key> \
CSP_SOLANA_RPC=https://<rpc> CSP_THORNODE=https://gateway.liquify.com CSP_MONERO=https://<lws>,https://<monerod> \
CSP_SERVICES=https://<relay> CSP_TURNSTILE=1 npm run build
vercel --prod
```

### Updated go-live blockers (in order)
1. THORChain `XMR.XMR` must exist and be Available (today: no pool, `HALTXMRCHAIN=1`). Until then only the P2P OTC rail can fill.
2. Fund the owner with RUNE (`thor-bootstrap bridge-sol-to-rune`, owner runs `--execute`), register the THORName
   (`register-thorname`, owner decides the multiplier), fund the relay (≤ 20 RUNE).
3. Confirm on a live network that `REFERENCE:` deposits work with a 0 RUNE coin (relay default) and the memoless cost model.
4. External audit of `xmr-ptlc` (+ the C1 co-sign change) and of the signer; a monerod regtest run of the signer (not possible here).
5. Decide the locked-*spare* policy in the decoy selector (the strict default aborts an estimated ~10% of real sends).
6. A real-wallet browser pass (Phantom/Solflare) of both rails.

## Owner decisions applied (2026-12-19)
1. **Decoys: locked spares are discarded, not fatal.** Still 1 request / 0 retries. Every `get_outs` entry is still point-validated
   (any invalid / non-canonical / identity / torsioned point aborts, locked or not); a locked REAL input aborts (`LockedOutput`); the
   ring takes the first 15 unlocked decoys in secret picking order, and fewer than 15 aborts (`InsufficientDecoys`). New tests:
   `locked_spares_are_discarded_not_fatal` (every 3rd spare locked → 16-member ring, no locked member, 1 request),
   `too_few_unlocked_decoys_abort` (60 of 74 spares locked → 14 left → abort), `locked_spare_with_invalid_point_still_aborts`,
   `locked_real_output_aborts` (kept). Signer adversarial suite: 21 tests.
2. **Memoless deposit:** env renamed to `MEMOLESS_DEPOSIT_RUNE_1E8` (default `"0"` in `wrangler.toml`; set `"1"` to flip instantly if
   live CheckTx requires non-empty coins).
3. **THORName config:** preferred-asset outbound fee multiplier stays **50** (`register-thorname` default); default affiliate fee
   **30 bps**: relay `AFFILIATE_BPS = "30"` in `wrangler.toml`, web `VITE_AFFILIATE_BPS` default 30, and `thor-bootstrap --write-public`
   now also writes `VITE_AFFILIATE_BPS=30` (validated 0..1000).

## Neat: brand, OTC crash-recovery resume, funding dry-run (2026-12-19)

**Brand.** Product name **Neat**: "Native XMR on Solana. Straight, unfreezable, no wrappers." Positioning: *Neat — Non-Custodial
Solana ↔ Monero Wallet & Swap Terminal*. Rebranded user-facing strings only: web title/meta/header/tagline/footer and package
(`neat-web`), relay package description + worker name `neat-memoless-relay`, OTC board CLI `about` + crate description, new READMEs
(root, `apps/web`, `apps/memoless-relay`, `apps/otc-board`). Crate, program, binary and Durable Object identifiers are unchanged
(`xmr-ptlc`, `otc-board`, `RelayLimiter`, …). A repo-wide scan finds no mixer/tumbler-style wording in UI or docs.

**THORName availability** (live THORChain via liquify, height 29,165,212, `check-name`):
| name | status |
|---|---|
| `neat` | **AVAILABLE** (not registered) |
| `neatxmr` | AVAILABLE |
| `neatsol` | AVAILABLE |
| `getneat` | AVAILABLE |

**OTC crash-recovery resume (taker = Alice).**
* Journal: `PtlcEntry.resume` (flattened, serde defaults so old journals open): local_sol, counterparty view share (redacted, wiped),
  counterparty spend pub, P_swap, shared address, program id, amounts, conf tier, step marker, XMR lock tx + lock output, sweep tx,
  revealed `s_b` (redacted; journaled before `close_escrow` wipes the PDA). `refund_keys(s_b)` refuses unless s_b·G = S_b,
  S_a + S_b = P_swap, x·G = P_swap and the journaled address == (P_swap, v_swap·G).
* xmr-wasm: `PtlcSession.fromJournal(vault, swapId)` rebuilds the session inside wasm (s_a leaves only inside the finalize tx), plus
  `journalEntryProgress`, `Vault.journalUpdate` (key allowlist; a wrong `revealed_secret` is rejected), `slashGriefTx`, `closeEscrowTx`.
* Signer: `buildRefundSweep` (`ptlc_refund_sweep`) unseals vault + journal inside the zero-network worker, recovers x = (s_a + s_b) mod L
  and v_swap, checks the lock output against the journal, refuses a wrong `s_b` before reading `get_outs`, and sweeps the full output
  minus fee to the vault with the same self-verification (CLSAG/BP+/balance/key image).
* Web `resume.ts`: on unlock / wallet connect, each Prepared/Broadcast ptlc entry is inspected (PDA via `getAccountInfo` + `decodeEscrow`,
  slot) and driven by a pure decision table: Open before lock → Continue/Abort; Open/ClaimLocked/CancelLocked at slot ≥ t2 →
  `slash_grief` + `close_escrow`; ClaimLocked before the reveal guard → finalize; past the guard → wait (countdown to t2);
  Claimed → Settled; Refunded → journal `s_b` → refund sweep (one `get_outs`, fail-closed) → broadcast → `close_escrow` → Settled;
  Slashed → `close_escrow`; chain/journal mismatch → error state. "Resume in-flight swaps" card in the UI.
* Tests: web `resume.test.ts` (7): a real wasm Vault + journal, reloaded before the lock, after the lock and at ClaimLocked → happy
  finalize, refund sweep (signer called with the on-chain s_b, 1 get_outs, broadcast, close), wrong s_b refused, slash past t2,
  Continue/Abort, decision table. Signer `tests/refund_sweep.rs` (5, monero-oxide verification); xmr-core +3; xmr-wasm +2; swap-sim
  `wasm_bindings` +2 (real LiteSVM refund → reload → x = s_a + s_b, recovered one-time key·G == lock key, wasm close by Alice accepted;
  wasm slash at t2).
* Limits: the sweep signer is faked in vitest (real crypto covered in Rust); no browser pass; maker entries are not resumed.

**Verification:** `./scripts/verify-all.sh` → ALL GATES GREEN, 0 warnings (xmr-core 90, signer 41, xmr-wasm 11, web 29 + smoke, …).

**Funding dry-run** (`bridge-sol-to-rune --amount-sol 0.32`, DRY-RUN only; nothing signed or broadcast). Owner asked me to pick a funded wallet.
Chosen: **`F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G`** (`~/wallets/…`, balance 0.512362353 SOL; the only general-purpose
wallet with enough SOL; project-operational keys such as deploy/settle authorities and treasuries were deliberately not considered).
Quote: 0.320005 SOL total → expected **41.77252551 RUNE** to owner `thor1x94m…tqp`, fees 0.04181433 RUNE (9 bps),
vault `7w8nPQFjvi8zZdFjfPfsfsziJfoqLjQZ11z2ZPUC4qkh` (matched fresh inbound; it rotated since the previous run),
memo `=:r:thor1x94mtgd4e3t4dpyyyycfk4ajck8y5t4nunstqp:4093707499`, expiry 2026-12-19T14:53:05Z (15 min).

## Final pre-deploy pass (2026-12-19)

**On-chain THORChain bootstrap (live mainnet, verified via Liquify):**
* Bridge executed: `F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G` balance `0.192357354 SOL`.
* THORName **`neat`** registered & live: owner `thor1x94mtgd4e3t4dpyyyycfk4ajck8y5t4nunstqp` (**14.51887178 RUNE** remaining),
  aliases `SOL` → `F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G`, `THOR` → `thor1x94mtgd4e3t4dpyyyycfk4ajck8y5t4nunstqp`,
  preferred asset `SOL.SOL`, outbound fee multiplier `50`, expire block height `44,933,377`.
* Relay hot wallet `thor1ede6r0xgfgclygmaychkex2v3y3uq90xamtkwx` funded: **15.00000000 RUNE** (`1500000000`).
* Live XMR gate status: `HALTXMRCHAIN=1`, `HALTSCANNERXMR=1`, `/thorchain/pool/XMR.XMR` → HTTP 400 (`pool: XMR.XMR doesn't exist`).

**1. Liquify primary THORNode + verified fallback + CSP:**
* Promoted `https://gateway.liquify.com/chain/thorchain_api` to primary and `https://rest.cosmos.directory/thorchain` as the verified
  secondary fallback (both HTTP 200 with `Access-Control-Allow-Origin: *` across `/thorchain/*` and `/cosmos/*`; dead `ninerealms.com`
  hosts removed from mainnet defaults) across `crates/thorchain-router`, `apps/memoless-relay`, `scripts/thor-bootstrap`, and `apps/web`.
* Updated `apps/web/scripts/headers.mjs` (`public/_headers` + `vercel.json`): `CSP_THORNODE` defaults to
  `https://gateway.liquify.com,https://rest.cosmos.directory`, keeping Solana RPC, THORNode, and Monero origins cleanly separated.

**2. OTC refund-sweep double-spend recovery:**
* `apps/web/src/xmr-send.ts`: added `isKeyImageSpentOnChain` (`/is_key_image_spent`, fail-closed on untrusted/malformed responses;
  returns `true` ONLY for `spent_status[0] === 1` `SPENT_IN_BLOCKCHAIN`, refusing `0` unspent and `2` mempool-only). When `refundSweep`
  broadcast is rejected as a double spend, it queries `/is_key_image_spent` and returns `alreadySpentOnChain: true` if spent on-chain.
* `apps/web/src/resume.ts`: marks recovered swaps `sweep_recovered` (preserving prior `sweep_tx_hash` if present) and proceeds directly
  to `close_escrow()` → `Settled` so escrow rent is never stranded.
* Automated tests added in `xmr-send.test.ts` and `resume.test.ts` (full crash-after-broadcast reload → double-spend rejection →
  `is_key_image_spent` status 1 → `close_escrow` → `Settled`, plus fail-closed check for status 2 mempool-only).

**3. Locked `neat` prod configs + Monero Stagenet public node preset:**
* `apps/web/src/settings.ts` defaults to `VITE_AFFILIATE_THORNAME=neat` and `VITE_AFFILIATE_BPS=30`; `apps/memoless-relay/wrangler.toml`
  sets `AFFILIATE_THORNAME = "neat"`, `AFFILIATE_BPS = "30"`, and `THORNODE_API_BASES` (non-secret vars only).
* Added built-in Monero Stagenet preset (`https://stagenet.xmr.kernal.eu:38089`) in `apps/web` Settings; live read-only check verified
  HTTPS + `ACAO: *`, `stagenet: true`, height `2,275,528`, `untrusted: false`, `get_fee_estimate` (`fee: 20000`), `get_outs`,
  `get_output_distribution`, and `is_key_image_spent`.

**Verification:** `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 failures, 0 warnings** (web 32 + 1 smoke; clippy 0 warnings).

## Live production deployment (2026-12-19)

All four layers shipped live end-to-end (no secrets committed; `thor-owner.json` untouched):

1. **Solana Mainnet (`xmr-ptlc` SBPFv3 program):**
   - **Program ID:** `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`
   - **ProgramData:** `9bwGz8XqutWvAsm8MR9FYvpTEu5fU8PpYE7ePmvGQbDY`
   - **Upgrade Authority:** `F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G`
   - **Deploy Tx:** `ykoBbsD6KvmrSAegtKX7Rs35hDrPbBgYTqZZqXusq8pAX5GRE565kmgCPSfHMU59AfUfduWTR1J4BtJSNqjavqh` (slot `483,489,281`)
   - **Binary:** `20,120 bytes` (`SBPFv3`, `e_flags = 0x3`, deployed via Agave CLI `4.4.2` to mainnet Agave `4.5.1` / SIMD-0500).
   - **Spend:** `0.053056775 SOL` total (< `0.08 SOL` cap; `0.052254475 SOL` ProgramData rent + Program rent + fees); remaining balance `0.139300579 SOL`.
   - Program keypair stored at `~/.config/xmr-sol-ptlc/secrets/xmr_ptlc-program.json` (`0600`, outside repo).

2. **OTC Board (`apps/otc-board`):**
   - Built release binary on `qwen@qwen-hub` (`Ubuntu x86_64`), running as persistent `systemd --user` service `neat-otc-board.service` bound to `127.0.0.1:8787` (`--db ~/.local/share/neat-otc-board/board.db`, `--program-id 69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`).
   - Public HTTPS origin via Tailscale Funnel: `https://qwen-hub.tailf7e98d.ts.net:10000` (proxied same-origin by Vercel rewrite `/api/otc/:path*`).

3. **Memoless Relay (`apps/memoless-relay`, Cloudflare Workers):**
   - **Live URL:** `https://neat-memoless-relay.neat-xmr.workers.dev` (account `c832e2321ce5b5a09eed63c9a42c7512`, Durable Object `RelayLimiter` SQLite).
   - **Config:** `RELAY_MODE = "production"`, `AFFILIATE_THORNAME = "neat"`, `AFFILIATE_BPS = "30"`, `CORS_ALLOWED_ORIGINS = "https://neat-web-gules.vercel.app"`, `TURNSTILE_EXPECTED_HOSTNAMES = "neat-web-gules.vercel.app"`, `THORNODE_API_BASES = "https://gateway.liquify.com/chain/thorchain_api,https://rest.cosmos.directory/thorchain"`.
   - **Turnstile:** managed widget created (`sitekey: 0x4AAAAAAG31PS9X-VeS1_Ab`); `TURNSTILE_SECRET` and `RELAY_MNEMONIC` (from `thor-relay.json` ONLY) bound via `wrangler secret put`.
   - **Verified live:** CORS `OPTIONS` returns `204` for `https://neat-web-gules.vercel.app`; `POST /api/memoless/register` with invalid token returns `403 turnstile_failed`.

4. **Web App (`apps/web`, Vercel):**
   - **Live URL:** `https://neat-web-gules.vercel.app` (Vercel project `jorges-projects-841a9da9/neat-web`, Node `24.x`, prebuilt with local wasm artifacts).
   - **Wired vars:** `VITE_AFFILIATE_THORNAME=neat`, `VITE_AFFILIATE_BPS=30`, `VITE_XMR_PTLC_PROGRAM_ID=69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`, `VITE_MEMOLESS_RELAY_URL=https://neat-memoless-relay.neat-xmr.workers.dev`, `VITE_OTC_BOARD_URL=https://neat-web-gules.vercel.app`, `VITE_TURNSTILE_SITEKEY=0x4AAAAAAG31PS9X-VeS1_Ab`.
   - **Verified live:** `GET /` returns `200` with strict CSP (Solana RPC, Liquify + `rest.cosmos.directory`, verified mainnet/stagenet Monero nodes `node.sethforprivacy.com` / `mainnet.xmr.kernal.eu:18089` / `stagenet.xmr.kernal.eu:38089`, relay, and Turnstile) + COOP/COEP/CORP/HSTS; `GET /api/otc/health` returns `200` with `program_id: 69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`.

## Codex UI redesign wired + live multi-asset + Private Route (2026-12-19)

* Wired Codex's full multi-tab terminal (`apps/web/index.html`, `src/style.css`, `src/terminal.ts`, `DESIGN_HANDOFF.md`) without altering visual styling or layout; zero external CDNs/fonts; zero static `<img>` elements (QR is created dynamically only for external-wallet XMR deposit after preflight).
* **Solana Wallet Standard:** `#wallet-buttons` renders Phantom / Solflare / Backpack (plus any additional `solana:*` providers) with live SOL balance fetch and zero MetaMask code.
* **Private Route (`src/private-route.ts`):** strictly **XMR-only** (zero transparent/ZEC fallback) 2-leg self-custodial route through the user's local zero-network `monero-oxide` WASM XMR Vault: 1–4 recipient integer split (dust-preserving), hold delay (`holdUntilUnix`), crash-safe persistence (`neat-private-routes-v1`, zero PINs/secrets) surfaced in `#banner` and Activity drawer (`#routes`). Priority: (1) THORChain Native `XMR.XMR` when `HALTXMRCHAIN == 0` and pool `Available`, (2) P2P OTC (`xmr-ptlc` mainnet `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`) when live signed offers exist, (3) honest waiting state `"XMR-Only Private Route · THORChain XMR pool pending (HALTXMRCHAIN=1) & 0 live OTC makers"` with 1-click jump to `P2P OTC` / Run a Maker. Fee tier: **`20 bps/leg` (`0.40%` total to `neat`)** on both Leg 1 and Leg 2.
* **Swap (`src/thor-assets.ts`, `xmr-wasm::buildSolInboundSwapTx`):** live multi-asset THORChain quoting and execution across `SOL.SOL`, `ETH.USDC-...`, `BTC.BTC`, `ETH.ETH`, `LTC.LTC`, and `XMR.XMR` with **`affiliate=neat` / `30 bps`** attached to every quote/memo, live `HALTXMRCHAIN` status, and 1-click Neat XMR Vault default.
* **Memoless Relay guards (`apps/memoless-relay`):** server-side `affiliate_bps` allowlist restricted strictly to `{20, 30}` (rejects `0` and all other values with HTTP `400 invalid_affiliate_bps` before Turnstile/RUNE spend) and dust floor raised to `MIN_XMR_PICONEROS = 50_000_000_000` (`0.05 XMR`) to protect the 15 RUNE relay hot wallet.
* **Solana RPC status:** public `https://api.mainnet-beta.solana.com` is currently active on both `apps/web` (`CSP_SOLANA_RPC`) and `qwen-hub`'s `neat-otc-board.service` (no dedicated Helius/Triton RPC configured in local env; zero API keys in client bundles).
* **P2P OTC + Vault Drawer + Settings:** auto-loads live signed offers from same-origin `/api/otc/offers` pinned to `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`; Vault Drawer wired for LWS spendable balance (`setBalance("XMR", ...)`), seed backup, and zero-network WASM send/sweep; Settings pre-filled with `https://node.sethforprivacy.com`, Stagenet preset `https://stagenet.xmr.kernal.eu:38089`, Liquify + `rest.cosmos.directory`, `https://neat-memoless-relay.neat-xmr.workers.dev`, same-origin OTC board, and `neat · 30 bps`; lazy Turnstile restored for production relay without loading on initial page load.

## Zero-Trust Relay Verification + Funding Delay, Seed Backup Gate & Staggered Payout Engine (2026-12-19)

* **Security & Regression Audit of Codex's UI Diff:** Confirmed zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, inline handlers, external CDNs/fonts, or static `<img>` tags (Codex migrated `terminal.ts` to `<template>` cloning). Replaced the last legacy `Math.random()` with `crypto.getRandomValues` (`csprngHexId`), restored lazy-loaded Cloudflare Turnstile in `turnstileToken()` (loaded strictly on relay submission, never at rest), and preserved Codex's exact styling/layout, XMR-only `Private Route`, `20 bps/leg` pricing, strict CSP headers, and zero-network WebWorker isolation.
* **Zero-Trust Dual-THORNode Relay Guard (`apps/web/src/relay-guard.ts`):** Wired before EVERY Memoless XMR deposit (both Private Route Leg 2 and standard `XMR -> SOL` swaps) before the zero-network WASM signer or QR code can ever be invoked:
  1. Independently queries BOTH `https://gateway.liquify.com/chain/thorchain_api` AND `https://rest.cosmos.directory/thorchain` `/thorchain/inbound_addresses` in parallel and requires exact byte-for-byte consensus on `XMR` `inbound_address`, `halted === false`, not trading-paused, AND exact match with `relay.inbound_address`.
  2. Queries `/thorchain/memo/XMR.XMR/{reference}` AND `/thorchain/memo/check/XMR.XMR/{encoded_1e8}` directly on BOTH THORNodes, asserting the on-chain memo literally binds the user's exact `<sol_destination>/<xmr_refund_address>`, target asset, and affiliate/bps, and that `exact_piconeros` obeys strict Memoless reference-digit bounds (never inflated above intended send amount, exact `10_000` piconero alignment, exact reference suffix, and above dust threshold).
* **Standard 25-Word Monero Electrum Mnemonic & Constant-Time Verifier (`crates/xmr-core/src/mnemonic.rs`, `xmr-wasm`):** Encodes the vault's canonical private spend key into the official 1,626-word Monero English Electrum 25-word seed (verified against Monero's official functional test vector) and exposes `Vault.exportMnemonic()` + `Vault.verifySeedWords(positions, answers)` inside WASM without exposing the seed to UI verification state.
* **Safe Funding Delay, Seed Backup Gate & Staggered Payout Engine (`apps/web/src/private-route.ts`, `funding.ts`, `xmr-send.ts`, `main.ts`):**
  * **Pre-Leg-1 Hard Gates:** Blocks starting Private Route until the active vault passes the 2-word seed-backup confirmation check; calls `navigator.storage?.persist?.()` and warns visibly when storage is ephemeral; validates EVERY split leg (`1–4` recipients summing to 100%) clears `0.05 XMR` (`50_000_000_000` piconeros) + Monero fee buffer + THORChain outbound dust via `validatePerLegMinimums` + `funding.setLegMinimums`.
  * **Deferred Execution Only:** Zero Leg 2 quotes, zero `memoless-relay` calls, and zero WASM signer calls until BOTH `nowUnix >= leg.releaseAtUnix` (or explicit `Release Now`) AND `>= 10` Monero confirmations on vault UTXOs AND prior staggered leg's Monero change output (`getTxConfirmations` / `getConfirmedVaultBalance`).
  * **CSPRNG Jitter & 10-Block Stagger Floor:** Rejection-sampled `crypto.getRandomValues` timestamps (`sampleDelaySchedule`) enforcing strictly ascending staggered payouts with `>= 1500s` (25 min) spacing (`MIN_STAGGER_SPACING_SECS = 1500`).
  * **Cross-Tab Lock + Slippage Ceiling + Safe Defaults:** Wraps every Leg 2 release inside `navigator.locks.request("neat-leg2-" + legId, { ifAvailable: true })` + atomic storage lease fallback (`acquireLegExecutionLock`); defaults delayed routes to `Notify & Confirm to Release` (auto-release opt-in only with live slippage/rate-deviation ceiling halting to `Paused: Review Quote`); zeroizes volatile PIN/vault state on `pagehide`/`beforeunload` with zero secrets persisted to `localStorage`/`sessionStorage`.
* **Verification:** `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 failures, 0 warnings** (`xmr-core` 58 + 21 + 12, `xmr-wasm` 12, `apps/web` 50 + 1 OTC smoke, `memoless-relay` 88, `clippy: 0 warnings`).

## Automated `xmr-ptlc` Liquidity Solver Daemon (`apps/ptlc-solver`, 2026-12-19)

* **Multi-Source Pricing Oracle + Fail-Closed Circuit Breaker (`src/oracle.rs`):** Fetches independent public `XMR/USD` and `SOL/USD` feeds from Kraken, Bitfinex, and CoinGecko, computes median `XMR/SOL` (`piconeros/SOL`), and trips fail-closed (immediately cancelling active quotes on `neat-otc-board` and refusing new fills) if `< 2` healthy feeds, pairwise divergence `> 150 bps` (`1.5%`), any feed stale `> 60s`, or 24h volatility `> 2000 bps`.
* **Automated Quoting + Atomic PTLC State Machine (`src/solver.rs`, `src/monero.rs`):** Publishes signed `XMR_TO_SOL` (and optional `SOL_TO_XMR`) offers to local `http://127.0.0.1:8787` (`50 bps` spread, `0.05 XMR` min fill, `120s` strict TTL, `10` mainnet XMR confs) matching mainnet program `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`. Verifies taker PoK/adaptor point, enforces timeout safety margins before `init_escrow`, verifies incoming XMR lock via configured Monero node (`/get_transactions` + `/get_outs` + non-orphan `>= 10` confs + `unlock_time == 0` + Pedersen view-key scan) before co-signing `lock_claim_partial`, sweeps claimed XMR on-chain via `monero-oxide` (`xmr-signer-wasm::tx::build_and_sign_sweep` with single-shot sorted decoys + `/is_key_image_spent` recovery) to the solver's isolated XMR wallet, and runs automatic timeout refunds (`lock_cancel` / `expire_claim_lock` / `execute_refund`) on taker abandonment.
* **Crash-Safe SQLite Journal & Hard Risk Caps (`src/store.rs`, `src/risk.rs`, `src/wallet.rs`, `src/config.rs`):** WAL SQLite journal (`~/.local/share/neat-ptlc-solver/solver.db`, `0600`) with AES-256-GCM encrypted per-swap secrets and atomic UTC daily volume tracking; enforces `MAX_FILL_SOL=2.0`, `MAX_CONCURRENT_ESCROWS=2`, `MAX_DAILY_VOLUME_SOL=10.0`, `MIN_SOL_RESERVE=0.15`; refuses to start if pointed at `thor-owner.json`, `thor-relay.json`, `xmr_ptlc-program.json`, `id.json`, `F8oh...`, inside a git repo, or non-`0600` files; reads `SOLANA_RPC_URL` from `~/.config/xmr-sol-ptlc/solver.env` (`0600`) with query-string redaction in logs.
* **Verification:** 18 new automated tests (10 unit + 8 LiteSVM/real-`otc-board`/mock-monerod E2E including `monero-oxide` sweep, crash-resume across 3 kill points, taker-abandon refund, divergence breaker, and risk caps) wired into Gate 11 of `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 warnings**.
* **Staged on `qwen@qwen-hub` in `--dry-run` (paper mode):** `neat-ptlc-solver.service` running cleanly with brand-new isolated `0600` wallets (`SOL: GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j`, `XMR: 48aZS2nhW3KAUhf6Dti5tpK7QVb5RCcRnKntWUV1psmjMT2VrjDr5niFkHPV4owiegZk6VjCPEkd99RscwQyoy8UE3zDaXT`), fetching live 3-source prices (`kraken,bitfinex,coingecko`), logging simulated quotes, and posting `0` live offers / spending `0` lamports.

## Asymmetric Exit Rail, Untagged Streaming Exit, Amount-Breaking & 1-Hop Local XMR Churn (2026-12-19)

* **Zero Exit Fingerprint + Live-Verified Streaming Swaps:**
  * **Leg 1 (`SOL → XMR`) & Standard `Swap`:** `affiliate=neat`, `affiliate_bps=30` + THORChain Streaming (`streaming_interval=1`, `streaming_quantity=0`, live-verified against Liquify `/thorchain/quote/swap` emitting `0/1/0`).
  * **Leg 2 (`XMR → SOL` Private Route Exit) & Vault Unlinked Exit:** **Completely untagged** (`affiliate_bps=0`, omitting affiliate THORName and bps from the on-chain memo completely) + THORChain Streaming (`1/0`).
  * **`apps/memoless-relay`:** Allowlist updated to `{0, 30}` bps (rejects `20` and all other values with `400 invalid_affiliate_bps`); stateless untagged exit omits `:AFFILIATE:BPS` completely with mandatory Turnstile, `MIN_XMR_PICONEROS = 50_000_000_000` (`0.05 XMR`), per-IP rate limit, and tight `<= 1.0 RUNE/day` daily RUNE spend cap (`MAX_DAILY_RUNE_1E8 = 100000000`, `MAX_DAILY_UNTAGGED_RUNE_1E8 = 100000000`).
  * **`apps/web/src/relay-guard.ts`:** Dual-THORNode consensus (`Liquify` + `Cosmos Directory`) now enforces `requireUntagged: true` (hard-aborts with `0` WASM signing calls if a compromised relay injects `:neat:30` or any affiliate/bps tag onto an untagged exit) and `expectedStreamingInterval: 1`.
* **Amount-Breaking Engine & 1-Hop Local XMR Subaddress Churn:**
  * **Subaddress Derivation (`crates/xmr-core/src/monero.rs`, `xmr-wasm`, `xmr-signer-wasm`):** Deterministic Monero subaddress derivation (`MoneroKeys::subaddress`, verified bit-exact against official Monero functional test vectors `(1,0)` and `(2,0)`), encrypted journal `Entry::Churn` tracking monotonically incrementing account-0 indices (`nextSubaddressIndex() >= 1`), and zero-network WASM `PaymentKind::LocalChurn` + subaddress input spending support in `xmr-signer-wasm`.
  * **Amount-Breaking (`apps/web/src/private-route.ts`, `shield.ts`):** Residual XMR Hold (`0%–15%` or CSPRNG random `5%–15%`), rejection-sampled CSPRNG Uneven Split Jitter (`computeUnevenSplitBps`), optional Round SOL Denominations (`5 | 10 | 25 SOL` keeping leftover XMR in vault), and pre-Leg-1 `validatePerLegMinimums` accounting for residual hold + optional 1-hop churn tx fee + Monero fee buffer + outbound dust.
  * **1-Hop Churn Lifecycle (`executeLocalChurn`, `sendChurnXmr`):** Runs after `>= 10` Leg 1 confirmations under cross-tab lock, persists `churn_tx_hash` + `key_image` in the encrypted journal with `is_key_image_spent` crash recovery, and gates Leg 2 release on `>= 10` churn confirmations.
* **Pluggable Asymmetric `ExitRail` Router + Vault Unlinked Exit (`apps/web/src/exit-rail.ts`, `main.ts`):**
  * `Auto Asymmetric` (THORChain-in → PTLC-out; PTLC-in → Untagged THORChain Streaming-out) never silently downgrades when disjoint liquidity is missing, surfacing an explicit choice (`Wait for PTLC Solver` vs `Explicitly allow same-venue untagged streaming`).
  * `Mixed Venues` splits 2–4 SOL recipients across disjoint rails & distinct makers while preserving `>= 1500s` stagger, 10-block Monero change confirmation gates, and `navigator.locks` cross-tab locks.
  * Wired **"Withdraw to SOL (Unlinked Exit)"** in the XMR Vault Drawer through the exact same `ExitRail` + delay + zero-trust dual-THORNode pipeline with zero tie to prior Leg 1 deposits.
* **Verification:** `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 failures, 0 warnings** (`xmr-core` 59 + 21 + 12, `xmr-signer-wasm` 41, `xmr-wasm` 12, `apps/memoless-relay` 88, `apps/web` 56 + 1 OTC smoke, `clippy: 0 warnings`).

## Live Mainnet `ptlc-solver` + Dedicated Helius RPC + `/api/rpc` Proxy (2026-12-19)

* **Solver Mainnet Live (`qwen@qwen-hub`, `neat-ptlc-solver.service`):**
  * Funded isolated SOL wallet `GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j` verified at **`0.650000000 SOL`** (`650,000,000` lamports); `ptlc-solver-sol.json` (`233 B`, `0600`) and `ptlc-solver-xmr.json` (`236 B`, `0600`) backed up silently to local `~/.config/xmr-sol-ptlc/secrets/` (`0600` on both hosts).
  * Flipped `neat-ptlc-solver.service` from `--dry-run` to `--live` with safe first-fill cap `MAX_FILL_SOL=0.40` (reserving `0.25 SOL` above `MIN_SOL_RESERVE=0.15`), `MIN_FILL_XMR=0.0499` (clears 1-lamport rounding on `0.05 XMR` fills), and `MAX_STALENESS_SECS=120` (eliminates CoinGecko 60s cache flaps).
  * Live oracle `HEALTHY` across 3 sources (`kraken,bitfinex,coingecko`), continuously publishing signed `XMR_TO_SOL` offers pinned to mainnet program `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c` via `http://127.0.0.1:8787`.
* **Dedicated Helius RPC + Strict `/api/rpc` Proxy:**
  * Wired dedicated Helius mainnet RPC into `~/.config/xmr-sol-ptlc/solver.env` (`0600`, query-redacted in logs) and `~/.config/xmr-sol-ptlc/otc-board.env` (`0600`, loaded via systemd `EnvironmentFile=` on `neat-otc-board.service`).
  * Added strict method-allowlisted (`getBalance`, `getLatestBlockhash`, `getAccountInfo`, `getSlot`, `sendTransaction`, `getSignatureStatuses`), origin-locked (`https://neat-web-gules.vercel.app`) Vercel proxy [api/rpc.js](file:///Users/ethangriffin/xmr-sol-ptlc/apps/web/api/rpc.js) backed by server-side Vercel Production secret `SOLANA_RPC_UPSTREAM` (0 API keys in `apps/web/dist/`), wired as `apps/web` default `VITE_SOLANA_RPC_URL=https://neat-web-gules.vercel.app/api/rpc`.
* **Live End-to-End Verification (`https://neat-web-gules.vercel.app`):**
  * `/api/rpc`: `getSlot` → `HTTP 200` (live Helius slot); `getProgramAccounts` → `HTTP 403 rpc_method_not_allowed`; foreign `Origin` → `HTTP 403 origin_forbidden`.
  * `/api/otc/health` & `/api/otc/offers`: `HTTP 200`, live signed offer from `GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j` pinned to `69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c`.
  * Headless Chrome Playwright audit: `P2P OTC` renders live solver offer (`0.158903176271 XMR/SOL`, `0.314027707–0.4 SOL`, `10` confs, `Fill` enabled); `Private Route` detects `P2P OTC (xmr-ptlc · 1 live)` (`1 live OTC offers`); Privacy Shield + 25-word seed backup gate + live `SOL → ETH` Swap quote (`neat · 30 bps`) all pass with **0 broken `<img>`, 0 console errors, 0 page errors, 0 CSP violations**.

## Chrome SOL Balance Visibility, Stale RPC Auto-Migration & OTC SOL Payout UI (2026-12-19)

* **Stale `localStorage` Solana RPC Auto-Migration (`apps/web/src/settings.ts`, `apps/web/api/rpc.js`):**
  * Returning browsers with legacy `"solanaRpc": "https://api.mainnet-beta.solana.com"` persisted in `localStorage["xmr-sol-settings-v1"]` are automatically migrated and saved to the production `/api/rpc` default (custom user RPC URLs are preserved untouched).
  * `apps/web/api/rpc.js` now also accepts a matching same-origin `Referer` header fallback when `Origin` is stripped by Chrome privacy extensions while still rejecting foreign origins and non-allowlisted methods.
  * `apps/web/src/solana-rpc.ts` checks `r.ok` before `JSON.parse()` so HTTP 403/429/5xx errors surface clear diagnostics instead of opaque parse failures.
* **SOL Amount Visibility Across Every Surface (`apps/web/src/terminal.ts`, `apps/web/src/main.ts`, `apps/web/index.html`):**
  * Connected wallet pill (`#sol-label`) displays `<short> · <amount> SOL`, balance labels (`#route-balance`, `#pay-balance`, `#receive-balance`) display `Balance: <amount> SOL` (or explicit inline `Balance: RPC error` + `#sol-status` error when RPC fails instead of silently swallowing errors), and `bindSettings()` now persists the updated RPC URL before re-fetching SOL balance.
  * `P2P OTC` table (`#otc-offers`) displays an explicit live-computed **`You receive`** SOL payout column for every offer (updating live on `#size` input), and clicking `Fill` opens a native `<dialog id="otc-fill-confirm">` confirmation panel displaying exact `You receive · <X> SOL`, `You sell · <Y> XMR`, rate, confs, maker, program ID, and receiving SOL address before handshake execution.
* **Verification:** `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 failures, 0 warnings** (`apps/web` 58 unit tests + 1 OTC smoke, `clippy: 0 warnings`).

## Multi-Leg Railgun ZK Private Route (`deBridge → Railgun Arbitrum/Ethereum → Mayan Swift`, 2026-12-19)

* **100% Client-Side, Zero-Custody Architecture (Zero Neat Servers):**
  * **Unified Local ZK Vault (`apps/web/src/railgun/vault.ts`, `constants.ts`, `engine.ts`):** PIN-encrypted BIP-39 mnemonic stored solely in IndexedDB (`neat-zk-vault-v1`, PBKDF2-SHA256 310k iters + AES-256-GCM with AAD, volatile memory zeroized on lock/`pagehide`/`beforeunload`) deterministically deriving three isolated keysets:
    1. **Railgun `0zk` Wallet** (`@railgun-community/wallet@11.3.5` + `@railgun-community/shared-models@8.2.3`, lazily code-split into a dynamic chunk with Groth16 artifacts fetched on demand into an IndexedDB `ArtifactStore` — zero `.zkey` files bundled into JS).
    2. **Entry Transit EOAs** (`m/44'/60'/0'/0/i`, fresh monotonic index per route) — deBridge recipient + `populateShieldBaseToken` sender, strictly retaining recovery gas reserve (`0.0005 ETH` Arbitrum / `0.004 ETH` Ethereum).
    3. **Exit Recovery EOAs** (`m/44'/60'/1'/0/i`, strictly distinct from `entryEOA`) — used exclusively as Mayan Swift `refundAddress` so expired orders never trap funds in `RelayAdapt`.
  * **Arbitrum & Ethereum Failover Providers + PPOI:** Verified public HTTPS+CORS failover RPCs (`arb1.arbitrum.io`, `arbitrum-one-rpc.publicnode.com`, `arbitrum.drpc.org`; `ethereum-rpc.publicnode.com`, `eth.drpc.org`) + official Railgun PPOI aggregator (`https://ppoi.fdi.network`, `refreshReceivePOIsForWallet`).
  * **Multi-Leg Quote Aggregator & Leg 1 Execution (`apps/web/src/lib/zkRoute.ts`):** Combines live `deBridge DLN` (`7565164` Solana SOL → `42161` Arbitrum / `1` Ethereum ETH, `prependOperatingExpenses=true`) + Railgun middle (`0.25%` shield + `0.25%` unshield = `0.50%`, Broadcaster gas, CSPRNG `3%–12%` residual WETH hold) + `@mayanfinance/swap-sdk` (`SWIFT` WETH → SOL) with automatic Ethereum recommendation at `>= $5,000` and minimum `1h` PPOI standby + CSPRNG jitter. Executes Leg 1 end-to-end (IndexedDB crash-safe persistence before signing → Wallet Standard SOL tx → deBridge/ETH balance polling → automatic `populateShieldBaseToken` → PPOI tracking) plus Phase 2 `RelayAdapt` exit scaffold (`buildRelayAdaptMayanExitCalldata` & `executeRailgunToMayanExit`).
  * **Private Route Rail Selector & Unified Vault Drawer (`apps/web/src/railgun/ui.ts`, `index.html`, `style.css`, `main.ts`):** Defaults `Private Route` to **`ZK Rail (Arbitrum / Ethereum) · LIVE NOW`** while `HALTXMRCHAIN=1` with 1-click toggle to **`Native Monero (THORChain + xmr-ptlc)`** (100% preserved). Adds `ZK Vault (0zk + Recovery)` tab in the Vault Drawer with 1-Click Emergency Recovery (`Sweep entryEOA`, `Unshield to Origin` via EIP-712 ownership proof, `Sweep exitRecoveryEOA`).
  * **Strict CSP (`apps/web/scripts/headers.mjs`):** Explicitly allowlists only verified HTTPS origins for deBridge, Mayan Swift, Railgun PPOI/QuickSync/IPFS, and Arbitrum/Ethereum RPCs with `worker-src 'self' blob:`, keeping `script-src 'self' 'wasm-unsafe-eval'`, zero `unsafe-inline`, zero `innerHTML`, and COOP/COEP/CORP/HSTS intact.
* **Verification:** `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 failures, 0 warnings** (`apps/web` `67` unit tests + `1` OTC smoke, `clippy: 0 warnings`).

## Phase 2 Multi-Leg Railgun: Gasless Waku Broadcaster `RelayAdapt → Mayan Swift` Exits + Multi-Chunk Stagger + Quote Clarity (2026-12-19)

* **Lazy Waku Broadcaster Client (`apps/web/src/railgun/broadcaster.ts`, `vite.config.ts`):**
  * Installed `@railgun-community/waku-broadcaster-client-web@10.0.1` strictly inside the lazily code-split `railgun-sdk` chunk (never loaded on initial page paint; `0` `.zkey` files in `dist/`, `0` `eval` warnings).
  * `initWakuBroadcaster` + `findBestWethBroadcaster` connect directly to the public Railgun Waku fleet for Arbitrum (`42161`) and Ethereum (`1`), stream real-time status (`Connecting Waku…` → `Broadcasters Ready (N peers)`), and select the best RelayAdapt-capable broadcaster accepting `WETH` fees.
* **Live Gasless `RelayAdapt → Mayan Swift` Exit Engine (`apps/web/src/railgun/exit.ts`, `lib/zkRoute.ts`):**
  * **Hard Security Guards:** Requires `ppoiStatus === "spendable"`, fresh live spendable `0zk WETH` balance, `assertNoEntryEoaInLeg2` (hard-bans `entryEOA` from ever signing, refunding, or appearing in any Leg 2 path), and `assertNonGaslessSwiftQuote` (rejects `BLINK`/gasless quotes when `refundAddress !== RelayAdapt`).
  * **Exact Post-`0.25%`-Unshield Sizing & Atomic 3-Call Sequence:** Computes exact `netWeth = gross - (gross * 25 / 10000)`, fetches a fresh non-gasless Mayan `SWIFT` quote + `MayanForwarder` calldata with `refundAddress = exitRecoveryEOA`, and constructs atomic `crossContractCalls`: `WETH.approve(mayanForwarder, exactNetWeth)` → `MayanForwarder` swap (`value: 0n`) → `WETH.approve(mayanForwarder, 0n)` (zero residual allowance on shared `RelayAdapt`).
  * **Full Proof & Anonymous Broadcast Pipeline:** `gasEstimateForUnprovenCrossContractCalls` → `calculateBroadcasterFeeERC20Amount` → `assertBroadcasterSolvency` → `generateCrossContractCallsProof` (streaming `%` progress bar) → `populateProvedCrossContractCalls` → `BroadcasterTransaction.create(..., useRelayAdapt: true)` → `BroadcasterTransaction.send()`. Persists `txHash` + `nullifiers` in IndexedDB and polls `https://explorer-api.mayan.finance/v3/swap/trx/{txHash}` until delivery or automatic `Sweep exitRecoveryEOA` recovery surface.
* **Multi-Chunk Staggered Exits & Quote Card Clarity (`apps/web/src/railgun/ui.ts`, `index.html`, `style.css`):**
  * Supports 1–3 destination Solana wallets with CSPRNG uneven splits (never 50/50) and post-PPOI staggered countdowns (`Broadcast Chunk 1`, `Broadcast Chunk 2`, …) persisted in IndexedDB across refreshes.
  * Separates **Network & Protocol Fees** (true deBridge + Railgun `0.50%` + Broadcaster gas + Mayan spread in SOL, USD, `%`) from **Kept in Your Vault — Still yours (spendable or sweepable anytime)** (`0zk` residual WETH + `entryEOA` recovery gas reserve).
* **CSP (`apps/web/scripts/headers.mjs`):** Added minimal `wss:` + DoH (`cloudflare-dns.com`, `dns.google`) in `connect-src` for Waku peer connections while preserving strict `script-src`, `frame-ancestors 'none'`, zero `unsafe-inline`, zero `innerHTML`, and COOP/COEP/CORP/HSTS.
* **Verification:** `./scripts/verify-all.sh` → **ALL GATES GREEN, 0 failures, 0 warnings** (`apps/web` `69` unit tests + `1` OTC smoke, `clippy: 0 warnings`).
* **Default `0%` Residual, `0.0001 ETH` Arb Reserve & Live Waku Quote Polish:** Lowered Arbitrum `entryEOA` gas reserve to `0.0001 ETH` (`ARB_ENTRY_GAS_RESERVE_ETH`, keeping Ethereum at `0.004 ETH`), set default residual WETH hold pill to `0%` (`3%`, `6%`, `10%`, `Random 3–12%` remain opt-in), separated `0zk` residual SOL/USD from `entryEOA` reserve SOL/USD accurately (hiding the residual row at `0%`), and wired live Waku Broadcaster WETH fee estimation into the quote card whenever Waku is connected.
* **Parallel Keyless LI.FI vs deBridge Leg 1 Auto-Router + Lazy Background Waku Auto-Init:** Kept Neat 100% static/keyless/zero-backend for the ZK route by racing keyless **LI.FI** (`GET https://li.quest/v1/quote`, strict `denyBridges=mayan,mayanWH,mayanMCTP,mayanFastMCTP` + client-side `!/mayan/i` disjointness guard, base64 Solana tx + `/v1/status` polling) concurrently against **deBridge DLN** via `Promise.allSettled`, auto-picking whichever yields higher net ETH per SOL spent (LI.FI wins under `~$450` avoiding deBridge's flat Solana operating expense; deBridge wins at `~$450+` with its `0.04%` fee). Kept `0%` default residual, `0.0001 ETH` Arbitrum `entryEOA` reserve, `0.0001 WETH` idle Arbitrum Broadcaster gas fallback, whitelisted `https://li.quest` in CSP `connect-src`, and added lazy post-paint Waku Broadcaster auto-init on `Private Route`.
* **3-Way Direct NEAR Intents `1Click` Racing + Live Waku Quote Auto-Refresh + Tiered Mayan SWIFT Fees:**
  * Added **NEAR Intents `1Click`** (`https://1click.chaindefuser.com/v0/tokens` cached asset resolution + keyless `POST /v0/quote` `dry: true` in 3-way parallel race against LI.FI and deBridge DLN; re-calls `dry: false` on execution, validates base58 Solana `depositAddress`, builds native `SystemProgram.transfer`, and polls `/v0/status?depositAddress=...` + `entryEOA` balance). Whitelisted `https://1click.chaindefuser.com` in CSP `connect-src`.
  * Implemented tiered on-chain Neat fees (`getNeatFeeTierBps`: `< $250 → 10 bps`, `$250–$999.99 → 20 bps`, `>= $1,000 → 25 bps`) via `@mayanfinance/swap-sdk@16.2.0` `ChainReferrers` (`VITE_NEAT_FEE_EVM_ADDRESS` / `VITE_NEAT_FEE_SOL_ADDRESS`, gracefully falling back to `0 bps` when unset/invalid) passed identically to `fetchQuote` and `getSwapFromEvmTxPayload`, displayed transparently in `Network & Protocol Fees`.
  * Wired single debounced quote auto-refresh when Waku Broadcaster transitions to `Broadcasters Ready` (and again on first WETH `feePerUnitGas` broadcast) with cached live chain gas price so the idle `0.0001 WETH` fallback upgrades automatically to live Waku pricing without a manual click.
* **Unified Solana Wallet Store & Interactive Popup Fix (2026-12-20):**
  * Replaced split mutable wallet state across `main.ts`, `terminal.ts`, and `railgun/ui.ts` with a single reactive Solana wallet store (`getSolanaWalletState`, `subscribeSolanaWallet`, `connectSolanaWallet`, `disconnectSolanaWallet`, `trySilentAutoReconnect`, `scanAvailableWallets`) started before WASM init so early `wallet-standard:register-wallet` events are never missed.
  * Guaranteed every user-initiated Connect click invokes interactive approval (NEVER `{ silent: true }`; `{ onlyIfTrusted: false }` for injected providers), reads accounts from both resolved `connect()` return value and `wallet.accounts`, falls back cleanly to injected `window.phantom.solana` / `window.solflare` / `window.backpack.solana` / `window.solana` (ignoring MetaMask), and subscribes to `standard:events` (`change`) + legacy `accountChanged`/`disconnect` events.
  * Clicking `#connect` with 1 wallet triggers interactive connect directly (2+ wallets or connected opens `#sol-card` picker with `#sol-retry` and `#sol-disconnect`); clicking `Private Route` CTA while disconnected invokes interactive connect directly instead of dead-ending on `"Connect your Solana wallet first"`. Added `dialog:not([open]) { display: none; pointer-events: none; }` and upgraded `signAndSend` with `solana:signTransaction` + RPC broadcast fallback and injected signer support.
  * Verified via `./scripts/verify-all.sh` (**ALL GATES GREEN**, `81` web unit tests incl. `wallet.test.ts`, `0` clippy warnings).
* **Mayan SWIFT Tiered Interface Fee Payout Wallets Wired (2026-12-20):**
  * Configured public fee payout addresses in [apps/web/.env.production](file:///Users/ethangriffin/xmr-sol-ptlc/apps/web/.env.production) and Vercel Production env: EVM `0xc75184932f8e1F9810F723Cd642b6b472eF33E23`, Solana `2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg` (activating `10 / 20 / 25 bps` Mayan SWIFT `ChainReferrers` in production).
* **FIRST FULL MAINNET END-TO-END MULTI-LEG ZK PRIVATE TRANSFER SETTLED (2026-12-20):**
  * Live `1 SOL → Arbitrum Railgun 0zk → 1h PPOI Standby → Local Groth16 Joinsplit + POI Proofs → Anonymous Waku Broadcaster → RelayAdapt → Mayan SWIFT → Wallet B SOL` completed end-to-end on `https://neat-web-gules.vercel.app` (100% client-side, zero Neat servers).
  * Production hardening shipped during live mainnet settlement (`95937ee`, `5b2845a`, `742cc22`, `cf1d16b`, `ca4cfcd`):
    1. Interrupted `"proving"` chunk crash-recovery + live drawer progress + `Check delivery status` control (`exit.ts`, `ui.ts`).
    2. Direct `TXIDVersion.V2_PoseidonMerkle` bucket balance reads (`walletForID().getTokenBalancesByBucket`) + V2-only callback filter preventing empty `V3_PoseidonMerkle` events from overwriting live V2 spendable balances (`engine.ts`).
    3. `normalizeSnarkProofForVerify` wrapper restoring projective Z-coordinates on Railgun's trimmed 2-element affine POI proofs for `snarkjs@0.8.1` `isValidPoint` verification (`engine.ts`).
    4. `getEVMGasTypeForTransaction(networkName, false)` (`EVMGasType.Type1`) for Railgun Broadcaster transactions (`exit.ts`).
    5. Arbitrum L2 `max(gasPrice, maxFeePerGas, 0.03 gwei)` + `+20%` L2 broadcaster fee buffer + automatic 3-broadcaster failover with 10-minute cooldown across live WETH broadcasters (`broadcaster.ts`, `exit.ts`).

## Neat v2 Architecture Constitution & `co-railgun` Cryptography Spike (2026-12-20)

* **Baseline Tagged & Branched:** Tagged live mainnet-settled commit `ca4cfcd` locally as `v1-mainnet-settled` and created branch `feat/v2-one-click` (zero changes to `apps/web`, no `git push`).
* **Go/No-Go Cryptography Spike (`spikes/co-railgun/BENCHMARK_REPORT.md`, Verdict: `CONDITIONAL-GO`):**
  * Built `TaceoLabs/co-snarks` (`co-circom v0.10.0`, `f761f0d8`) on `qwen-hub` and verified Railgun's production `01x02` verifying key (`QmWFEVTTH3kdFxA8GLUKnCNZe5JwTVy7nJi2HgnzbVBLF4`, `shieldFee = 25 bps`, `unshieldFee = 25 bps`) byte-for-byte against live `V2_PoseidonMerkle` (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`) on both Arbitrum One (`42161`) and Ethereum Mainnet (`1`).
  * Proven 3-party mTLS `REP3` (`BN254`) pipeline end-to-end: Stage 2A-1 oblivious scan (`256` real Arbitrum shields, `2.3–2.7 ms`, `361 KB`/party), Stage 2A-2 oblivious 16-level Merkle witness (`65,536`-leaf tree, 2D `256×256` tensor, `5.9–9.1 ms`, `18.4 KB`/party), Stage 2B in-MPC BabyJubJub EdDSA `sighash` (`10.0–11.3 ms`, `30.9 KB`/party), Stage 1A `co-circom -O0` witness (`642–671 ms`, `17,111` rounds), Stage 1B static `10,184`-wire `-O0 → 2.0.6 -O2` projection (`0 B`, `< 1 ms`, `10,190/10,190` exact), Stage 1C `co-groth16` on unmodified `01x02.zkey` (`174–191 ms`, `4` rounds, `752–784 B`/party) → **`~1.95 s` LAN / `~27 s` metro (`1.5 ms` RTT)**.
  * Verified on live Arbitrum One Foundry fork (`Block 535,169,917`): `RailgunSmartWallet.verify(Transaction)` with live Arbitrum `RelayAdapt` `BoundParams` returned **`true`** (`341,685` gas, `0` reverts; negative controls `false`).
* **Frozen Architecture Constitution (`docs/NEAT_V2_ARCHITECTURE.md`):** Locks in Native USDC rail (Arbitrum `< $500`, Ethereum `>= $500` or L1 `< 0.5 gwei`), Leg 1 `appFees = 15 bps` + `Mayan referrer = 0x0`, `01x02` (`[0]` private change UTXO + `[1]` rounded public USDC unshield), Dual-Gate Compliance (pre-ingress Solana screening + mandatory hard-coded PPOI clean-set MPC gate auto-aborting flagged deposits to `unshieldToOrigin` + 1-click Compliance & Tax Proof export), Mode B Stealth Exit (`adaptContract = 0x0` → fresh `exitEOA` → `2–15m` jitter → `NeatExitRouter.executeWithAuth` via EIP-3009 + EIP-712 `ExitIntent`), Track A `co-circom` v2.0 + v2.1 vectorized Rust witness generator roadmap (`17,111 → ~450` rounds).
* **`crates/neat-coprover` v1 Built & Arbitrum Fork Verified (`feat/v2-one-click`):**
  * Production 3-party Rep3 mTLS Rust prover daemon (`src/{api,bjj,config,dry_run_fork,merkle,mpc/{mod,net,protocols},poseidon,ppoi,prover,store,submitter,types}.rs`) + embedded verified data (`data/{01x02.vkey.json,poseidon_t3_t4_t6.json,proj_01x02_o0_to_o2.bin}`).
  * Enforces node policy on `POST /v1/jobs` (chain `42161`/`1`, native USDC only, `target_dwell_unix >= now + 3600s`, `exit_jitter_secs` `120–900s`, `mayan_referrer == 0x0`, `exit_eoa != unshield_to_origin_addr`), encrypts shares at rest in SQLite WAL via AES-256-GCM with crash-recovery (`recover_interrupted_jobs`), maintains live `V2_PoseidonMerkle` `Shield`/`Nullified` 16-level tree, runs full 3-party mTLS Rep3 MPC (Stage 2A-1 oblivious scan, mandatory PPOI clean-set gate + 2D `256×256` 16-level Merkle witness, live `25 bps` unshield fee + 120-bit solvency, Stage 2B BabyJubJub EdDSA `sighash`, Track A `co-circom -O0` + static `10,184`-wire projection + `co-groth16` on `01x02.zkey`), and rotates submitters via `u64::from_le_bytes(job_id[..8]) % 3` over private RPCs.
  * **Verification:** `cargo clippy --workspace --all-targets -- -D warnings` → **0 warnings**; `cargo test -p neat-coprover` → **8/8 passed**; live Arbitrum One Anvil fork `--dry-run-fork` (Block `535,178,915`, `co-circom v0.10.0` + unmodified `01x02.zkey`) → `live_unshield_fee_bps=25`, `clean_fork_verify=Some(true)`, `clean_fork_tamper_rejected=Some(true)`, `flagged_aborted_to_origin=true`, `flagged_router_forbidden=true`, `flagged_fork_verify=Some(true)`.
* **v2.0 Launch Prover: Hardened Multi-Replica Oasis ROFL (`crates/neat-rofl`) + Sapphire Job Queue (`contracts/sapphire/NeatJobQueue.sol`) + Reproducible Packaging (`deploy/rofl/`) (2026-12-20):**
  * Updated `docs/NEAT_V2_ARCHITECTURE.md` to record **Immutable Multi-Replica Oasis ROFL** as the v2.0 launch prover, with `crates/neat-coprover` 3-party Rep3 MPC retained untouched as the plug-in v2.1 upgrade sharing identical Track B contracts.
  * **Sapphire Contract (`contracts/sapphire/NeatJobQueue.sol`, `SapphireSubcall.sol`):** Ownerless, immutable `ROFL_APP_ID`, permissionless `submitJob` (`<= 4 KiB`, duplicate rejection, zero-PII `JobSubmitted(jobId, notBefore)` event), O(1) swap-and-pop `getPendingJobs(offset, limit)`, and `claimAndComplete` strictly gated by Oasis precompile `0x0100000000000000000000000000000000000103` (`rofl.EnsureAuthorizedOrigin`). Foundry tests (`contracts/sapphire/test/NeatJobQueue.t.sol`): **5/5 PASS**.
  * **ROFL Worker (`crates/neat-rofl`):** Reuses verified `V2_PoseidonMerkle`, `ppoi`, `bjj`, `poseidon`, and `submitter` modules from `crates/neat-coprover` without modifying `neat-coprover`. Implements real `/run/rofl-appd.sock` client (`--local-dev-mock` for dev) deriving `neat-x25519-v2` + `neat-submitter-evm-v2` and publishing Sapphire metadata, X25519 + HKDF-SHA256 + AES-256-GCM decryption into `ZeroizeOnDrop` RAM structs, strict enclave policy (`MAX_BETA_TRANCHE_USDC = 5_000_000_000`, dwell `>= +3600s`, jitter `120–900s`, native USDC only, `mayan_referrer == 0x0`, `exit_eoa != origin`), Sapphire queue polling + optional HTTPS `POST /v1/jobs` relay, multi-replica deduplication (`RailgunSmartWallet.nullifiers` + `replica_index * 15s` stagger), fail-closed PPOI clean-set gate (flagged → hard-abort to `unshieldToOrigin` + Sapphire `ABORTED_TO_ORIGIN`), pure-Rust `wasmi` (`01x02.wasm`) + `rayon` `ark-bn254` (`01x02.zkey`) local Groth16 prover, and strict zero-PII structured audit logger.
  * **Reproducible Packaging (`deploy/rofl/`):** Multi-stage pinned `linux/amd64` `Dockerfile` (with SHA-256 verification of `01x02.zkey`/`01x02.wasm`/`01x02.vkey.json`), hardened `compose.yaml` (`/run/rofl-appd.sock`, `read_only: true`, `cap_drop: ALL`, `no-new-privileges`), and `rofl.yaml.template` (Sapphire Testnet + Mainnet multi-replica + `oasis rofl build --verify` / `oasis rofl set-admin` admin-burn runbook; NOT deployed).
  * **Verification:** `cargo clippy --workspace --all-targets -- -D warnings` → **0 warnings**; `cargo test --release -p neat-coprover -p neat-rofl` → **8/8 + 4/4 passed** (`neat-rofl` release binary: `7.8 MB`); live Arbitrum One Anvil fork `--dry-run-fork` (Block `535,188,750`, unmodified production `01x02.wasm` + `01x02.zkey`) → `live_unshield_fee_bps=25`, `clean_witness_ms=564.54 ms`, **`clean_groth16_prove_ms=39.12 ms`**, **`clean_total_prove_ms=603.65 ms`** (`< 1.5s` target), `clean_local_verify_ms=1.51 ms`, `clean_fork_verify=Some(true)`, `clean_fork_tamper_rejected=Some(true)`, `flagged_aborted_to_origin=true`, `flagged_sapphire_status=3`, `flagged_router_forbidden=true`, `flagged_fork_verify=Some(true)`, `zero_pii_log_audit_passed=true`.
* **Track B EVM Contracts (`contracts/evm`) + `neat-rofl` ABI Lock & Anti-Spam (2026-12-20):**
  * **Verified Live Mainnet Addresses & MayanSwift V2 Semantics (Arbitrum One `42161` & Ethereum Mainnet `1`):**
    * `MayanSwift V2`: `0x40fFE85A28DC9993541449464d7529a922142960` (identical on BOTH Arbitrum One & Ethereum Mainnet, 4-arg `createOrderWithToken(tokenIn, amountIn, OrderParams, customPayload)`, `payloadType=1`, `destChainId=1`, `tokenOut=bytes32(0)` native SOL, `minAmountOut` & `gasDrop` in **1e8 normalized SOL** scale, `auctionMode=2` English, `referrerAddr=bytes32(0)`, `referrerBps=0`, refunds routed to `address(uint160(uint256(params.trader))) = p.exitRecoveryEOA`).
    * Chainlink `SOL/USD` (8 dec): Ethereum `0x4ffC43a60e009B551865A93d232E33Fce9f01507`, Arbitrum `0x24ceA4b8ce57cdA5058b924B9B9987992450590c`; Arbitrum L2 Sequencer Uptime Feed `0xFdB631F5EE196F0ed6FAa767959853A9F217697D` (`address(0)` on Ethereum L1).
    * Native USDC (6 dec, EIP-3009 `"USD Coin"`, `"2"`): Ethereum `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`, Arbitrum `0xaf88d065e77c8cC2239327C5EDb3A432268e5831`.
  * **Contracts (`contracts/evm/src/`):** Ownerless, immutable, zero-TVL-at-rest `ShieldForwarderFactory.sol` (`CREATE2` native USDC shielding + 24h `emergencyRefund`, accidental ETH sweep, `0` residual USDC/ETH/allowance) and `NeatExitRouter.sol` (Mode A `executeFromRailgun` + Mode B `executeWithAuth` via 0-ETH EIP-3009 + EIP-712 `ExitIntent`, Chainlink `SOL/USD` + L2 Sequencer + 1h grace checks, `MayanSwift V2` `referrer = 0x0`), plus standalone manual script `script/TestMayanUsdcFill.s.sol` (NOT broadcast).
  * **Cross-Language ABI Lock & Relay Anti-Spam (`crates/neat-rofl/src/{router,policy,queue,main,lib}.rs`):** Added bit-for-bit Rust EIP-712 + `executeWithAuth` calldata encoder verified against Foundry-exported `contracts/evm/test/vectors/exit_intent_v2.json` (`DOMAIN_SEPARATOR`, `exit_params_hash`, `exit_intent_digest`, full `0xaaafad68...` calldata), plus stateless SHA-256 Hashcash PoW (`X-Neat-Pow`, default `20` leading zero bits) and hashed-key per-IP token-bucket rate limiter on `POST /v1/jobs` preserving zero-PII logging.
  * **Verification:** `forge test -vvv` (`contracts/evm`, 0 warnings) → **14/14 PASS** (unit + 256-run fuzz + live Arbitrum One & Ethereum Mainnet Railgun `Shield` and `MayanSwift V2` `OrderCreated` forks); `forge test -vv` (`contracts/sapphire`) → **5/5 PASS**; `cargo clippy --workspace --all-targets -- -D warnings` → **0 warnings**; `cargo test --workspace --release` → **100% PASS** (incl. `neat-coprover` 8/8 and `neat-rofl` 5/5).
* **Track C Autonomous `deployAndShield` Watcher (`crates/neat-rofl`) + Track D 4-Field 1-Click Consumer UI (`apps/web`) (2026-12-21):**
  * **Live Arbitrum `NeatExitRouter` (routed via `MayanForwarder2` `0x337685fdaB40D39bd02028545a4FfA7D287cC3E2`):** `0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4` (verified live mainnet `MayanSwift V2` `ORDER_SETTLED` in 12s, `referrer = 0x0`, `EXIT_EOA = 0 wei`, `routerUsdc = 0`).
  * **Track C (`crates/neat-rofl`):** Extended `RoflJobPayload` with `shield_forwarder: Option<ShieldForwarderJob>`, added policy verification (`predictAddress` CREATE2 check, `recovery_addr == unshield_to_origin_addr`, `refund_after >= created_at + 86400`, `max_keeper_tip_usdc <= 5_000_000`), autonomous `USDC.balanceOf(predicted_forwarder)` ingress watcher with `replica_index * 15s` stagger, dwell anchored strictly to `max(target_dwell_unix, shield_block_timestamp + 3600)`, surplus buffer routing into Output `[0]` private `0zk` change UTXO, and exported canonical `crates/neat-rofl/tests/vectors/x25519_seal_v2.json`.
  * **Live Arbitrum One Anvil Fork `--full-pipeline-e2e` PASS:** Dealt `102.50` Native Arbitrum USDC → `deployAndShield` → live Railgun `Shield` (`tree=2`, `value=102144000`, `change_utxo=1893374`, `fwd_usdc=0`) → `+3610s` → PPOI clean → `01x02.zkey` local prove (`witness_ms=557.38 ms`, **`groth16_prove_ms=41.94 ms`**) → live `RailgunSmartWallet.transact()` (`adaptContract=0x0`) → `+240s` jitter → `NeatExitRouter.executeWithAuth` → `MayanForwarder2` (`ForwardedERC20=true`) → `MayanSwift V2` (`OrderCreated=true`, `referrer=0x0`, `router_usdc=0`, `exit_eoa_eth=0`, `zero_pii_log_audit_passed=true`).
  * **Track D (`apps/web/src/v2/{config,keys,crypto,pow.worker,pow,compliance,rofl,ui}.ts`):** Built clean 4-field 1-Click consumer card (`One-Click (v2)` default inside `Private Route`, preserving v1 Self-Hosted ZK, Native Monero, Swap, P2P OTC, and Vault untouched), single-signature deterministic key derivation (`exitEOA !== exitRecoveryEOA !== unshieldToOriginAddr`), rounded Native USDC tranches (`$25..$5,000`, Arbitrum `< $500` / Ethereum `>= $500` or L1 `< 0.5 gwei`), fail-closed pre-ingress Wallet A screening + `Wallet B == Wallet A` block, Oasis Sapphire ROFL pubkey discovery + `NeatJobQueue` polling, Web Worker 20-bit SHA-256 Hashcash PoW (`X-Neat-Pow`), `POST /v1/jobs` HTTP 200/201 gate before Phantom SOL prompt, close-tab confirmation card, 1-click Compliance & Tax Proof export, and collapsible Enclave Attestation / Self-Sweep Recovery drawer. Updated CSP (`apps/web/scripts/headers.mjs`) with Oasis Sapphire RPC origins (`https://sapphire.oasis.io`, `https://testnet.sapphire.oasis.io`) with zero `innerHTML`, zero `unsafe-inline`, zero `eval`, and `0` `.zkey` files in `dist/`.
  * **Verification:** `cargo clippy --workspace --all-targets -- -D warnings` → **0 warnings**; `cargo test --workspace --release` → **100% PASS** (`neat-rofl` 7/7, `neat-coprover` 8/8); `apps/web`: `npm run typecheck` (0 errors), `npm test` (**91/91 passed**, 1 skipped, incl. 9/9 `v2-one-click.test.ts` verifying byte-for-byte Solidity `exit_intent_v2.json` & Rust `x25519_seal_v2.json` vectors), `npm run build` (0 errors, `ZKEY_COUNT=0`).
* **Live Arbitrum One Track B Contracts Locked & Verified + Reproducible `linux/amd64` ROFL Docker Image Smoke-Verified (2026-12-21):**
  * **Deployed Live Arbitrum One `ShieldForwarderFactory`:** `0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF` (deploy tx `0x6313b4ab2df5fde11b6f18b030cc2ce17d7bb64383532ab2cd2ba6253755bd52`, `1,233,433` gas = `0.00002471 ETH`, `USDC() = 0xaf88d065e77c8cC2239327C5EDb3A432268e5831`, `RAILGUN_PROXY() = 0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`, `FORWARDER_INIT_CODE_HASH() = 0xb4ef3687274eac120ae8c3f722e91c235d3ec291500f84cff8b1b316ab6a48aa`, live `predictAddress(...)` verified).
  * **Public Sourcify `exact_match` Verifications (Arbitrum One `42161`):**
    * `ShieldForwarderFactory`: `https://repo.sourcify.dev/42161/0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF`
    * `NeatExitRouter`: `https://repo.sourcify.dev/42161/0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4`
  * **Locked Defaults:** Wired both live Arbitrum addresses as defaults in `apps/web/src/v2/config.ts`, `crates/neat-rofl/src/router.rs`, and `docs/NEAT_V2_ARCHITECTURE.md` (fee addresses `2uXh3Urq...Zkxg` / `0xc75184...3E23` untouched).
  * **Reproducible ROFL Container (`deploy/rofl/Dockerfile`, `.dockerignore`):** Pinned real verified multi-arch base digests (`rust:slim-bookworm@sha256:47145dcd...` + `debian:bookworm-slim@sha256:8fc23199...`), fixed workspace `--locked` copy + `prover/snarkjs/01x02.wasm.br` IPFS path + zero-RUN deterministic Stage 2 (`COPY --chmod`), and smoke-built `neat-rofl:smoke` (`linux/amd64`, non-root `10001:10001`, **`36.6 MB`** total). All 3 SHA-256 checks (`01x02.zkey`, `01x02.wasm`, `01x02.vkey.json`) passed and `--read-only --local-dev-mock` booted cleanly returning HTTP 200 `/health` + zero-PII JSON boot log.
  * **Verification:** `cargo test -p neat-rofl --release` (7/7), `cargo clippy -p neat-rofl --all-targets -- -D warnings` (0 warnings), `apps/web` `npm run typecheck && npm test && npm run build` (91/91 passed, 0 errors).
* **Pre-Mainnet Hardening Pass Complete (`docs/SECURITY_HARDENING_REPORT.md`, 2026-12-21):**
  * **Layer 1 — Lean 4 (`formal/NeatV2/`, Lean `4.37.1`):** Proved all **12/12 core Neat v2 theorems** (`Conservation`, `MayanMath`, `RailgunSolvency`, `StateMachine` inductive traces for fail-closed PPOI & dwell/isolation/replay), **0 `sorry`**, **0 warnings** (`lake build -KwarningAsError=true`), standard axioms only (`ppoi_flagged_never_exits_to_router` & `dwell_floor_and_key_isolation` use 0 axioms).
  * **Layer 2 — Compiled Bytecode Invariants & Fuzzing (0 contract bugs found; live deployed contracts untouched):**
    * `contracts/evm` (`NeatV2Invariant.t.sol` + existing suites): **17/17 PASS** (`3` stateful invariants × `256` runs × depth `32` = `8,192` calls/invariant, 0 reverts/discards; `1,000`-run fuzz; live Arb/Eth forks).
    * `contracts/sapphire` (`NeatJobQueueInvariant.t.sol` + unit): **7/7 PASS** (`2` stateful invariants × `256` runs × depth `32` = `8,192` calls/invariant, 0 reverts/discards).
  * **Layer 3 — Adversarial Enclave, Container & Web Security Audit:**
    * Tightened `crates/neat-rofl/src/queue.rs` `POST /v1/jobs` envelope validation (`version == 1` & `61 <= len <= 4096`) to fail-fast on truncated X25519 pubkeys (`400 Bad Request`).
    * Added `crates/neat-rofl/tests/hardening_audit.rs` (**3/3 PASS** — full boundary matrix, HTTP 400/403/429 abuse + GCM tag tamper, zero-PII canary audit across logs + HTTP responses, Dockerfile/compose security audit) and `apps/web` hardening assertions (92/92 Vitest PASS, 0 `unsafe-inline`/`unsafe-eval`/`.zkey`).
    * `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings) & `cargo test --workspace --release` (100% PASS).
* **Live Ethereum Mainnet Track B Contracts Deployed & Sourcify `exact_match` (2026-12-22):**
  * `ShieldForwarderFactory` (Ethereum Mainnet `1`): `0x9a233b1b15f0457D05838d232aD84208874175B1` (tx `0x8f1c7e937b38d3e420691a3b32545f383d04a65d7a2d56b6fb626711e9d4a81b`, `FORWARDER_INIT_CODE_HASH = 0xd615f561e946d2f00d4310682341ec6edcaf27ff196cb89e7451924ffd6b366f`, Sourcify `exact_match`).
  * `NeatExitRouter` (Ethereum Mainnet `1`): `0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e` (tx `0x4abc797d9553fcc83b0f608acc353b788baa1c19495cd005aaeb159a67d8ca7b`, `USDC = 0xA0b8…6eB48`, `MAYAN_FORWARDER = 0x337685…c3E2`, `MAYAN_SWIFT = 0x40fFE8…960`, `SOL_USD_FEED = 0x4ffC43…1507`, `SEQUENCER_UPTIME_FEED = 0x0`, Sourcify `exact_match`).
  * Locked into `apps/web/src/v2/config.ts`, `crates/neat-rofl/src/router.rs`, and `docs/NEAT_V2_ARCHITECTURE.md` alongside Arbitrum One defaults.
* **Oasis Sapphire Mainnet `NeatJobQueue` (`rofl.IsAuthorizedOrigin`) + Multi-Replica ROFL v2.0.1 Polish (2026-12-23):**
  * Fixed `contracts/sapphire/SapphireSubcall.sol` to call official Oasis `"rofl.IsAuthorizedOrigin"` verifying CBOR `true` (`0xf5`), passed `7/7` Foundry tests (`256` invariant runs), and redeployed `NeatJobQueue.sol` on Sapphire Mainnet (`23294`): **`0xE8A77316165251182496743994B546C077d91426`** (`ROFL_APP_ID = rofl1qqenzjxgsuwdvmscjrjk7rl0mwnkhg4wlunnrt0z`, tx `0xe10571…6f4b`, Sourcify `exact_match`).
  * Fixed `crates/neat-rofl` encrypted Sapphire `{"unknown": ...}` CBOR handling (`appd.rs`) and `AlreadyNullifiedByPeerReplica` non-zero `exitEOA` backup-exit deferral (`daemon.rs`), plus strict `< $500` Arbitrum / `>= $500` Ethereum L1 auto-routing with dynamic `~2.5x` L1 gas tip cap (`[$0.35, $1.50]`) in `apps/web/src/v2/config.ts`.
  * Reclaimed `2,880 ROSE` from unaccepted `replica-1` (`tx 28764d…4f3`).
* **Immutable Day-1 Production Launch — Multi-RPC `v2.0.2` & Permanent ROFL Admin Burn (2026-12-23):**
  * Hardened `crates/neat-rofl` (`evm_tx.rs`, `daemon.rs`) and `deploy/rofl/compose.yaml` with automatic multi-RPC failover + timeouts across Oasis Sapphire (`sapphire.oasis.io`, `1rpc.io/oasis/sapphire`), Arbitrum One (`arb1`, `publicnode`, `drpc`, `1rpc`), Ethereum L1 (`publicnode`, `drpc`, `1rpc`, `llamarpc`), and Ethereum Private RPC (`flashbots`, `mevblocker`, `publicnode`) — `20/20` tests PASS, `0` clippy warnings.
  * Built & pushed `ghcr.io/legend-2134/neat-rofl:v2.0.2@sha256:b04f8253a6e8f9c021da831669ac93524121834aa447fcf1c4bfa74fbe78543a`, verified `oasis rofl build --deployment mainnet --verify`, and rolled out in-place to `replica-0` (`0000000000000168`, `https://p8080.m360.opf-mainnet-rofl-55.rofl.app`) and `replica-2` (`0000000000000169`, `https://p8080.m361.opf-mainnet-rofl-55.rofl.app`).
  * Permanently burned ROFL app admin on `rofl1qqenzjxgsuwdvmscjrjk7rl0mwnkhg4wlunnrt0z` to `0x0000000000000000000000000000000000000000` (`oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek`) at Oasis Sapphire Mainnet **Round `17210154`**, tx `2750f3b500b39c0aa0d933b2c94253affa0f8c8b441ae5f0d7966e68f63d21ef` (machine rent admin preserved on `neat_mainnet_deployer`).
  * Verified live Sapphire closure (`JobSubmitted` Round `17209938` → `JobFinalized(..., 2)` Round `17209946`, `getJobStatus == 2 (COMPLETED)`, `pendingCount() == 0`, 0 PII leaks) and swept test SOL (`0.392655 SOL` + `0.187990547 SOL`) back to `2uXh3Urq…Zkxg`.
* **Neat `v2.3.1` Uncapped 1-to-100 Randomized Multi-Wallet Launch, Live `1 → 3` Mainnet Verification & Permanent Admin Burn (2026-12-23):**
  * **1-to-100 Chained Splits + 18/18 Lean 4 Proofs:** Removed artificial deposit cap (`$25`–`$1M+`), shipped deposit-address-first calibrated `FLEX_INPUT` quoting (`~0.04%` USDC / `~0.34%` SOL Leg 1 spread, 60-min one-time address + multi-wallet Wallet Connect), added compact 44-byte/leg seeded 1-to-100 randomized multi-wallet splits (`formal/NeatV2/NeatV2/MultiSplit.lean`: 18/18 Lean 4 theorems verified with 0 sorry / 0 warnings), high-fanout Arbitrum routing guardrail (`>= 20` wallets), Sapphire 16 KiB gas headroom (`claimAndComplete = 12M`, dynamic `submitJob <= 13.5M` under Sapphire's `15M` block cap), `+60s` peer-nullified backup exit delay, and zero-404 production `defaultOtcBoard()` fix.
  * **16 KiB Oasis Sapphire Mainnet `NeatJobQueue` (`23294`):** **`0x4Ab0301473E1eCa85bbD138414B17d1F974ABCCE`** (`MAX_PAYLOAD_BYTES = 16384`, `ROFL_APP_ID = rofl1qqyhjakmn89puycxd394zrz8u9l3ekp7a5ctlg62`, Sourcify `exact_match` `matchId: 63274585`).
  * **Live `$25` `1 → 3` Multi-Wallet Arbitrum Smoke Test (`https://neat-web-gules.vercel.app`, 100% PASS):**
    * Headless Playwright Bulk Paste (`DEST_1`, `DEST_2`, `DEST_3`) + randomized % split: **0 console errors, 0 HTTP 4xx/5xx, 0 CSP/CORS violations**, Compliance Receipt downloaded, Playwright closed immediately.
    * 1 single Solana deposit (`0.434372603 SOL` → `J2AE6Ahh…ZBJn1`, tx `5rJFe33H…YzdF`) → 1Click `25.776270 USDC` → `deployAndShield` (`0x450f9d4a…316a`, `from == 0x28361777…0cea`, `25.612080 USDC` shielded net, `ShieldForwarder` residual `0`).
    * 3 staggered sequential Railgun `transact` + `NeatExitRouter.executeWithAuth` pairs from `0xf020af22…f54f` (nonces `0..5`, exact `25.000000 USDC` sum across 3 isolated `exitEOA`s, all residuals `0`, `NeatExitRouter` residual `0`, zero replica nonce races across `replica-0` & `replica-2`):
      * Leg 1 (`DEST_1`, `9.836956 USDC`): `0.159610 SOL` (`20:54:20Z`, tx `376Pfugd…8HnF`)
      * Leg 2 (`DEST_2`, `6.521739 USDC`): `0.105933 SOL` (`21:12:40Z`, tx `3zNdQMva…x9La`)
      * Leg 3 (`DEST_3`, `8.641305 USDC`): `0.141067 SOL` (`21:34:30Z`, tx `pD97k6Zd…Z5Z`)
    * Sapphire closure: `getJobStatus(0x75dcd01e…4649ce) == 2 (COMPLETED)` & `pendingCount() == 0` (finalized strictly after Leg 3 at `21:34:56Z`); programmatic Zero-PII audit `PII_LEAKS = 0` on both `replica-0` & `replica-2`.
    * Swept `0.472212 SOL` back to `2uXh3Urq…Zkxg` across all 4 test wallets (`final_bal = 0`).
  * **Permanent ROFL App Admin Burn (`v2.3.1`):** Burned `rofl1qqyhjakmn89puycxd394zrz8u9l3ekp7a5ctlg62` (`ghcr.io/legend-2134/neat-rofl:v2.3.1@sha256:000d3d506e4229b4f1f856548cbd883104ab99caa59bc51c7153cff9653007e6`, attested X25519 pubkey `0x75ea9bc7…556d06`) to `0x0000000000000000000000000000000000000000` (`oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek`) at Oasis Sapphire Mainnet **Round `17220788`**, tx **`dbfabd19940ac201c6e50e8a25ed3df605f8af12d1d3f137c1d2aaceb44d2323`**. Both `replica-0` (`m360`) and `replica-2` (`m361`) verified HTTP 200 `ok` post-burn with rent admin preserved on `neat_mainnet_deployer`.
* **Neat `v2.4.2` True Any-Amount + Auto-Staggered `1 → 1` Splits + Dual-Gate Enclave Solana Screening + Auto Solana Refund + Vercel OFAC Geoblock & Permanent Admin Burn (2026-12-24):**
  * **True Any-Amount + Zero-Dust Proportional Scaling + `1 → 1` Auto-Stagger:** Removed rigid discrete buckets (`>= $10` Arb / `>= $50` Eth, uncapped), proportionally allocated every egress leg from the actual net shielded Railgun note (`0` stranded `0zk` dust), and auto-staggered `1 → 1` sends (`>= $20` Arb / `>= $50` Eth) into 2–3 randomized time-staggered legs.
  * **Enclave-Enforced Dual-Gate Solana Screening & Automatic Solana Origin Refund:** Added `crates/neat-rofl/src/solana_screen.rs` (0-hop + 1-hop on-chain SOL/SPL USDC funder resolution → Official OFAC SDN daily feed + GoPlus Malicious Address Security API + optional external KYT, plus `GET /v1/screen` for Wallet Connect failover). Flagged deposits NEVER enter Railgun on Gate 1 and autonomously bridge 100% of refunded USDC straight back to the sender's actual on-chain Solana wallet via `NeatExitRouter.executeWithAuth` (strictly forbidden from routing to any `Wallet B`; bit-for-bit TS ↔ Rust HKDF origin recovery EOA).
  * **Frontend Hardening & Vercel Edge Geoblock:** Separated plaintext private recovery backup (`neat-PRIVATE-recovery-*.json`) from shareable key-free transfer summary (`neat-compliance-receipt-*.json`), added strict OFAC-jurisdiction Vercel Edge geoblock (`apps/web/api/blocked.js` HTTP 451 + `vercel.json` `has`-header rewrites for `CU|IR|KP|SY|RU|BY` and `UA` `43|40|14|09`).
  * **Verification:** **22/22 Lean 4 theorems verified** (`./formal/NeatV2/check.sh`, `0 sorry`, `0 warnings`, standard axioms only), Rust `clippy` 0 warnings + `25/25` unit + `3/3` hardening PASS, Web `typecheck` 0 errors + `101/101` Vitest PASS + `ZKEY_COUNT=0`.
  * **16 KiB Sapphire Mainnet `NeatJobQueue` (`23294`):** **`0x0571Bb4F988412E3d574df5f98E171a155ef84dd`** (`ROFL_APP_ID = rofl1qzevs8rx9syapufr4zuc88c24xsxx6ltfu4fe840`, Sourcify `exact_match` `matchId: 63435914`).
  * **Live Odd-Amount `0.4137 SOL` (`~$24.70`) `1 → 1` Auto-Staggered Mainnet Smoke Test (100% PASS):**
    * Unlinked EVM submitters funded via NEAR Intents (`0x2cff…2680` → Ingress `0x4886…228c`) vs Relay.link (`0xf70d…dbef` / `0xa67d…3fbb` → Egress `0x98ca…460c`).
    * Leg 1 (`hiARwFe2…WSjcu`, `0.4137 SOL` → `$24.586370` USDC delivered, `+0.94%` vs quote) → `deployAndShield` (`0xd619af1f…da1e`, `$24.425155` net shielded, `ShieldForwarder` residual `0`).
    * 3 auto-staggered exits from `0x98ca…460c` (nonces `0..5`, `ExitRouter` residual `0`) landing in `Ht24LRtS…7zFWW`: `+0.136056 SOL` (`08:12:55Z`, `3VEsyiMr…rgji9U`), `+0.152020 SOL` (`08:27:10Z`, `ZXAU39Df…59x4V`), `+0.100536 SOL` (`08:44:10Z`, `4pHdkNzX…heybNh`) = `0.388612 SOL` total; Sapphire `getJobStatus == 2 (COMPLETED)`; zero-PII audit `0` hits across 4,063 log lines; `0.532903 SOL` swept back to `2uXh3Urq…Zkxg`.
  * **Permanent ROFL App Admin Burn (`v2.4.2`):** Burned `rofl1qzevs8rx9syapufr4zuc88c24xsxx6ltfu4fe840` (`ghcr.io/legend-2134/neat-rofl:v2.4.2@sha256:7d1f810eb79233ca39b9ad2f603be1e707b06df4eaaef132741290f7113a2d15`, attested X25519 pubkey `0x4bb0f7b7…483f`) to `0x0000000000000000000000000000000000000000` (`oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek`) at Oasis Sapphire Mainnet **Round `17234979`**, tx **`783b513a5a45b69ae69361d7ddb6a9fcf752e5a5515c890880fbf6caa6dbd2f4`**. Both `replica-0` (`m360`) and `replica-2` (`m361`) verified HTTP 200 `ok` post-burn + live OFAC SDN (`42RL…yoHi`) & Slope Hack (`Htp9…4wxV`) blocking on `/v1/screen`.
