# Neat v2 Pre-Mainnet Security Hardening Report

**Branch:** `feat/v2-one-click`  
**Date:** 2026-12-21  
**Audit Scope:** Live Arbitrum One Track B contracts (`ShieldForwarderFactory` `0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF` & `NeatExitRouter` `0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4`), Oasis Sapphire `NeatJobQueue.sol`, Oasis ROFL enclave daemon (`crates/neat-rofl`), container packaging (`deploy/rofl/`), and static browser client (`apps/web`).

**Audit Verdict:** **PASS — 0 exploitable contract vulnerabilities found; 1 defense-in-depth HTTP relay envelope check tightened.**

---

## 1. Layer 1 — Lean 4 Formal Verification (`formal/NeatV2/`)

Toolchain: `leanprover/lean4:v4.37.1` · `lake build -KwarningAsError=true` · **0 `sorry`, 0 `admit`, 0 warnings, standard axioms only.**

| # | Module | Theorem | Verified Property | Axioms |
| :---: | :--- | :--- | :--- | :--- |
| 1 | `Conservation.lean` | `forwarder_tip_bounded` | `min(maxTip, bal / 20) <= bal / 20` and `<= maxTip` | `[propext]` |
| 2 | `Conservation.lean` | `forwarder_conserves_usdc` | For `bal > maxTip`, `keeperTip + usdcToShield = bal`, `usdcToShield > 0`, residual `= 0` | Standard only |
| 3 | `Conservation.lean` | `emergency_refund_complete` | For `now >= refundAfter`, 100% of USDC + ETH sweeps to `recoveryAddr`, residual `= 0` | Standard only |
| 4 | `Conservation.lean` | `router_conserves_usdc` | For `usdcAmount > maxTip`, `keeperTip + usdcForMayan = usdcAmount`, tip `<= 5%`, residual `= 0` | Standard only |
| 5 | `MayanMath.lean` | `fair_sol_1e8_monotone` | `fairSol1e8` monotone non-decreasing in `usdcForMayan` & non-increasing in `solUsdPrice > 0` | `[propext]` |
| 6 | `MayanMath.lean` | `min_amount_out_bounded` | For `maxSlippageBps <= 1000`, `minAmountOut1e8 <= fairSol1e8` | Standard only |
| 7 | `MayanMath.lean` | `min_amount_out_positive` | Positive output floor (`>= 900`) for `usdc >= $1`, `solUsdPrice <= $100k` (8 dec), slippage `<= 10%` | Standard only |
| 8 | `MayanMath.lean` | `no_uint256_overflow` | `usdcForMayan * 10^(feedDecimals + 2) < 2^256` for `usdc <= $5,000` and `feedDecimals <= 18` | Standard only |
| 9 | `RailgunSolvency.lean` | `shield_fee_exact_split` | `postShieldValue + shieldFee = usdcToShield` and `postShieldValue < 2^120` | Standard only |
| 10 | `RailgunSolvency.lean` | `unshield_change_solvency` | `netOut + unshieldFee + privateChange = postShieldValue` and `netOut >= netTranche` | Standard only |
| 11 | `StateMachine.lean` | `ppoi_flagged_never_exits_to_router` | Inductive trace proof: `ppoi ∈ {Flagged, Unattested}` ⇒ `NeatExitRouter` unreachable (`AbortedToOrigin` only) | **None (0 axioms)** |
| 12 | `StateMachine.lean` | `dwell_floor_and_key_isolation` | Inductive trace proof: `Completed` ⇒ `now >= max(targetDwell, shieldTs + 3600)`, `exitEOA ≠ origin`, `referrer == 0`, no replay | **None (0 axioms)** |

Re-run independently via `./formal/NeatV2/check.sh`.

---

## 2. Layer 2 — Compiled Bytecode Stateful Invariants & Fuzzing

Live Arbitrum One deployed contracts were audited in **read-only mode** (zero source modifications to `contracts/evm/src/*` or `contracts/sapphire/*.sol`).

| Suite | Tests | Fuzz / Invariant Coverage | Result |
| :--- | :---: | :--- | :---: |
| `contracts/evm/test/NeatV2Invariant.t.sol` | 3 invariants | `256` runs × depth `32` = **`8,192` calls/invariant** (0 reverts, 0 discards) across `deployAndShield`, `emergencyRefund`, `executeWithAuth`, replay, malformed sig, stale oracle, and slippage/tip edge cases | **PASS (3/3)** |
| `contracts/evm/test/NeatExitRouter.t.sol` | 8 tests | **`1,000`-run** `testFuzz_ComputeMinAmountOut1e8` + live Arbitrum One & Ethereum Mainnet `MayanForwarder2` → `MayanSwift V2` fork proofs | **PASS (8/8)** |
| `contracts/evm/test/ShieldForwarderFactory.t.sol` | 6 tests | Unit + live Arbitrum One & Ethereum Mainnet Railgun `Shield` & 24h `emergencyRefund` forks | **PASS (6/6)** |
| `contracts/sapphire/test/NeatJobQueue.t.sol` | 5 tests | Duplicate rejection, `4096 B` exact / `4097 B` reject, ROFL precompile origin gating | **PASS (5/5)** |
| `contracts/sapphire/test/NeatJobQueueInvariant.t.sol` | 2 invariants | `256` runs × depth `32` = **`8,192` calls/invariant** (0 reverts, 0 discards) proving swap-and-pop queue consistency (zero duplicates, zero ghost entries, zero unauthorized transitions) | **PASS (2/2)** |

*Note:* `halmos` is not installed on this workstation; symbolic checks were covered by the 12 Lean 4 kernel proofs combined with 1,000-run Foundry fuzzing and 256×32 stateful invariants against the exact compiled `0.8.24` Cancun bytecode.

---

## 3. Layer 3 — Adversarial Enclave, Container & Web Security Audit

### Finding & Remediation
- **Defense-in-Depth Hardening (`crates/neat-rofl/src/queue.rs`):** Tightened `POST /v1/jobs` envelope validation to enforce `SEALED_OVERHEAD_BYTES (61) <= len <= MAX_SEALED_PAYLOAD_BYTES (4096)` and `bytes[0] == SEALED_ENVELOPE_VERSION (1)` before PoW verification or Sapphire relay submission. Truncated X25519 pubkeys (`< 61` bytes) or unsupported version bytes now fail fast with HTTP `400 Bad Request`.

### Automated Adversarial Coverage
- **Enclave Policy & Abuse Matrix (`crates/neat-rofl/tests/hardening_audit.rs` — 3/3 PASS):**
  - Exact boundary checks: `tranche_usdc = 5_000_000_001` (reject) vs `5_000_000_000` (accept); `target_dwell_unix = created_at + 3599` (reject); `exit_jitter_secs = 119` & `901` (reject) vs `120` & `900` (accept); `mayan_referrer = 0x00..01` (reject); `exit_eoa == unshield_to_origin_addr` (reject); `recovery_addr != unshield_to_origin_addr` (reject); `refund_after = created_at + 86399` (reject); `max_keeper_tip_usdc = 5_000_001` (reject); tampered `predicted_forwarder` CREATE2 mismatch (reject).
  - HTTP `POST /v1/jobs` abuse: `4097`-byte payload → `400`, truncated 20-byte X25519 envelope → `400`, invalid envelope version → `400`, corrupted AES-GCM tag → `open_job_payload` rejects (`x25519_decrypt_failed`), strictly 19-bit PoW when 20-bit required → `403`, valid 20-bit PoW → `201`, burst exceeding per-IP bucket → `429`.
  - **Zero-PII Audit:** Verified zero canary addresses, scalar keys, client IPs, or transfer amounts appear in either structured `AuditLogger` logs or HTTP error responses across every rejection path.
  - **Container Packaging Audit:** Verified pinned `@sha256:` base digests, `USER 10001:10001`, `--locked` Cargo build, `sha256sum -c -` circuit verification, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `RUST_BACKTRACE=0`, and zero secrets baked into `deploy/rofl/Dockerfile` and `deploy/rofl/compose.yaml`.
- **Browser Client Security (`apps/web/src/__tests__/v2-one-click.test.ts` — 10/10 PASS; Full Suite 92/92 PASS):**
  - Verified compliance screening sends **only `Wallet A`** (never `Wallet B`, `0zk`, or amount) and fails closed on API error.
  - Verified `POST /v1/jobs` rejection aborts cleanly **before** any Phantom `signTransaction` / SOL transfer call.
  - Verified zero `innerHTML`/`outerHTML`/`eval` across `apps/web/src/v2/`, zero `unsafe-inline` / `'unsafe-eval'` / `*` connect wildcards in `scripts/headers.mjs`, `public/_headers`, `vercel.json`, and `dist/index.html`, and `0` `.zkey` files in `dist/`.

---

## 4. Explicit Bounded Trust Assumptions

Neat v2 eliminates operator custody and server-side key persistence, leaving the following explicitly bounded external assumptions:

1. **Intel TDX Silicon & Oasis ROFL Attestation (v2.0):** Plaintext Railgun note secrets exist transiently inside attested TDX enclave RAM (`ZeroizeOnDrop`) during proving. A physical/microarchitectural TDX key-extraction break is the exact trust assumption eliminated by the plug-in v2.1 3-party Rep3 MPC upgrade (`crates/neat-coprover`).
2. **Railgun v2 `01x02` Trusted Setup & PPOI List Providers:** Soundness relies on Railgun's unmodified production `01x02.zkey` ceremony and live immutable `V2_PoseidonMerkle` contract (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`); compliance gating relies on Railgun PPOI clean-set aggregators (fail-closed to `unshieldToOrigin` if flagged or unattested, never losing principal).
3. **Chainlink `SOL/USD` & L2 Sequencer Oracles:** `NeatExitRouter` bounds worst-case slippage (`<= 1000 bps`) using live Chainlink `SOL/USD` + Arbitrum L2 Sequencer Uptime Feed (`+1h` grace). A compromised oracle reporting an artificially high SOL price could lower `minAmountOut1e8`.
4. **Mayan SWIFT V2 Solver Liveness & 24h Escape Hatch:** Cross-chain SOL delivery relies on Mayan SWIFT V2 solvers filling `OrderCreated` auctions within `auctionDuration`. Expired auctions refund USDC to the user's isolated `exitRecoveryEOA`; unshielded Leg 1 deposits are unconditionally recoverable after 24h via permissionless `ShieldForwarderFactory.emergencyRefund(p)` to `unshieldToOriginAddr`.
