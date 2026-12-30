# Neat (`v2.5.1` Railgun ZK + `v3.5` Post-Quantum Native Monero)

**Zero-Custody, Permanently Immutable Private Solana Routing — True Any-Amount, Auto-Staggered `1 → 1` & `1 → 100` Multi-Wallet Splits, Post-Quantum (`ML-KEM-768 + X25519`) Native Monero Atomic Swaps, Dual-Gate Enclave Screening (Solana OFAC/GoPlus + Railgun PPOI), and 22 Lean 4 Model Proofs.**

- **Live App:** [`https://www.neat.exchange`](https://www.neat.exchange) · **Native XMR Rail:** [`https://www.neat.exchange/#xmr`](https://www.neat.exchange/#xmr) *(OFAC-sanctioned jurisdictions geoblocked at Vercel Edge with HTTP 451)*
- **Review & Scope Boundaries:** See [docs/NEAT_REVIEW.md](docs/NEAT_REVIEW.md) for proof scope, assumptions, and release verification checklists. Lean 4 proofs cover the formalized mathematical models; verify on-chain contracts and live enclave measurements independently using the commands below.
- **Recovery Backup Warning:** **Before closing a one-time deposit session**, save the separate **private backup** (`neat-PRIVATE-recovery-*.json` / PQ recovery key) securely and **never share it** (it contains plaintext recovery keys). Use the separate key-free **transfer summary** (`neat-compliance-receipt-*.json`) for accounting/review.

---

## 1. Live Immutable Mainnet Deployments (Verify On-Chain)

All contracts are ownerless, immutable, and hold zero TVL at rest.

| Chain | Contract | Live Address | Notes |
| :--- | :--- | :--- | :--- |
| **Arbitrum One (`42161`)** | `ShieldForwarderFactory` | `0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF` | [Sourcify `exact_match`](https://repo.sourcify.dev/42161/0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF) |
| **Arbitrum One (`42161`)** | `NeatExitRouter` | `0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4` | [Sourcify `exact_match`](https://repo.sourcify.dev/42161/0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4) |
| **Ethereum Mainnet (`1`)** | `ShieldForwarderFactory` | `0x9a233b1b15f0457D05838d232aD84208874175B1` | [Sourcify `exact_match`](https://repo.sourcify.dev/1/0x9a233b1b15f0457D05838d232aD84208874175B1) |
| **Ethereum Mainnet (`1`)** | `NeatExitRouter` | `0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e` | [Sourcify `exact_match`](https://repo.sourcify.dev/1/0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e) |
| **Oasis Sapphire (`23294`)** | `NeatJobQueue` (`v2.5.1` Silent) | `0xD6325BE49C5229aaF4FC4d949E7c3022d4A42eC3` | Zero emitted events, encrypted ROFL envelopes |
| **Oasis Sapphire (`23294`)** | `NeatXmrJobQueue` (`v3.5` PQ XMR) | `0x88744299A8d166Fb4D0273bEc8c4182C56241fd8` | ROFL-gated `submitJob`, paginated headers, `padGas` |

### Permanently Immutable Intel TDX Enclaves (Oasis Sapphire ROFL `v2.5.1` Railgun)

| Field | Verified Value |
| :--- | :--- |
| **App Admin (BURNED FOREVER)** | `0x0000000000000000000000000000000000000000` (`oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek`) |
| **Active-Active TDX Replicas** | `https://p8080.m369.opf-mainnet-rofl-55.rofl.app` (`replica-0`) · `https://p8080.m370.opf-mainnet-rofl-55.rofl.app` (`replica-1`) |
| **Live Native XMR Enclave (`v3.5`)** | `rofl1qpug7t5fvvac635nmwdwr95x9jhmam5spgt5wnsy` · `https://p8080.m372.opf-mainnet-rofl-55.rofl.app` |

> Verify the current admin, enclave measurements, key management policy, and deployed code independently using the commands below.

---

## 2. Verify the Live Enclave in 60 Seconds

Reproduce the exact TDX enclave measurements locally and verify them against Oasis Sapphire Mainnet:

```bash
# 1. Verify the pinned GHCR image matches the live burned-admin TDX enclaves on Oasis Sapphire Mainnet
cd deploy/rofl
cp rofl.yaml.template rofl.yaml
oasis rofl build --deployment mainnet-v24 --verify

# 2. Inspect the burned app admin (oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek) and live attested metadata
oasis rofl show --deployment mainnet-v24

# 3. Verify live active-active enclave health & Solana screening endpoints
curl -s https://p8080.m360.opf-mainnet-rofl-55.rofl.app/health | jq .
curl -s https://p8080.m361.opf-mainnet-rofl-55.rofl.app/health | jq .
```

---

## 3. Architecture (`v2.4.2`: True Any-Amount, Auto-Stagger & Dual-Gate Enclave Screening)

1. **True Any-Amount & Zero-TVL Deposit-Address UX:**
   - Send **any exact amount** of native `SOL` or Solana SPL `USDC` (`>= $10` Arbitrum One, `>= $50` Ethereum Mainnet; uncapped) to a single one-time deposit address (60-minute quote via NEAR Intents 1Click, or optional Wallet Connect).
   - Native USDC settles into a deterministic counterfactual `CREATE2` **`ShieldForwarder`**. Every egress leg is proportionally allocated from the **actual net shielded Railgun note** (`bps` summing to `10,000`, remainder to final leg → **0 stranded `0zk` dust** across SOL/USD volatility).
2. **Automatic `1 → 1` Staggered Exits & `1 → 100` Multi-Wallet Splits:**
   - Single-recipient sends (`>= $20` Arb / `>= $50` Eth) automatically unshield in **2–3 CSPRNG-randomized, time-staggered legs** so 1-to-1 Railgun shield/unshield amount matching is broken on-chain.
   - Multi-wallet sends support **up to 100 distinct Solana recipients** packed in `< 8.5 KiB` (`compact_legs_b64`, within `NeatJobQueue.MAX_PAYLOAD_BYTES = 16,384`) with independent per-leg `exitEOA`s, `2–15 min` stealth exit jitter, `Mayan referrer = 0x0`, and unlinked ingress (`0x4886…228c`) vs. egress (`0x98ca…460c`) KMS submitters.
3. **Dual-Gate Enclave-Enforced Screening & Automatic Refund to Sender's Solana Wallet:**
   - **Gate 1 (Solana Ingress, inside Intel TDX before shielding):** Resolves the **actual on-chain 0-hop + 1-hop Solana funder(s)** of the deposit address (both SOL and SPL USDC) and screens fail-closed against the **Official U.S. Treasury OFAC SDN Solana list** (daily-synced feed) + **GoPlus Malicious Address Security API** (hacks, drainers, phishing, cybercrime, money laundering, sanctions). Wallet Connect senders are also pre-screened via enclave `GET /v1/screen` before signing.
   - **Gate 2 (EVM Privacy Pool, inside Intel TDX before exit):** Mandatory **Railgun PPOI** (`ppoi.fdi.network`, Chainalysis OFAC Active List) clean-set verification after `>= 1h` dwell.
   - **Automatic Solana Origin Refund (Zero Mixing, Never Routed to `Wallet B`):** If either gate flags a deposit, the enclave refuses privacy routing to `Wallet B`, sweeps USDC via `emergencyRefund` / `unshieldToOrigin` to `originRecoveryEoa`, and **autonomously bridges 100% of it straight back to the sender's actual Solana origin wallet** via `NeatExitRouter.executeWithAuth` (enforced by Lean Theorem 22 & `refund_dest_collides_wallet_b` guard).
4. **Transparent Fee Structure & Automated 50% `$Neat` Buy-and-Burn (Zero Exit Fingerprint):**
   - **Neat Interface Fee (Leg 1 only):** `0.30%` (`30 bps`) collected on Leg 1 bridge quotes — split **`50/50`** (`0.15%` treasury + `0.15%` automated buy & on-chain SPL `Burn` of `$Neat` [`62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX`](https://solscan.io/token/62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX) via public collector [`4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k`](https://solscan.io/account/4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k) and `scripts/neat-buyback-burn/`).
   - **Leg 2 Exit (`Mayan SWIFT V2`):** `0%` Neat fee (`referrer = 0x0`) — zero Neat tag on exit transactions.
   - **Third-Party Protocol & Gas Costs:** Railgun `0.50%` (`0.25%` shield + `0.25%` unshield), Leg 1/Leg 2 bridge spread (`~0.20%–0.30%`), and enclave keeper gas tips (`$0.10/leg` Arbitrum, dynamic `$0.35–$1.50/leg` Ethereum L1).

---

## 4. Formal Verification & Test Suites

```bash
# Lean 4 Formal Verification — 22/22 Neat v2 theorems (0 sorry, 0 warnings, standard axioms only)
./formal/NeatV2/check.sh

# Foundry Smart Contract Unit, Fuzz & Stateful Invariant Suites
(cd contracts/evm && forge test -vv)
(cd contracts/sapphire && forge test -vv)

# Rust Intel TDX Enclave + Rep3 Co-Prover Suites
cargo clippy -p neat-rofl --no-deps --all-targets -- -D warnings
cargo test -p neat-rofl --release          # 25/25 unit + 3/3 adversarial hardening tests

# Web Frontend Typecheck, Vitest (incl. Geoblock & Cross-Language Crypto) & Strict CSP Build (ZKEY_COUNT=0)
(cd apps/web && npm run typecheck && npm test && npm run build)
```

### Lean 4 Model Properties (`formal/NeatV2/`, 22/22 Verified)
- **Conservation & Accounting (`Conservation.lean`, `MayanMath.lean`, `RailgunSolvency.lean`):** Exact USDC conservation across `ShieldForwarder` and `NeatExitRouter`, zero residual balance, Mayan `1e8` normalization safety, and exact `0.25%` Railgun shield/unshield fee solvency.
- **State Machine & Compliance (`StateMachine.lean`):** Inductive trace proofs that PPOI-flagged deposits can never reach `NeatExitRouter`, strict `>= 3600s` dwell floor, `exitEOA != origin` key isolation, and replay protection.
- **1-to-100 Splits, Any-Amount & Solana Screening (`MultiSplit.lean`, `AnyAmount.lean`):** `chained_unshield_solvency`, `split_sum_exact_and_positive`, `staggered_schedule_monotone_and_above_dwell`, `multi_leg_ppoi_fail_closed`, `multi_leg_eoa_and_nonce_isolation`, `compact_100_wallet_payload_bounded`, `proportional_any_amount_zero_dust_conservation`, `auto_stagger_1to1_breaks_amount_match_and_conserves`, `solana_origin_screen_fail_closed_blocks_shield`, and `compliance_refund_returns_to_solana_origin`.

---

## 5. Repository Layout

| Path | Description |
| :--- | :--- |
| `formal/NeatV2/` | Lean 4 formal proofs for Neat v2 (`22/22` theorems, `./formal/NeatV2/check.sh`) |
| `contracts/evm/` | Immutable `ShieldForwarderFactory.sol` & `NeatExitRouter.sol` (Arbitrum One & Ethereum Mainnet) |
| `contracts/sapphire/` | Immutable 16 KiB `NeatJobQueue.sol` & `"rofl.IsAuthorizedOrigin"` `SapphireSubcall.sol` |
| `crates/neat-rofl/` | Hardened Rust Intel TDX enclave worker (Groth16, split KMS submitters, 0/1-hop Solana KYT + auto Solana refund, multi-RPC failover, zero-PII logs) |
| `crates/neat-coprover/` | Verified 3-party Rep3 mTLS co-prover (drop-in MPC upgrade path sharing identical Track B contracts) |
| `deploy/rofl/` | Pinned reproducible `linux/amd64` `Dockerfile`, hardened `compose.yaml`, and `rofl.yaml.template` |
| `apps/web/` | Zero-custody static web app (Vite + TypeScript, strict CSP, Vercel Edge OFAC geoblock, zero `.zkey` in bundle) |
| `docs/` | `NEAT_V2_ARCHITECTURE.md`, `SECURITY_HARDENING_REPORT.md`, and `NEAT_REVIEW.md` |
| `programs/xmr-ptlc/`, `crates/xmr-*`, `formal/XmrPtlc/` | Neat v1 non-custodial Solana ↔ Monero atomic swap engine (22 Lean 4 theorems, Pinocchio SBPFv3 escrow) |

Full build history, mainnet settlement proofs, and audit logs are recorded in [STATE.md](STATE.md).
