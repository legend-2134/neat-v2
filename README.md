# Neat v2 (`v2.3.1`)

**Zero-Custody, Permanently Immutable Private Solana Transfers — 1-to-100 Randomized Multi-Wallet Splits, Formally Verified in Lean 4, Proven Inside Burned-Admin Intel TDX Enclaves.**

- **Live App:** [`https://neat-web-gules.vercel.app`](https://neat-web-gules.vercel.app)
- **Zero Custody · Zero TVL at Rest · Zero Admin Keys:** Send native `SOL` or Solana `USDC` to a one-time deposit address (or via Wallet Connect) → settle into Native USDC on **Arbitrum One** or **Ethereum Mainnet** → dwell inside unmodified **Railgun v2 (`V2_PoseidonMerkle`)** with mandatory **PPOI** clean-set enforcement → sequentially unshield via **Mode B Stealth Exit** (`adaptContract = 0x0`, `Mayan referrer = 0x0`) into **1 to 100 fresh Solana wallets** with randomized percentage splits and staggered multi-hour exit delays. You can close your browser tab immediately after depositing.

---

## 1. Live Immutable Mainnet Deployments (Verify On-Chain)

Every contract is ownerless, immutable, holds zero TVL at rest, and is publicly verified with **`exact_match`** on Sourcify.

| Chain | Contract | Live Address | Public Verification |
| :--- | :--- | :--- | :--- |
| **Arbitrum One (`42161`)** | `ShieldForwarderFactory` | `0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF` | [Sourcify `exact_match`](https://repo.sourcify.dev/42161/0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF) |
| **Arbitrum One (`42161`)** | `NeatExitRouter` | `0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4` | [Sourcify `exact_match`](https://repo.sourcify.dev/42161/0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4) |
| **Ethereum Mainnet (`1`)** | `ShieldForwarderFactory` | `0x9a233b1b15f0457D05838d232aD84208874175B1` | [Sourcify `exact_match`](https://repo.sourcify.dev/1/0x9a233b1b15f0457D05838d232aD84208874175B1) |
| **Ethereum Mainnet (`1`)** | `NeatExitRouter` | `0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e` | [Sourcify `exact_match`](https://repo.sourcify.dev/1/0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e) |
| **Oasis Sapphire (`23294`)** | `NeatJobQueue` (`16 KiB`) | `0x4Ab0301473E1eCa85bbD138414B17d1F974ABCCE` | [Sourcify `exact_match`](https://repo.sourcify.dev/23294/0x4Ab0301473E1eCa85bbD138414B17d1F974ABCCE) |

### Permanently Immutable Intel TDX Enclave (Oasis Sapphire ROFL)

| Field | Verified Value |
| :--- | :--- |
| **ROFL App ID** | `rofl1qqyhjakmn89puycxd394zrz8u9l3ekp7a5ctlg62` (`bytes21`: `0x00097976db99ca1e13066c4b510c47e17f1cd83eed`) |
| **App Admin (BURNED FOREVER)** | `0x0000000000000000000000000000000000000000` (`oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek`) |
| **Sapphire Admin-Burn Receipt** | **Round `17220788`** · tx `dbfabd19940ac201c6e50e8a25ed3df605f8af12d1d3f137c1d2aaceb44d2323` |
| **Pinned OCI Digest (`linux/amd64`)** | `ghcr.io/legend-2134/neat-rofl:v2.3.1@sha256:000d3d506e4229b4f1f856548cbd883104ab99caa59bc51c7153cff9653007e6` |
| **Pinned Enclave Identities** | `YMeN4ygkgg8vX0j/AkYRCGluXzSF/K2ZRQqY+wnBa8gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==` · `QD5FMbKtzTRe+P+UTaLSiI7E1XKuuGiqpbR5/kwpIKgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==` |
| **Attested X25519 Pubkey** | `0x75ea9bc7bad48d62bf40c2e005bd7d932d41eaa93afafe233665979564556d06` |
| **Active-Active TDX Replicas** | `https://p8080.m360.opf-mainnet-rofl-55.rofl.app` (`replica-0`) · `https://p8080.m361.opf-mainnet-rofl-55.rofl.app` (`replica-2`) |
| **Split KMS Submitters** | Ingress `0x28361777db64708618f6a0be50ef65b496b00cea` · Egress `0xf020af224b3f955e86a532d5f0c2f47817fbf54f` · Sapphire `0xad8d35d5c324ab4385a030ebd48f736ad15950a2` |

> Because the ROFL app admin key is permanently burned to `0x0000…0000`, **nobody — including the authors — can modify enclave code, weaken PPOI compliance gates, exfiltrate RAM, or alter KMS key derivation.**

---

## 2. Verify the Live Enclave in 60 Seconds

You do not need to trust our binaries or claims. Reproduce the exact TDX enclave measurements locally and verify them against Oasis Sapphire Mainnet:

```bash
# 1. Verify the pinned GHCR image matches the live burned-admin TDX enclaves on Oasis Sapphire Mainnet
cd deploy/rofl
cp rofl.yaml.template rofl.yaml
oasis rofl build --deployment mainnet-v21 --verify

# 2. Inspect the burned app admin (oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek) and live attested metadata
oasis rofl show --deployment mainnet-v21

# 3. Verify live active-active enclave health endpoints match on-chain attested keys
curl -s https://p8080.m360.opf-mainnet-rofl-55.rofl.app/health | jq .
curl -s https://p8080.m361.opf-mainnet-rofl-55.rofl.app/health | jq .
```

---

## 3. Architecture & 1-to-100 Randomized Multi-Wallet Splits

1. **Deposit-Address-First UX (0 TVL, No Wallet Popup Required):**
   - Users send native `SOL` or Solana SPL `USDC` to a single one-time deposit address (60-minute calibrated `FLEX_INPUT` quote via NEAR Intents 1Click, or optional Wallet Connect across Phantom, Solflare, Backpack, Coinbase, Trust, OKX, Brave, Exodus, Glow, Bitget, Coin98).
   - Native USDC lands directly in a deterministic counterfactual `CREATE2` **`ShieldForwarder`**, which `neat-rofl` deploys and sweeps atomically into unmodified **Railgun v2 (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`)** using the dedicated **ingress submitter EOA** (`0x2836…0cea`).
2. **Dual-Chain Auto-Routing & High-Fanout Guardrail:**
   - `< $500` routes strictly to **Arbitrum One** (`$0.10`/side keeper tip, matching Arbitrum's organic crowd); `>= $500` (uncapped: `$500` to `$1M+`) routes to **Ethereum Mainnet** with dynamic `~2.5×` gas tips capped at `$1.50`/side.
   - Splits with **`>= 20` destination wallets** automatically route to **Arbitrum One** unless total transfer `>= $50,000` and live L1 gas `<= 0.5 gwei`.
3. **1-to-100 Chained Randomized Splits (`< 8.5 KiB` Compact Seeded Payload):**
   - Users paste or add **1 to 100** distinct destination Solana wallets with CSPRNG randomized percentages (or equal splits).
   - Legs `1..N-1` are packed into a compact **44-byte/leg seeded format** (total sealed AES-256-GCM payload for 100 wallets is `< 8.5 KiB`, strictly within `NeatJobQueue.MAX_PAYLOAD_BYTES = 16,384`).
   - After mandatory `>= 1h` PPOI clean-set verification, the enclave chains Railgun's unmodified `01x02` Groth16 circuit (`~2s` inside TDX RAM): each leg unshields its exact randomized USDC tranche to a fresh isolated per-leg `exitEOA` while rolling remaining private balance into the next private change commitment (`commitment_out_0`).
   - Each leg executes on a strictly monotone staggered schedule with independent `2–15 min` post-unshield stealth jitter before **`NeatExitRouter.executeWithAuth`** (gasless EIP-3009 + EIP-712 `ExitIntent`, `Mayan referrer = 0x0`) via the unlinked **egress submitter EOA** (`0xf020…f54f`).
   - `NeatJobQueue.claimAndComplete` is authenticated by Oasis Sapphire's `"rofl.IsAuthorizedOrigin"` precompile and only finalizes after the **final** leg's `exitEOA` reaches `0` USDC.
4. **Hard-Coded Dual-Gate Compliance & Emergency Self-Recovery:**
   - Flagged Railgun deposits fail closed inside the enclave and can only unwind via `unshieldToOrigin` (never reaching `NeatExitRouter` or destination wallets).
   - Users can download a self-contained **Recovery & Compliance Receipt (`.json`)** client-side and reclaim funds on-chain after 24h without Neat.

---

## 4. Formal Verification & Test Suites

Run every verification gate locally:

```bash
# Lean 4 Formal Verification — 18/18 Neat v2 theorems (0 sorry, 0 warnings, standard axioms only)
./formal/NeatV2/check.sh

# Foundry Smart Contract Unit, Fuzz & Stateful Invariant Suites
(cd contracts/evm && forge test -vv)       # 17/17 PASS (3 stateful invariants × 256 runs × depth 32 + live Arb/Eth forks)
(cd contracts/sapphire && forge test -vv)  # 7/7 PASS (2 stateful invariants × 256 runs × depth 32 + 16 KiB gas benchmarks)

# Rust Intel TDX Enclave + Rep3 Co-Prover Suites
cargo clippy -p neat-rofl --no-deps --all-targets -- -D warnings
cargo test -p neat-rofl --release          # 21/21 unit + 3/3 adversarial hardening tests (incl. 100-wallet ecrecover & chained 3-leg Groth16)

# Web Frontend Typecheck, Cross-Language Crypto Vector Tests & Strict CSP Build (ZKEY_COUNT=0)
(cd apps/web && npm run typecheck && npm test && npm run build)
```

### Lean 4 Theorems Proven (`formal/NeatV2/`, 18/18 Verified)
- **Conservation & Accounting (`Conservation.lean`, `MayanMath.lean`, `RailgunSolvency.lean`):** Exact USDC conservation across `ShieldForwarder` and `NeatExitRouter`, zero residual balance, Mayan `1e8` normalization safety, and exact `0.25%` Railgun shield/unshield fee solvency.
- **State Machine & Compliance (`StateMachine.lean`):** Inductive trace proofs that PPOI-flagged deposits can never reach `NeatExitRouter`, strict `>= 3600s` dwell floor, `exitEOA != origin` key isolation, and replay protection.
- **1-to-100 Chained Splits (`MultiSplit.lean`):** `chained_unshield_solvency`, `split_sum_exact_and_positive`, `staggered_schedule_monotone_and_above_dwell`, `multi_leg_ppoi_fail_closed`, `multi_leg_eoa_and_nonce_isolation`, and `compact_100_wallet_payload_bounded` (`<= 16,384 B`).

---

## 5. Repository Layout

| Path | Description |
| :--- | :--- |
| `formal/NeatV2/` | Lean 4 formal proofs for Neat v2 (`18/18` theorems, `./formal/NeatV2/check.sh`) |
| `contracts/evm/` | Immutable `ShieldForwarderFactory.sol` & `NeatExitRouter.sol` (Arbitrum One & Ethereum Mainnet) |
| `contracts/sapphire/` | Immutable 16 KiB `NeatJobQueue.sol` & `"rofl.IsAuthorizedOrigin"` `SapphireSubcall.sol` |
| `crates/neat-rofl/` | Hardened Rust Intel TDX enclave worker (`wasmi` + `ark-bn254` Groth16, split KMS submitters, multi-RPC failover, zero-PII audit logs) |
| `crates/neat-coprover/` | Verified 3-party Rep3 mTLS co-prover (drop-in MPC upgrade path sharing identical Track B contracts) |
| `deploy/rofl/` | Pinned reproducible `linux/amd64` `Dockerfile`, hardened `compose.yaml`, and `rofl.yaml.template` |
| `apps/web/` | Zero-custody static web app (Vite + TypeScript, strict CSP, zero `.zkey` in bundle) |
| `docs/` | `NEAT_V2_ARCHITECTURE.md` & `SECURITY_HARDENING_REPORT.md` |
| `programs/xmr-ptlc/`, `crates/xmr-*`, `formal/XmrPtlc/` | Neat v1 non-custodial Solana ↔ Monero atomic swap engine (22 Lean 4 theorems, Pinocchio SBPFv3 escrow) |

Full build history, mainnet settlement proofs, and audit logs are recorded in [STATE.md](STATE.md).
