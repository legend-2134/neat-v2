# Neat Native Monero (XMR) Bridge & Privacy Rail — Hardened Technical Specification (`v3.0`)

> **Status:** Red-Teamed by Claude Code (`C1–C9`, `H1–H7`, `M1–M4`) — all CRITICAL & HIGH mitigations incorporated prior to build.
> **Hard Constraints:** Zero wrapped tokens (`wXMR` forbidden), zero CEX custody/APIs, zero plaintext XMR/SOL destination visibility to Neat servers, **`0.30%` (`30 bps`)** Neat fee split `50/50` (`15 bps` treasury + `15 bps` automated `$Neat` SPL buy-and-burn collector `37a13609…2da9`), zero modifications to live `v2.5.0` Railgun Track B EVM contracts (`contracts/evm/src/*`).

---

## 1. Dual-Mode Native Monero Architecture

Neat adds a second, completely independent Native Monero rail alongside Railgun `v2.5.0`:

1. **Mode A — Private Bridge to/from Native XMR (`SOL/USDC ⇄ Native XMR`) — Ships First:**
   - **SOL/USDC → Native XMR:** User sends SOL/USDC → NEAR Intents 1Click (`30 bps` `appFees` split 50/50 treasury + `$Neat` burn) delivers `LTC` (or `ETH`/`BTC`) to a single-use enclave swap address → attested TDX enclave executes trustless BasicSwap DEX (`xmr_swap_1` / `evm_xmr_swap_1`, `0%` DEX fee) → sweeps Native XMR straight to either:
     - the user's **Browser WASM Monero Vault** (`4…`/`8…`, keys strictly in browser WASM), **OR**
     - the user's **Hidden Monero Address saved in Settings** (encrypted client-side, never transmitted in plaintext to Neat servers — only X25519-sealed directly to the TDX enclave).
   - **Native XMR → SOL:** User sends Native XMR from their Browser WASM Vault or external wallet to a single-use enclave Monero subaddress → enclave executes BasicSwap atomic swap to `LTC`/`ETH`/`BTC` → NEAR Intents 1Click (`30 bps` `appFees` split 50/50 treasury + `$Neat` burn) delivers SOL to destination `Wallet B`.

2. **Mode B — Full Monero Privacy Route (`SOL → Native XMR → SOL`) — Gated on Anonymity Set:**
   - `SOL/USDC → LTC` (NEAR Intents 1Click, `30 bps` fee) → `LTC ⇄ Native XMR` (BasicSwap) → **Monero Privacy Barrier** → `Native XMR ⇄ {ETH/BTC/LTC}` (BasicSwap) → `SOL (Wallet B)`.
   - **Mandatory Anti-EAE & Anti-Correlation Hardening (Fixing Claude `C3`, `C4`, `H4b`):**
     - **2–3 Randomized Monero Churn Hops** with non-uniform randomized inter-hop delays (breaking the fixed 10-block-then-churn age fingerprint and defeating ring-size-16 EAE attacks from a two-sided adversarial BasicSwap maker).
     - **Quantized Whole-Unit Exit Sizing + Variable Residual Sweep:** Exit bids round to clean steps (`0.05 XMR` / `0.10 XMR` / `0.25 XMR`), sweeping the random sub-step remainder to the user's hidden Settings XMR address / Browser WASM Vault so SOL-in vs SOL-out totals never conserve cleanly.
     - **Epoch-Aligned Dwell + Live Anonymity-Set Gate (`k >= 8`):** Uses Sapphire block timestamps (NOT host wall clock, fixing `H2`) to align exits onto coarse UTC epochs and displays live bucket anonymity set `k` in the UI; Mode B holds exits until bucket `k >= 8` (or explicit user opt-in / deep-dwell cap).

---

## 2. Hidden Monero Address in Settings (Fixing Claude `C6`, `C7`, `M4`)

- Users can save an external Monero address (`4…` primary or `8…` subaddress, strictly validated via Monero Base58 + Keccak-256 4-byte checksum client-side) in **Settings → Private XMR Address**.
- **Anti-Brute-Force & Anti-Substitution Rules:**
  1. **NO 6-digit numeric PIN for persistent encryption** (Claude `C6`: 6-digit PINs are brute-forceable in ~20s on a GPU). Instead, support ONLY two high-entropy modes:
     - **Session-Only RAM Mode (Default):** Held strictly in a non-exported JS closure in RAM; wiped on tab close, zero `localStorage` write.
     - **Encrypted Local Persistence:** AES-256-GCM encrypted in `localStorage` under a 256-bit key derived via **HKDF-SHA256 from a deterministic Solana wallet `signMessage`** (`"Neat v3 Private XMR Settings Key\nOrigin: <origin>\nVersion: 1"`) **OR** a **strong passphrase (`>= 12` chars, PBKDF2-SHA256 `600,000` iterations + random 16B salt + 12B IV)**.
  2. **Zero Plaintext Leakage:** Never sent to Vercel APIs, `/api/xmr-orderbook`, URLs, or console logs; masked by default (`446S…oMB5`) with click-to-reveal; zero `innerHTML`.
  3. **Explicit Pre-Seal Address Confirmation:** Before sealing any job into the X25519 enclave ciphertext, the UI displays the full Monero address + visual 4-char checksum fingerprint for user confirmation (mitigating clipboard/XSS substitution).
  4. **On-Chain Pinned Enclave Pubkey (`C7`):** Enclave X25519 pubkey is published & verified against Oasis Sapphire ROFL app registration — never trusted blindly from JS config alone.

---

## 3. Crash-Safe Per-Job Isolated TDX Enclave (`neat-xmr-rofl`) (Fixing `C1`, `C2`, `C5`, `H1`, `H2`, `M3`)

### 3.1 Single-Swap-Per-Worker Isolation (`C5`)
- Rather than writing an unaudited Rust reimplementation of `libsecp256k1-zkp` DLEAG + SMSG/Nostr, `neat-xmr-rofl` runs **unmodified, pinned-hash BasicSwap (`0.19.7`, `--light` mode: Electrum LTC/BTC + remote Monero RPC + Web3 ETH + Nostr)** on a **`large` ROFL TDX machine** (`8 GiB` RAM, `39 GiB` storage, `2,000 ROSE/mo ≈ $6/mo`), wrapped by a lean Rust supervisor (`crates/neat-xmr-rofl`):
  - **Strict 1-Active-Swap-Per-Worker Queue:** Each worker executes ONE job at a time inside a freshly initialized ephemeral datadir/wallet derived from `job_swap_seed`, then wipes the datadir upon job finalization — **100% zero cross-user UTXO merging or coin-selection leakage!**

### 3.2 Pre-Broadcast Encrypted Transcript Checkpointing (`C1`, `C2`, `H1`, `H2`)
- **Hard Pre-Broadcast Invariant (`C1`):** The supervisor **NEVER** allows `Lock Tx A` to hit Litecoin/Bitcoin/Ethereum until:
  1. The maker's co-signed `Chain A Lock Refund Tx` + lock script + counterparty pubkeys + DLEQ proof + adaptor signature are received and verified, **AND**
  2. The full recovery transcript (sealed to the user's client-held X25519 recovery public key!) is published on Oasis Sapphire `NeatXmrJobQueue.checkpointTranscript(jobId, epoch, stateHash, encryptedTranscript)` with a **monotonic fencing epoch** (`H1`, `C2`).
- **True Self-Custodial Recovery (`C1`, `H2`):**
  - If the enclave dies or rent expires after `Lock Tx A`, the user downloads their encrypted transcript from Sapphire, decrypts it with their local recovery key, and broadcasts `Chain A Lock Refund Tx` after the timelock (`>= 24h` minimum timelock on Lock A) — OR if the maker claimed LTC, extracts the maker's revealed XMR spend share from the on-chain LTC spend tx + transcript adaptor sig to sweep 100% of the joint-address XMR!
  - Multi-source consensus check (`M3`): Cross-checks `Lock Tx B` (Monero) and `Lock Tx A` (LTC/ETH) across **>= 3 independent public RPC/Electrum nodes** by majority before releasing any adaptor signature!
- **Pre-Funding Backup Verification (`H5`):** Client verifies backup download / offers passphrase-encrypted recovery JSON before revealing the deposit address.

---

## 4. Fee Model & Automated `$Neat` Buy-and-Burn

- **`0.30%` (`30 bps`)** protocol interface fee collected natively via NEAR Intents 1Click `appFees` on:
  - **Mode A (`SOL → XMR`):** Entry leg (`SOL → LTC/ETH/BTC`), `15 bps` treasury (`0xc751…3e23`) + `15 bps` automated `$Neat` SPL burn collector (`37a13609…2da9`).
  - **Mode A (`XMR → SOL`):** Exit leg (`LTC/ETH/BTC → SOL`), `15 bps` treasury + `15 bps` automated `$Neat` SPL burn collector.
  - **Mode B (`SOL → XMR → SOL`):** Entry leg (`SOL → LTC/ETH/BTC`), `15 bps` treasury + `15 bps` automated `$Neat` SPL burn collector.
- **BasicSwap DEX protocol fee:** **`0%`**.

---

## 5. Compliance & Rollout Gates (`C8`, `C9`, `H6`, `H7`, `M1`)

1. **Bidirectional In-Enclave Screening (`C9`):** Screen Solana origin (0-hop & 1-hop) AND destination Solana wallet `Wallet B` inside the TDX enclave before executing swaps; upgrade from GoPlus-only to full KYT API when configured.
2. **Disposition Policy (`C8`):** Flagged deposits NEVER enter Monero; disposition (hold/block vs compliance-review address) must be counsel-reviewed before un-gating production traffic.
3. **Phased Launch (`H7`, `M1`):**
   - **Phase 1 (Ready Now — Zero Custody):** Browser WASM XMR Vault + Encrypted Hidden Settings XMR Address + Live BasicSwap DEX `SOL ⇄ Native XMR` Quote & Route Estimator (Mode A & Mode B previews with live P2P depth & `0.30%` fee breakdown).
   - **Phase 2 (`neat-xmr-rofl` TDX Enclave — Mode A Bridge):** Deploy isolated single-job BasicSwap TDX enclave with Sapphire pre-`Lock Tx A` transcript checkpointing + `neat-xmr-recover` CLI; keep admin timelocked (NOT burned) until live crash-recovery & failover tests pass.
   - **Phase 3 (Mode B Full XMR Privacy Route):** Enable automated `SOL → XMR → SOL` behind `k >= 8` anonymity-set gate + 2–3 randomized churn hops + counsel sign-off.
