# Neat Native Monero (XMR) Vault & Dual-Mode Privacy Rail — Locked Technical Specification (`v3.3 Post-Quantum + xmr-phantom Privacy Stack`)

> **Status:** **LOCKED** — Red-Teamed by Claude Code (`C1–C9`, `H1–H7`, `M1–M4`) + Gemini Neon (`High`) + `v2.5.1` Oasis Sapphire Zero-Leak Audit + **NIST FIPS 203 (`ML-KEM-768 + X25519`) Hybrid Post-Quantum HNDL Defense** + **`xmr-phantom` (`monerod/wallet2 v0.18.5.5` Parity) Monero Privacy Stack**.
> **Hard Constraints:**
> - Zero wrapped tokens (`wXMR` forbidden) — **100% Native Monero (`XMR`)** via trustless BasicSwap DEX atomic swaps (`xmr_swap_1` / `evm_xmr_swap_1`, `0%` DEX fee).
> - Zero CEX custody/APIs; zero plaintext XMR/SOL destination visibility to Neat servers.
> - **Post-Quantum Harvest-Now-Decrypt-Later (HNDL) Resistance:** All Browser → Enclave job payloads AND Sapphire WAL recovery transcripts use **Hybrid Post-Quantum `ML-KEM-768 + X25519 + AES-256-GCM` (Envelope `v2`, `apps/web/src/v2/pq-seal.ts`)** with full-transcript HKDF-SHA256 key binding and constant-size padding (`<= 16 KiB`), plus single-use fresh Monero subaddresses (`8…`) per swap so archived Sapphire blocks can NEVER be retroactively decrypted by a future quantum computer to trace a final destination wallet.
> - **`0.30%` (`30 bps`)** protocol fee taken **directly off the SOL deposit inside the TDX enclave** (zero Partner JWT dependency): **`0.15%` SOL → Treasury (`2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg`)** + **`0.15%` SOL → Auto Buy-and-Burn Collector (`4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k`)** triggering automated `$Neat` (`62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX`) SPL buybacks & burns in native SOL.
> - Zero modifications to live Railgun Track B EVM contracts (`contracts/evm/src/*`).

---

## 1. Dual-Mode Native Monero Architecture

Neat runs two independent privacy rails from one Solana wallet — **Railgun ZK (`v2.5.1`)** and **Native Monero (`v3.3`)**:

### Mode A — Trustless Bridge to/from Native XMR (`SOL/USDC ⇄ Native XMR`)
- **Bring-Your-Own Wallet First:** Users deliver Native XMR straight to their own non-custodial Monero wallet (`xmr-phantom`, Cake, Feather, or hardware wallet) via their client-encrypted Hidden Destination — zero browser hot-wallet liability and zero third-party LWS view-key exposure.
- **Opt-In "Quantum-Shielded" Toggle (`+0.55%`, `SOL → Railgun ZK → Native XMR`):** Optional privacy-maxi toggle that routes `SOL → Arb USDC (once) → Railgun ZK (0.50%, Poseidon + perfectly-ZK Groth16 + zero-memo ShieldCiphertext) → ETH/LTC → BasicSwap (0% DEX fee) → Native XMR` without bouncing back to Solana, placing an information-theoretically unbreakable 20-year post-quantum Groth16 wall ahead of Monero L1 ring signatures while keeping Standard Mode A fast & low-fee (~`1.3–1.6%` all-in).
1. **SOL → Native XMR:**
   - Client requests job on TDX enclave (`POST /v1/xmr/jobs`, Hybrid Post-Quantum `ML-KEM-768 + X25519 + AES-256-GCM` sealed payload with `"job"` domain separation containing destination Native XMR address plus the user's client-held Hybrid PQ recovery public key).
   - Enclave persists encrypted job on silent **`NeatXmrJobQueue.sol`** and returns a deterministic, single-use **Enclave Solana Deposit Address** (`job_sol_ingress_addr = Ed25519(HKDF(enclave_sol_seed, jobId))`, identical across replicas).
   - User deposits SOL (from any wallet or exchange) to `job_sol_ingress_addr`.
   - Enclave runs fail-closed Solana origin screening (0-hop + 1-hop OFAC SDN + GoPlus KYT). If flagged: refunds 100% minus `5,000` lamports straight back to origin Solana wallet (enforcing Solana's `890,880`-lamport rent-exempt floor) without touching Monero.
   - If clean: enclave atomically splits the SOL deposit in **one Solana tx (`0.000005 SOL` fee)**:
     - **`0.15%` SOL** → Treasury (`2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg`)
     - **`0.15%` SOL** → `$Neat` Buy-and-Burn Collector (`4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k`)
     - **`99.70%` SOL** → NEAR Intents 1Click one-time deposit address → delivers `LTC` (or `ETH`/`BTC`) to the job's isolated BasicSwap worker address.
   - Enclave executes trustless BasicSwap DEX atomic swap (`xmr_swap_1` / `evm_xmr_swap_1`, `0%` DEX fee) with **mandatory pre-`Lock Tx A` Sapphire WAL encrypted transcript checkpointing**, then sweeps **100% Native XMR** directly to the user's hidden XMR address.
2. **Native XMR → SOL:**
   - User sends Native XMR from their own wallet to a deterministic single-use enclave Monero subaddress (`job_xmr_ingress_addr`).
   - Enclave executes trustless BasicSwap atomic swap (`XMR ⇄ {LTC|ETH|BTC}`) → NEAR Intents 1Click delivers SOL to `job_sol_egress_addr` → enclave splits **`0.15%` treasury + `0.15%` `$Neat` burn** on an internal sink hop and delivers **`99.70%` → `Wallet B`** in a **clean single-output Solana tx** with zero static Neat fee-sink tags.

### Mode B — Full Native Monero Privacy Route (`SOL → Native XMR → SOL`) & `xmr-phantom` Privacy Stack
- `SOL → [0.15% treasury + 0.15% $Neat burn + 99.70% → LTC/ETH] → BasicSwap → Native XMR → [xmr-phantom Privacy Barrier] → BasicSwap (prefer disjoint bridge coin!) → SOL (Wallet B)`.
- **Mandatory Anti-EAE, Anti-Fingerprint & Coin-Control Hardening (Aligned 1:1 with `xmr-phantom` / `wallet2 v0.18.5.5`):**
  1. **Exact `wallet2 v0.18.5.5` HF16 Gamma Decoys & Hygiene Gate (`tx-builder`):** Every Mode B churn hop MUST use the exact HF16 gamma decoy distribution (verified by KS parity gate), reject constant arithmetic decoy strides, reject `>= 50%` cross-input decoy overlap (`<= 7/15` shared decoys), enforce strict standard `tx_extra` tags ONLY (`0x01` pubkey / `0x02` nonce / `0x04` additional pubkeys), enforce `16/16` single-page OHTTP decoy parity + `4` cover page fetches (kills cache-hit ring-break attacks), and use pre-allocated `Zeroizing` serialization buffers.
  2. **Spend-Lane Coin Control & Anti-Tracing Cooldowns (`spend-lanes`):** Strict per-job UTXO isolation (NEVER merge outputs across swaps), mature-lane preference (`>= 30` confirmations, ~60 min), mandatory `15–90s` broadcast jitter when spending freshly unlocked outputs (`<= 12` confs), randomized **`30..=180` block inter-hop churn cooldowns (`1–6 hours`)** across `2–3` churn hops, strict `2`-output tx shape (`unlock_time = 0`), and `StalePending` 14-day mempool protection (never auto-release pending spends for silent double-spends).
  3. **Post-Quantum X-Wing (`0x647A`) RFC 9458 OHTTP + 4-Way Isolated Dandelion++ Broadcast (`ohttp-transport`):** All enclave decoy fetches and Monero tx broadcasts traverse 4-way isolated relay/gateway pools with constant-size padded responses (`22,585 B` decoy / `119 B` broadcast) and no-immediate-repeat multi-gateway Dandelion++ rotation (kills Oasis ROFL egress IP correlation). Both enclave PQ sealing and OHTTP enforce constant-time rejection of all **14 Curve25519 + quadratic-twist low-order X25519 encodings** (`0`, `1`, `0xe0eb…`, `0x5f9c…`, `p-1`, `p`, `p+1`).
  4. **Zero-LWS `XPVT v1` / `Polyseed v1` Self-Custodial Vault for Mode B Residuals (`xmr-wallet-core` + `turbo-scanner`):** Mode B rounds exit bids to clean `0.05 XMR` steps and sweeps sub-step residual XMR to the user's Hidden Destination or a **Zero-LWS `xmr-phantom`-compatible `XPVT v1` (`Argon2id 32–64 MiB + ChaCha20Poly1305`) / `Polyseed v1` vault** with client-side view-tag slab scanning (zero third-party LWS view-key disclosure!), Burning Bug defense, and wake-safe wall-clock auto-lock (`300s`).
  5. **Epoch-Aligned Dwell + Live Anonymity-Set Gate (`k >= 8`) + Disjoint Bridge Assets:** Uses Sapphire block timestamps to align exits onto coarse UTC epochs, holds Mode B exits until bucket `k >= 8`, and prefers `Bridge B ≠ Bridge A` (`LTC` in → `ETH`/`BTC` out) when live BasicSwap depth allows.

---

## 2. Hidden Monero Address in Settings (Zero Plaintext Server Visibility)

- Strict client-side & enclave-side Monero mainnet validation (`4…` primary / `8…` subaddress + Base58 block decoding + Keccak-256 4-byte checksum + full Ed25519 curve-point decompression & `!isSmallOrder()` / `!is_weak()` validation).
- **Two high-entropy storage modes ONLY (numeric PINs permanently banned):**
  1. **Session-Only RAM (Default):** Held strictly in a non-exported JS closure; zero `localStorage` write, wiped on tab close.
  2. **Encrypted Local Persistence:** AES-256-GCM in `localStorage` using **strong passphrase (`>= 12` chars, PBKDF2-SHA256 `600,000` iterations + random 16B salt + 12B IV)** or deterministic Solana wallet `signMessage` HKDF-SHA256.
- Masked by default (`446S…oMB5 [chk 9a3f]`) with click-to-reveal, zero `innerHTML`, explicit pre-seal confirmation before X25519 sealing to the Sapphire-pinned enclave pubkey.

---

## 3. Silent Zero-Leak Sapphire Queue (`NeatXmrJobQueue.sol`) & Crash-Safe TDX Execution (`neat-xmr-rofl`)

### 3.1 `NeatXmrJobQueue.sol` (Zero-Leak + Monotonic Lease Fencing + WAL Transcripts)
Inherits EVERY `v2.5.1` zero-leak invariant plus atomic-swap crash safety:
1. **ZERO emitted EVM events** (zero metadata on Oasis Nexus).
2. **ZERO plaintext timestamps** stored or exposed (`notBefore` stays strictly inside X25519 ciphertext).
3. **Auth-Gated Queue Reads:** `getPendingJobs(authToken, offset, limit)` and `pendingCount(authToken)` revert with `UnauthorizedRead()` unless `keccak256(authToken) == _readAuthHash` (write-once initialized by attested `ROFL_APP_ID`).
4. **Monotonic Lease Epoch Fencing (`claimLease(jobId, leaseDurationSecs)`):** Prevents two replicas from ever executing the same BasicSwap atomic swap simultaneously; stale workers attempting to checkpoint or finalize with an outdated `leaseEpoch` revert with `StaleLeaseEpoch()`.
5. **Pre-`Lock Tx A` Encrypted WAL Transcript Checkpointing (`checkpointTranscript(jobId, leaseEpoch, stateHash, encryptedTranscript)`):**
   - Stores the user-sealed (`ML-KEM-768 + X25519 + AES-256-GCM`, `"wal"` domain separation, fixed `4096B` padding) BasicSwap recovery transcript (co-signed `Chain A Lock Refund Tx`, `lock_a_txid`/`vout`, lock script, taker refund & XMR spend/view private keys, counterparty pubkeys, DLEQ proof, adaptor signature) in Sapphire confidential storage **BEFORE** `Lock Tx A` is ever broadcast.
   - Readable strictly by the holder of the secret 256-bit `jobId` capability token via `getRecoveryTranscript(bytes32 jobId, uint64 epoch)` (with `48h` post-finalization transcript retention grace) — enabling **100% self-custodial recovery** even if every TDX machine dies mid-swap!
6. **Coarse 15-Minute UTC Epoch `batchFinalize(jobIds, finalStatuses)`:** Finalizes completed/aborted XMR jobs in a single encrypted Sapphire tx on `:00/:15/:30/:45` UTC boundaries (zero individual exit-to-Sapphire timestamp correlation).

### 3.2 Isolated Single-Swap-Per-Worker TDX Supervisor (`crates/neat-xmr-rofl`)
- Runs unmodified, pinned-hash **BasicSwap (`0.19.7`, `--light` mode: Electrum LTC/BTC + remote Monero RPC over Tor + Web3 ETH + Nostr)** inside an Oasis ROFL `large` TDX machine (`8 GiB` RAM, `39 GiB` storage).
- **Strict 1-Active-Swap-Per-Worker Ephemeral Datadir:** Fresh wallet/datadir derived from `job_swap_seed` per job, wiped upon finalization — zero cross-user UTXO merging.
- **Multi-Source Consensus Verification (`>= 3` independent Electrum/Monero/EVM RPCs)** before releasing any adaptor signature.

---

## 4. Phased Launch Plan (Locked)

1. **Phase 1 — Live Now (Zero Custody):** Browser WASM Monero Vault + Encrypted Hidden Settings XMR Address + Live `/api/xmr-orderbook` Edge API + Dual-Mode A/B Quoting (`0.30%` fee breakdown).
2. **Phase 2 — Automated Mode A (`SOL ⇄ Native XMR`) on Oasis TDX:** Deploy silent `NeatXmrJobQueue.sol` + `neat-xmr-rofl` TDX supervisor with Native SOL `0.15% / 0.15% / 99.70%` Deposit Splitter + pre-`Lock Tx A` Sapphire WAL checkpointing + `neat-xmr-recover` self-custodial recovery tool; keep ROFL admin timelocked until live crash-recovery passes.
3. **Phase 3 — Automated Mode B (`SOL → Native XMR → SOL`):** Unlock full Monero privacy routing behind live `k >= 8` anonymity-set gate + 2–3 randomized churn hops + disjoint entry/exit bridge routing.
