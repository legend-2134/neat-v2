# Neat v2 Architecture Constitution — One-Click Zero-Custody Co-Proven Privacy Rail

**Status:** Frozen Constitution (branch `feat/v2-one-click`, built above `v1-mainnet-settled` @ `ca4cfcd`)  
**Date:** 2026-12-20  
**Scope:** End-to-end 1-click private Solana-to-Solana value transfer (`SOL/USDC → EVM Native USDC → Railgun v2 V2_PoseidonMerkle → 3-Party Rep3 Co-Prover → Mode B Stealth Exit → Mayan SWIFT → Solana Wallet B`) with **zero operator custody**, **zero single-node key visibility**, and **hard-coded dual-gate compliance**.

---

## 1. Core Invariants (Non-Negotiable)

1. **Zero Custody & Zero Single-Point Key Reconstruction:**  
   No Neat server, relay, or individual co-prover ever holds the user's BIP-39 mnemonic, Railgun `spendingKey`, `nullifyingKey`, `npk`, `leafIndex`, or spending signature scalar `S` in plaintext. Secrets are split client-side into **3-party Replicated Secret Shares (`REP3`, 1-of-3 honest-majority semi-honest privacy)** and delivered over authenticated TLS to three independent `neat-coprover` operators.
2. **Unmodified Production Railgun Contracts & Verifying Keys:**  
   All Groth16 proofs target Railgun's live, immutable `V2_PoseidonMerkle` (`RailgunSmartWallet`) contract at `0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9` on **Arbitrum One (`42161`)** and **Ethereum Mainnet (`1`)**, using the unmodified production `01x02` (`JoinSplit(1, 2, 16)`) `.zkey` and verifying key (`getVerificationKey(1, 2)` IPFS hash `QmWFEVTTH3kdFxA8GLUKnCNZe5JwTVy7nJi2HgnzbVBLF4`, verified byte-for-byte identical on both chains; `shieldFee = 25 bps`, `unshieldFee = 25 bps`).
3. **Strict Entry/Exit Key Isolation & Vanilla On-Chain Footprint:**  
   `entryEOA` (`m/44'/60'/0'/0/i`) NEVER appears in any Leg 2 path. Exits default to **Mode B Stealth Exit** (`adaptContract = address(0)` vanilla unshield to a fresh `exitEOA` derived at `m/44'/60'/1'/0/i`, followed by a randomized `2–15 min` delay before `NeatExitRouter.executeWithAuth`), eliminating the `RelayAdapt` fingerprint and Mayan referrer linkage.
4. **Hard-Coded Dual-Gate Compliance (Never Bypassable by Nodes):**  
   Compliance is enforced at **both** ingress and egress; a flagged deposit can **never** reach `exitEOA` or `Wallet B`, and can only ever unwind back to its exact origin address via `unshieldToOrigin`.

---

## 2. Native USDC Rail & Dynamic Chain Routing

Neat v2 standardizes the shielded pool asset on **Circle Native USDC** (EIP-3009 `transferWithAuthorization` natively supported on both chains, eliminating WETH wrap/unwrap gas, price volatility during the 1-hour dwell, and fragmented anonymity sets):

| Chain | Chain ID | Native USDC Contract | Railgun `V2_PoseidonMerkle` | Routing Policy |
| :--- | :---: | :--- | :--- | :--- |
| **Arbitrum One** | `42161` | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | `0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9` | **Default for `< $500`**, and **high-fanout guardrail (`>= 20` wallets)** unless `>= $50k` & L1 `<= 0.5 gwei` |
| **Ethereum Mainnet** | `1` | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | `0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9` | **Default for `>= $500`** (uncapped `$500`–`$1M+`, dynamic `~2.5×` L1 gas tip capped at `$1.50`/side) |

### Verified Live Mainnet Track B Contracts (Ownerless, Immutable, Zero TVL at Rest)

| Chain | Contract | Live Address | Sourcify Verification (`exact_match`) |
| :--- | :--- | :--- | :--- |
| **Arbitrum One (`42161`)** | `ShieldForwarderFactory` | `0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF` | `https://repo.sourcify.dev/42161/0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF` |
| **Arbitrum One (`42161`)** | `NeatExitRouter` (via `MayanForwarder2`) | `0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4` | `https://repo.sourcify.dev/42161/0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4` |
| **Ethereum Mainnet (`1`)** | `ShieldForwarderFactory` | `0x9a233b1b15f0457D05838d232aD84208874175B1` | `https://repo.sourcify.dev/1/0x9a233b1b15f0457D05838d232aD84208874175B1` |
| **Ethereum Mainnet (`1`)** | `NeatExitRouter` (via `MayanForwarder2`) | `0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e` | `https://repo.sourcify.dev/1/0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e` |

### Fee & Circuit Structure (Zero Exit Fingerprint)
- **Leg 1 Ingress (`SOL/USDC → EVM Native USDC`):** Transparent protocol fee collected via Leg 1 bridge **`appFees = 15 bps`** (`0.15%`) — blends identically with ordinary 1-way cross-chain USDC buyers.
- **Leg 2 Egress (`Mayan SWIFT`):** **`Mayan referrer = 0x0`** (`0 bps`) — zero Neat affiliate/referrer tag anywhere on the exit transaction so chain indexers cannot link egress back to Neat.
- **Circuit Shape (`01x02` — 1 Input, 2 Outputs):**
  - **Output `[0]` (Private Change UTXO):** `valueOut[0] = valueIn - grossUnshield` sent to the user's fresh private change `npkOut[0] = Poseidon(mpk, randomChange)`. Absorbs arbitrary input dust and breaks exact input-to-output amount correlation.
  - **Output `[1]` (Rounded Public USDC Unshield):** Exact rounded net USDC tranche (`trancheUsdc`, e.g., whole-dollar / standardized denomination) arriving at `exitEOA`, where `grossUnshield` is verified against live `RailgunSmartWallet.unshieldFee()` (`25 bps`, `0.25%`):
    $$\text{grossUnshield} - \left\lfloor \frac{\text{grossUnshield} \times \text{feeBps}}{10\,000} \right\rfloor = \text{trancheUsdc}$$
    (Co-provers assert `valueIn >= grossUnshield` inside MPC before signing and abort cleanly on underflow.)

---

## 3. Dual-Gate Compliance Architecture

1. **Gate 1 — Pre-Ingress Solana `Wallet A` Screening (Client / Ingress):**  
   Before quoting or signing Leg 1, the client screens `Wallet A` against sanctioned/illicit address feeds so tainted Solana inflows are rejected before entering the bridge or Railgun pool.
2. **Gate 2 — Mandatory Railgun PPOI Clean-Set Verification (Hard-Coded Inside `neat-coprover`):**
   - `neat-coprover` enforces a hard minimum dwell policy (`target_dwell_unix >= now + 3600s` at job submission) matching Railgun's 1-hour Private Proof of Innocence (PPOI) standby window.
   - At dwell wakeup, all 3 co-provers fetch the active Railgun PPOI clean-set Merkle root / list-provider attestations (`Elliptic`, `Chainalysis`, and configured Railgun PPOI aggregators) and run an **in-MPC oblivious membership check** on the secret-shared `leaf_index` (reusing the 2D `256×256` one-hot tensor from Merkle witness extraction — 1 round, 32 bytes, opening ONLY a single `is_clean` boolean bit without revealing `leaf_index`).
   - **Hard-Abort Rule:** If `is_clean == false` (flagged by a PPOI list provider or still absent from the clean-set after the configured grace window), the co-provers **refuse to sign or prove any exit to `exitEOA` / `Wallet B`**, discard `eip3009_auth` and `exit_intent_sig`, and generate **ONLY an `unshieldToOrigin` proof** returning funds strictly to `unshield_to_origin_addr`.
3. **1-Click Compliance & Tax Proof Export (User-Controlled):**  
   Because all viewing keys (`viewingKey`, `nullifyingKey`, note preimages, and Leg 1/Leg 2 tx hashes) remain deterministically derivable from the user's local browser vault, the user can export a self-contained cryptographic **Compliance & Tax Proof bundle** (Railgun Viewing Key disclosure + Shield/Unshield tx linkage + USD basis) on demand for auditors or tax reporting without breaking public on-chain privacy.

---

## 4. Mode B Default Stealth Exit Flow

To avoid the linkable `RelayAdapt` + immediate-swap pattern, Neat v2 defaults to **Mode B Stealth Exit**:

1. **Pre-Signed Intents at Job Creation (1-Click UX):**  
   When the user clicks *Send Privately*, the browser derives fresh `exitEOA` (`m/44'/60'/1'/0/i`), signs two off-chain typed authorizations (which hold **zero gas** and **zero custody**), and submits them alongside the Rep3 shares to the 3 co-provers:
   - **EIP-3009 `transferWithAuthorization` (`eip3009_auth`):** Authorizes Circle Native USDC transfer of exactly `trancheUsdc` from `exitEOA` into `NeatExitRouter` (valid only after `target_dwell_unix`).
   - **EIP-712 `ExitIntent` (`exit_intent_sig`):** Binds `(chainId, token=USDC, trancheUsdc, minSolOut, walletB, deadline, keeperTipUsdc, mayanReferrer=0x0)` so no submitter can alter `Wallet B`, skim above `keeperTipUsdc`, or inject an affiliate tag.
2. **Phase 1 (Vanilla Railgun Unshield at `T = dwell`):**  
   The deterministically rotated submitter (`u64::from_le_bytes(job_id[..8]) % 3`) submits a standard vanilla **`RailgunSmartWallet.transact()`** (`adaptContract = address(0)`, `unshield = NORMAL`) delivering `trancheUsdc` directly to `exitEOA`. On-chain, this looks identical to any ordinary Railgun user unshielding USDC to a fresh EOA.
3. **Phase 2 (Randomized Stealth Jitter `120–900 s`):**  
   After verifying the `transact()` receipt, the submitter sleeps `exit_jitter_secs` (`2–15 minutes`, CSPRNG-sampled client-side) to decorrelate unshield block timing from bridge egress.
4. **Phase 3 (Private-RPC `NeatExitRouter.executeWithAuth`):**  
   The submitter submits `NeatExitRouter.executeWithAuth(eip3009_auth, exit_intent, exit_intent_sig, mayanCalldata)` via private RPC (**Arbitrum Sequencer** on `42161`, **Flashbots Protect** on `1`) — atomically pulling `trancheUsdc` from `exitEOA` via EIP-3009, paying `keeperTipUsdc` to the submitter, and initiating an untagged (`referrer = 0x0`) Mayan SWIFT bridge to Solana `Wallet B`.

---

## 5. Prover Architecture: Immutable Multi-Replica Oasis ROFL (v2.0) & 3-Party Rep3 MPC Upgrade (v2.1)

Neat v2 decouples the **execution contracts** (`NeatExitRouter`, vanilla `RailgunSmartWallet` Mode B unshield) from the **prover backend**, allowing an instant sub-second v2.0 launch on immutable Oasis ROFL enclaves while preserving the verified 3-party Rep3 MPC co-prover (`crates/neat-coprover`) as a drop-in v2.1 trust-minimization upgrade sharing the exact same contracts and wire invariants.

### v2.4.2 Launch Prover — Permanently Immutable Multi-Replica Oasis ROFL (`crates/neat-rofl` + 16 KiB `contracts/sapphire/NeatJobQueue.sol`)
- **Hardware-Attested Execution & Permanently Burned Admin Key:** Runs inside active-active Intel TDX enclaves on Oasis Sapphire Mainnet (`rofl1qzevs8rx9syapufr4zuc88c24xsxx6ltfu4fe840`, `replica-0`: `https://p8080.m360.opf-mainnet-rofl-55.rofl.app`, `replica-2`: `https://p8080.m361.opf-mainnet-rofl-55.rofl.app`) pinned to reproducible `linux/amd64` multi-RPC digest `ghcr.io/legend-2134/neat-rofl:v2.4.2@sha256:7d1f810eb79233ca39b9ad2f603be1e707b06df4eaaef132741290f7113a2d15` (`oasis rofl build --deployment mainnet-v24 --verify` passed). App admin was permanently burned to `0x0000000000000000000000000000000000000000` (`oasis1qq2v39p9fqk997vk6742axrzqyu9v2ncyuqt8uek`, Sapphire Mainnet Round `17234979`, tx `783b513a5a45b69ae69361d7ddb6a9fcf752e5a5515c890880fbf6caa6dbd2f4`), preventing any operator (including Neat) from altering enclave code, exfiltrating RAM, or bypassing compliance gates while preserving independent machine rent top-ups.
- **On-Chain Key Discovery & 16 KiB Encrypted Shared Queue:** Each replica derives 4 domain-separated KMS keys (`neat-x25519-v2`, `neat-ingress-submitter-v2`, `neat-egress-submitter-v2`, `neat-sapphire-submitter-v2`) from `/run/rofl-appd.sock` (`rofl-appd`) and publishes public keys into Oasis Sapphire app metadata on boot (`neat_x25519_pubkey = 0x4bb0f7b7407035224dff895c0c9efe58cd63707171631b97f4325bcd0abe483f`, unlinked ingress `0x4886…228c` / egress `0x98ca…460c` / sapphire `0x6e39…40f0`). Browsers encrypt job payloads (supporting 1-to-100 compact seeded randomized split legs in `< 8.5 KiB`) with X25519 + HKDF-SHA256 + AES-256-GCM and enqueue opaque ciphertexts into ownerless **`NeatJobQueue.sol`** on Oasis Sapphire Mainnet (`0x0571Bb4F988412E3d574df5f98E171a155ef84dd`, `MAX_PAYLOAD_BYTES = 16384`, `ROFL_APP_ID = rofl1qzevs8rx9syapufr4zuc88c24xsxx6ltfu4fe840`, Sourcify `exact_match`, emitting only `JobSubmitted(jobId, notBefore)` — zero addresses or amounts).
- **True Any-Amount, Auto-Staggered Exits, Dual-Gate Solana Screening & Zero-PII Audit:** Replicas resolve the actual 0-hop + 1-hop Solana funder(s) of each deposit address inside TDX before shielding (screening fail-closed against Official OFAC SDN + GoPlus Malicious Address API and automatically refunding flagged deposits straight back to the sender's Solana wallet via `NeatExitRouter.executeWithAuth`), proportionally allocate 100% of the actual net shielded Railgun note (`0` stranded `0zk` dust), auto-stagger `1 → 1` exits into 2–3 randomized legs (`>= $20` Arb / `>= $50` Eth) or 1..100 multi-wallet splits, verify live `V2_PoseidonMerkle` nullifiers with `+60s` peer-replica defer, only call `claimAndComplete` (`12,000,000` gas) after the final leg's `exitEOA` reaches `0` USDC, and emit zero-PII structured logs.
- **Sub-Second Native Rust Proving:** Runs Railgun's unmodified `01x02.wasm` witness generator + pure-Rust `ark-bn254` Groth16 prover directly against unmodified production **`01x02.zkey`** inside TDX RAM (`~2.0s` live in TDX, zero Node/snarkjs runtime required), followed by `NeatJobQueue.claimAndComplete(...)` authenticated via `Subcall.roflEnsureAuthorizedOrigin(ROFL_APP_ID)` (`"rofl.IsAuthorizedOrigin"` returning CBOR `0xf5`).

### v2.1 Plug-In Upgrade — 3-Party Rep3 Co-Prover (`crates/neat-coprover`, Verified in `spikes/co-railgun`)
All benchmarks were verified end-to-end across 3 separate mTLS OS processes (`REP3`, `BN254`) against Railgun's live Arbitrum `RailgunSmartWallet.verify(Transaction)` on a Foundry fork (`Block 535,169,917`, `341,685` gas, `true`; negative controls `false`). See `spikes/co-railgun/BENCHMARK_REPORT.md` for full data.

- **Track A (`crates/neat-coprover`, ready today for 3 same-metro operators):** `TaceoLabs/co-snarks` (`co-circom v0.10.0`, `f761f0d8`) `-O0` → static 10,184-wire projection (`-O0` → `circom 2.0.6 -O2`, `0 B`, `< 1 ms`) → `co-groth16` on unmodified `01x02.zkey` (`~1.95 s` LAN / `~27 s` metro at `1.5 ms` RTT; Stage 2A oblivious scan `2.3–2.7 ms`, 2D tensor 16-level Merkle `5.9–9.1 ms`, Stage 2B BabyJubJub EdDSA `10.0–11.3 ms`, `co-groth16` `174–191 ms` / `4` rounds / `784 B`).
- **Track B (Global WAN Vectorized Witness):** Replace `circom-mpc-vm` (`17,111` sequential scalar rounds) with a ~600-line vectorized Rust Rep3 `01x02` witness generator feeding `co-groth16`, cutting witness rounds `~35×` (`17,111 → ~450`) for `~15–20 s` global WAN proving across 3 geographically distributed operators.

---

## 6. Submitter Rotation & Liveness

- **Deterministic Primary Submitter:** `primary_party = (u64::from_le_bytes(job_id[..8]) % 3) as u8`.
- **Private RPC Broadcast:** Primary submits `RailgunSmartWallet.transact()` and (after `exit_jitter_secs`) `NeatExitRouter.executeWithAuth(...)` via Arbitrum Sequencer (`42161`) or Flashbots Protect (`1`) to eliminate public mempool sandwiching/MEV and collect `keeperTipUsdc`.
- **Crash-Safe Persistence:** Each co-prover stores its encrypted Rep3 share and job checkpoint in local SQLite (`WAL` mode) so node restarts never lose in-flight dwell jobs or double-submit exits.
