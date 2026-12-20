# `co-railgun` Go/No-Go Cryptography Spike — Benchmark Report

**Date:** 2026-12-20  
**Host:** `qwen-hub` (AMD Ryzen 5 5600X 6C/12T, 60 GiB RAM, Linux x86_64)  
**Target Contract:** Railgun v2 `RailgunSmartWallet` on Arbitrum One (`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`)  
**Target Circuit:** Railgun v2 production `01x02` (`JoinSplit(1, 2, 16)`) — **unmodified `.circom`, `.r1cs`, `.zkey`, `.vkey.json`**

---

## Executive Verdict: **CONDITIONAL-GO**

**Cryptographically: 100% PROVEN.** `TaceoLabs/co-snarks` (`co-circom v0.10.0`, `REP3`, `BN254`) + `taceo-mpc-core` successfully executed the **entire** trustless co-proving pipeline — oblivious 256-event Arbitrum Shield scan, oblivious 65,536-leaf 16-level Merkle witness extraction, in-MPC BabyJubJub EdDSA `sighash` signing (without ever reconstructing `spendingKey`, `sk_sub`, `publicKey`, or `S`), collaborative `01x02` witness generation, and collaborative Groth16 proving against **Railgun's unmodified production `01x02.zkey`** — producing a Groth16 proof `π` that returned **`true`** (`341,685` gas, `0` reverts) on **`RailgunSmartWallet.verify(Transaction)`** on a live **Arbitrum One Foundry fork (block `535,169,917`)**.

**Why `CONDITIONAL-GO` (not unconditional `GO`):**  
Instrumenting the mTLS `MpcNetwork` layer uncovered **two concrete engineering conditions** that MUST be designed into `neat-coprover`:

1. **Circom 2.2.2 vs 2.0.6 `-O2` Wire-Layout Mismatch (Solved — 0 bytes, <1 ms):**  
   `co-circom v0.10.0` embeds `circom 2.2.2`, whereas Railgun's production `01x02.zkey` was compiled with `circom 2.0.6 -O2`. Under `-O2`, `176 / 10,190` wires inside the two `Poseidon(5)` instances use a different Gaussian-elimination basis, causing `verify` to fail. **Fix proven:** Run `co-circom generate-witness -O0` (actually **faster** than `-O2` by ~0.9 s) and apply a static, input-independent signal-name wire projection (`-O0` → `2.0.6 -O2`) locally on each party's share vector (`0` network bytes, `< 1 ms`). Result: **`10,190 / 10,190` exact wire match** and valid on-chain Groth16 proof.
2. **WAN Round Count of `circom-mpc-vm` (`17,111` sequential rounds):**  
   While `co-groth16` proving is astonishingly WAN-friendly (**`4` rounds, `784 bytes/party`, `175 ms`**) and our custom Stage 2 Rust Rep3 code is lean (**`~322` rounds, `410 KB/party`, `20 ms`**), `circom-mpc-vm` interprets `01x02.circom` scalar-by-scalar in **`17,111` sequential rounds** (`28.56 MB` total traffic across 3 parties).
   - **Shippable Immediately (Path A — Metro Multi-Operator):** 3 independent operators in the same metro (e.g., Ashburn or Frankfurt across 3 separate bare-metal/cloud providers at `1–2 ms` RTT) complete the full unmodified `co-circom -O0` + `co-groth16` pipeline in **`~20–35 s`** — trivial inside Railgun's 1-hour PPOI standby.
   - **Global WAN-Optimal (Path B — Recommended for `neat-coprover` v1):** Replace `circom-mpc-vm` with a ~600-line vectorized Rust Rep3 witness generator for `01x02` (using the exact `taceo-mpc-core` batched ops proven in Stage 2) feeding straight into unmodified `co-groth16` (`01x02.zkey`). Drops witness rounds `~35×` (`17,111 → ~450`) and cuts 30 ms cross-region WAN end-to-end proving from `~8.5 min` down to **`~15 s`**.

---

## 1. Exact Versions & On-Chain Verifying Key Match

| Component | Exact Version / Commit / Source |
| :--- | :--- |
| `co-snarks` / `co-circom` | `v0.10.0`, commit `f761f0d8bff8b9f66cc4711c802f293de5ed67e7` (embeds `TaceoLabs/circom` v2.2.2 `53c1ccd0`, `taceo-mpc-core v0.10.1`, `taceo-co-groth16 v0.10.0`, `circom-mpc-vm v0.9.0`) |
| `Railgun-Privacy/circuits-v2` | commit `0aa2d13763a9fcfbb7b7ea9c02e004e71f1394bb` (`circomlib@2.0.5`, Railgun `circom 2.0.6`) |
| Production `01x02` Artifacts | `01x02.zkey` (`5.9 MB`), `01x02.vkey.json` (`3.2 KB`), `01x02.wasm` (`2.9 MB`) from IPFS `QmUsmnK4PFc7zDp2cmC4wBZxYLjNyRgWfs5GNcJJ2uLcpU` |
| `01x02.r1cs` (`circom 2.0.6 -O2`) | `10,190` wires (`1` const + `5` public + `10,184` private), `10,164` non-linear constraints |
| Rust / Foundry Toolchains | `rustc 1.100.0 (0ef1bc386)`, `anvil/cast v1.11.0 (a85487150c)` |

### On-Chain Arbitrum Verifying Key Match (`verify_vkey_match.mjs`)
Queried `getVerificationKey(1, 2)` directly from Arbitrum One `0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`:
- `ipfsHashOnChain`: `QmWFEVTTH3kdFxA8GLUKnCNZe5JwTVy7nJi2HgnzbVBLF4`
- `alpha1`: **`true`** (exact match)
- `beta2` (EVM `[c1, c0]` ordering): **`true`** (exact match)
- `gamma2` (EVM `[c1, c0]` ordering): **`true`** (exact match)
- `delta2` (EVM `[c1, c0]` ordering): **`true`** (exact match)
- `IC` (`6` points, length + coordinates): **`true`** (**100% byte-for-byte match**)

---

## 2. Full Benchmark Results (3-Party `REP3`, `BN254`, Mutual TLS)

All runs executed across **3 separate OS processes (`party 0, 1, 2`) communicating over authenticated mTLS (`configs/party{0,1,2}.toml`)** on `qwen-hub`.

| Stage | Operation | Compute Time (LAN) | Wall Time (CLI) | Peak RAM / Party | Network Sent / Recv (Per Party) | Total Traffic (All 3 Parties) | Seq. MPC Rounds |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Setup** | `co-circom split-input` (`01x02`) | `0.07 – 0.26 ms` | `150 ms` | `39.2 MB` | `8.4 KB` / party (client→node) | `25.2 KB` | `1` (client) |
| **Stage 2A-1** | Oblivious Shield Scan (`256` real Arbitrum `Shield` events, blocks `533750718..535160614`) | **`2.26 – 2.69 ms`** | *(in `stage2_bench`)* | `16.5 MB` | `361.0 KB` / `361.0 KB` | `1.08 MB` | `~20` |
| **Stage 2A-2** | Oblivious 16-Level Merkle Witness Extraction (`65,536`-leaf public tree, 2D `256×256` tensor; verified on `leafIndex=0` & `leafIndex=41327`) | **`5.86 – 9.08 ms`** | *(in `stage2_bench`)* | `16.5 MB` | `18.4 KB` / `18.4 KB` | `55.1 KB` | `~26` |
| **Stage 2B** | In-MPC BabyJubJub EdDSA `sighash` (`r*B8`, `Poseidon(5)`, `F_p→F_l`, `r + h·sk`, `F_l→F_p`) | **`10.00 – 11.34 ms`** | *(in `stage2_bench`)* | `16.5 MB` | `30.9 KB` / `30.9 KB` | `92.7 KB` | `~276` |
| **Stage 1A** | `co-circom generate-witness -O0` (unmodified `01x02.circom`) | **`641.7 – 671.2 ms`** | `1,500 ms` | **`138.7 MB`** | P0: `0.77 / 21.79 MB`<br>P1: `21.76 / 3.37 MB`<br>P2: `6.03 / 3.40 MB` | **`28.56 MB`** | **`17,111`** |
| **Stage 1B** | Static Wire Projection (`-O0` → `circom 2.0.6 -O2`, `10,190` wires) | **`< 1.0 ms`** | `< 10 ms` | `< 5 MB` | **`0 B`** | **`0 B`** | **`0`** |
| **Stage 1C** | `co-circom generate-proof groth16` (unmodified `01x02.zkey`) | **`173.5 – 190.9 ms`** | `300 ms` | **`42.4 MB`** | **`752 – 784 B`** | **`2.29 KB`** | **`4`** |
| **Verify** | `co-circom verify groth16` (unmodified `01x02.vkey.json`) | **`3.14 – 4.27 ms`** | `20 ms` | `~20 MB` | `0 B` | `0 B` | `0` |
| **TOTAL (LAN)** | **End-to-End (Stage 2A + 2B + 1A + 1B + 1C)** | **`~835 – 885 ms`** | **`~1.95 s`** | **`138.7 MB`** | Max party: **`25.5 MB`** | **`29.79 MB`** | **`~17,437`** |

> **Note on Stage 2A-2 Algorithm:** Naive 65,536-leaf oblivious lookup requires 65,534 multiplications (~2.1 MB/party). By decomposing the 16-bit secret-shared `leafIndex = 256·hi + lo` into two 8-bit 1-hot vectors `U[256]` and `V[256]` expanded in parallel (`7` rounds, `508` mults), computing levels `8..15` locally (`0` comms), and reducing levels `0..7` locally into 8 additive Rep3 dot-products reshared in **1 single round (`256 B`)**, full 65,536-leaf sibling extraction takes only **`18.4 KB`** and **`6–9 ms`**.

> **Note on Stage 2B BabyJubJub EdDSA Math:** Verified exact `BLAKE-512` clamping from `circuits-v2/test/vectors.json` (`wallet.spendingKey` → `s_raw`, `A = (s_raw >> 3)·BASE8`, `8·A = (s_raw mod l)·BASE8`). We added `BabyJubFr` (251-bit prime subgroup order `l`) to `taceo-mpc-core`'s `FieldUint` trait (`U256`, `256 >= 251 + 2`), enabling native Rep3 `a2b` + batched `bit_inject_many` for exact `F_p → F_l` and `F_l → F_p` conversion with zero modular-reduction circuits. The freshly MPC-signed `(R8x, R8y, S)` passed both our BabyJubJub check (`S < l`, `S·BASE8 == R8 + h·(8·A)`) AND Railgun's real `EdDSAPoseidonVerifier` inside `01x02.circom`.

---

## 3. WAN Latency Projection (3 Independent Operators)

Because mTLS bandwidth is small (`~30 MB` total on 1 Gbps links ≈ `240 ms` serialization), **WAN wall time is completely dominated by `rounds × RTT`**:

| Deployment Topology | Assumed Inter-Operator RTT | Unmodified `co-circom -O0` (`17,437` rounds) | Custom Batched Rust `01x02` Witness + `co-groth16` (`~770` total rounds est.) |
| :--- | ---: | ---: | ---: |
| Localhost (measured) | `0.04 ms` | **`~0.86 s` compute / `1.95 s` wall** | `~0.25 s` |
| **Same-Metro Multi-Provider** (e.g., 3 operators in Ashburn or Frankfurt) | `1.5 ms` | **`~27 s`** *(shippable today!)* | **`~1.5 s`** |
| **Intra-Continent WAN** (e.g., US-East / US-Central / Canada) | `25 ms` | `~437 s` (`7.3 min`) | **`~19.5 s`** |
| **Inter-Continental WAN** (e.g., US-East / EU-West / EU-Central) | `80 ms` | `~1,396 s` (`23.3 min`) | **`~62 s`** |

**Key takeaway:** `co-groth16` itself is **4 rounds and 784 bytes** (`< 0.5 s` globally). The *only* WAN bottleneck is `circom-mpc-vm`'s scalar interpreter (`17,111` rounds).

---

## 4. Stage 3 — Arbitrum One Mainnet Foundry Fork Verification

Forked live Arbitrum One via `anvil --fork-url https://arb1.arbitrum.io/rpc` (**Chain ID `42161`, Block `535,169,917`**) and invoked Railgun's live production contract **`0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9`** directly via `cast call` / `cast estimate`:

| Verification Call on `0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9` | Proof Source | Result | Notes |
| :--- | :--- | :---: | :--- |
| `verifyProof(getVerificationKey(1, 2), π, inputs)` | Stage 1 `co-circom` `01x02` (`vectors.json`) | **`true`** | Live on-chain `ecAdd`/`ecMul`/`ecPairing` |
| `verifyProof(getVerificationKey(1, 2), π, inputs)` | Stage 2B **In-MPC EdDSA** + `co-circom` `01x02` | **`true`** | Fresh MPC-generated `(R8, S)` |
| `verifyProof(getVerificationKey(1, 2), π, inputs + 1)` | Negative control (`merkleRoot + 1`) | **`false`** | Confirms non-vacuous pairing check |
| `verify(Transaction)` with live Arbitrum `RelayAdapt` `BoundParams` (`chainID=42161`, `adaptContract=0x5aD95C537b002770a39dea342c4bb2b68B1497aA`, `unshield=1`, `boundParamsHash=24938694...9464`) | Stage 2B **In-MPC EdDSA** + `co-circom` `01x02` | **`true`** | **`341,685` gas**, **`0` reverts** |
| `verify(tamperedTransaction)` (`minGasPrice` `100000000 → 100000001`) | Negative control (alters on-chain `hashBoundParams`) | **`false`** | Confirms full `BoundParams` binding |

---

## 5. Compatibility Patches & Security Notes Before Building `neat-coprover`

1. **`-O0` + Static Wire Projection Map:** Precompute and embed the static `10,184`-entry wire index map from `01x02 -O0` to Railgun's `circom 2.0.6 -O2` `.sym` for every supported joinsplit shape (`01x02`, `02x02`, `01x01`) — or eliminate `circom-mpc-vm` entirely via a batched Rust Rep3 witness generator targeting the exact `circom 2.0.6` wire order.
2. **Size-1 Array Lookup Quirk in `co-circom v0.10.0`:** In `circom-mpc-vm/src/mpc_vm.rs:961`, size-1 circuit input arrays (`nullifiers[1]`, `randomIn[1]`, `valueIn[1]`, `leavesIndices[1]`) are looked up as scalar keys without `[0]`, whereas `co-circom split-input` serializes JSON arrays with `[0]`. In `neat-coprover`, construct `Rep3SharedInput` programmatically in Rust with the exact signal key names.
3. **`BabyJubFr` `FieldUint` Support in `taceo-mpc-core`:** Required 12 lines in `mpc-core/src/uint/field_uint.rs` (`MontConfig` for 251-bit subgroup order `l` + `impl_field_uint!(BabyJubFr, U256, widened)`). Cleanly upstreamable or maintainable as a tiny patch.
4. **Trust & Threat Model (Be Explicit):**
   - `REP3` is **honest-majority, semi-honest** (privacy holds against any **1-of-3** compromised operator; any **2 colluding operators** can reconstruct `spendingKey` / `npk` / `leafIndex`).
   - **Soundness against a 1-of-3 malicious operator:** A single Byzantine operator *cannot* forge a spend or redirect funds because `boundParamsHash` binds the exact recipient/RelayAdapt calldata and `RailgunSmartWallet.verify()` rejects any corrupted Groth16 proof. A single malicious party can only cause a detectable abort (DoS).
   - **PPOI Proof:** After the 1-hour Railgun PPOI standby, the same `co-circom` / `co-groth16` pipeline can also collaboratively prove Railgun's `03x03` POI circuit (which is also a standard Circom BN254 Groth16 circuit) if full zero-browser-interaction delayed exit is desired.
5. **Recommended Next Build Order (`neat-coprover`):**
   - **Phase 1 (Fastest Production MVP):** Stand up 3 independent `neat-coprover` daemons in **same-metro multi-provider** (`1–2 ms` RTT) running: Stage 2A (oblivious Arbitrum `Shield` scan + 2D tensor 65,536-leaf Merkle witness) → Stage 2B (in-MPC BabyJubJub EdDSA) → `co-circom -O0` (pre-compiled circuit cache so Circom compile isn't repeated per tx!) → static wire projection → `co-groth16` (`01x02.zkey`) → Waku Broadcaster submission. Expected wall time: **`~25 s`**, `< 150 MB` RAM/node.
   - **Phase 2 (Global WAN Scale):** Swap `circom-mpc-vm` for a batched Rust Rep3 `01x02` witness generator to allow 3 geographically distributed operators at `30+ ms` RTT with `< 20 s` latency.
