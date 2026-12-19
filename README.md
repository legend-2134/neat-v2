# Neat

**Native XMR on Solana. Straight, unfreezable, no wrappers.**

Neat — Non-Custodial Solana ↔ Monero Wallet & Swap Terminal. Swap native SOL and native XMR without anyone ever holding your
keys or your funds: no wrapped tokens, no custodian, no account to freeze.

## Two settlement rails
* **THORChain** (when its `XMR.XMR` pool is live): SOL → XMR with a single Solana transfer + memo; XMR → SOL via THORChain's
  memoless references, signed in your browser.
* **P2P OTC via the `xmr-ptlc` escrow**: an atomic swap between native XMR and native SOL. A Solana program holds the SOL in a
  PDA and releases it only against the Ed25519 secret that also unlocks the 2-of-2 Monero address. The state machine is
  specified and proven in Lean 4 (22 theorems, standard axioms only) and replayed byte-for-byte against the deployed program.

## Repository
| Path | What |
|---|---|
| `formal/` | Lean 4 spec, proofs, differential vectors (`./formal/check.sh`) |
| `programs/xmr-ptlc/` | Pinocchio SBPFv3 escrow program (20 KB) |
| `crates/xmr-core` | Monero keys/addresses, PoK handshake, output crypto (official Monero vectors), vault, journal, node RPC |
| `crates/xmr-signer-wasm` | In-browser CLSAG + Bulletproofs+ signer (monero-oxide), fail-closed single-request decoys |
| `crates/xmr-wasm`, `crates/thorchain-router`, `crates/rfq-engine` | Browser bindings, THORChain client/router, maker RFQ |
| `apps/web` | Neat web app (Vite + TypeScript) |
| `apps/memoless-relay` | Neat memoless relay (Cloudflare Worker) |
| `apps/otc-board`, `apps/maker-daemon` | Neat OTC offer board + maker daemon (zero custody) |
| `apps/swap-sim` | LiteSVM harness: Lean replay, red-team suite, end-to-end swaps |
| `scripts/` | `verify-all.sh` (every gate), `build-program.sh`, `thor-bootstrap/` |

Run everything: `./scripts/verify-all.sh`. Build state, audit notes and the go-live checklist are in `STATE.md`.
