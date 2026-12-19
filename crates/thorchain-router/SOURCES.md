# Upstream sources

All endpoint paths, JSON field names, memo grammar and memoless rules in this crate were
taken from THORNode source at:

- Repository: https://gitlab.com/thorchain/thornode
- Branch `develop`, commit `c9c38916e841629154d282f49089aab8d7b932c4` (2026-12-18)
- Latest tag at the time: `v3.22.0` (`ebd7af34944987f6535646036b7f2cea22fbc5ad`)
- Live mainnet node reported `{"current":"3.22.3","querier":"3.22.0"}` (`/thorchain/version`)

Files relied on (paths at the commit above, `https://gitlab.com/thorchain/thornode/-/blob/c9c38916e841629154d282f49089aab8d7b932c4/<path>`):

| Topic | File |
| --- | --- |
| Endpoint paths + schemas (`Pool`, `InboundAddress`, `QuoteSwapResponse`, `QuoteFees`, `ReferenceMemoResponse`, `ReferenceMemoPreflightResponse`, `LastBlock`, mimir key) | `openapi/openapi.yaml` |
| Quote params / validation (refund required for XMR source, affiliate <= 1000 bps total, tolerance rules, 15 min expiry, `total_bps` formula) | `x/thorchain/querier_quotes.go` |
| Swap memo grammar, `DEST/REFUND`, `LIM/INTERVAL/QUANTITY` | `x/thorchain/memo/memo_swap.go`, `x/thorchain/memo/memo_parser.go`, `x/thorchain/memo/memo.go` |
| `REFERENCE:` / `r:` memo types | `x/thorchain/memo/memo_reference.go` |
| Memo size (250) | `constants/constants.go` (`MaxMemoSize`) |
| Memo character rules (CheckTx) | `common/memo.go` (`ValidateMemoCharacters`), `x/thorchain/types/msg_deposit.go` |
| Reference registration rules (XMR refund address required, HaltMemoless, TTL, cost) | `x/thorchain/handler_reference_memo.go`, `x/thorchain/types/msg_reference_memo.go`, `x/thorchain/types/type_reference_memo.go` |
| Amount -> reference extraction, same-block rule, usage limit | `x/thorchain/handler_observed_tx_helpers.go` (`ExtractReferenceFromAmount`, `lookupMemoFromReference`, `trackReferenceMemoUsage`) |
| Pre-flight / lookup queriers | `x/thorchain/querier_reference_memo.go` |
| Memoless defaults (`MemolessTxnTTL`=3600, `MemolessTxnRefCount`=99999, `MemolessTxnMaxUse`=1) | `constants/constants_v1.go`, `docs/mimir.md` |
| Mimir-over-constant resolution (`-1` = unset) | `x/thorchain/keeper/v1/keeper_config.go` |
| XMR 12 decimals, `RequiresExplicitRefundAddress`, dust thresholds (SOL 100000, XMR 10000, 1e8), THORChain ~6 s blocks | `common/chain.go` |
| XMR address forms accepted (mainnet 0x12 standard / 0x2a subaddress only, also on stagenet) | `common/xmr_address.go`, `common/address.go` |
| XMR piconero -> 1e8 floor (`/ 10000`) | `bifrost/pkg/chainclients/monero/scanner.go`, `client.go` |
| SOL inbound parsing (exactly one System transfer, SPL Memo `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`, `lamports / 10` floor, dust on floored value) | `bifrost/pkg/chainclients/solana/sol_scanner.go`, `bifrost/pkg/chainclients/solana/types/program_id.go` |
| Docs (source of dev.thorchain.org) | `docs/swap-guide/memoless-swaps.md`, `docs/concepts/memos.md`, `docs/mimir.md` |

Solana legacy-message layout is cross-checked byte-for-byte in `tests/solana_inbound.rs`
against `solana-message` 3.1.0 (`Message::new_with_blockhash(..).serialize()`), a
dev-dependency only.

# Live probe (read-only GETs, 2026-12-19)

- `https://thornode.ninerealms.com` and `https://stagenet-thornode.ninerealms.com`: **DNS
  NXDOMAIN** (the hosts no longer resolve; `ninerealms.com` itself does). Mainnet uses
  `https://gateway.liquify.com/chain/thorchain_api` as primary with
  `https://rest.cosmos.directory/thorchain` as verified secondary fallback (both 200 with CORS `*`).
  No reachable public stagenet THORNode was found (liquify stagenet path variants return 403).
- Mainnet `/thorchain/pools`: 45 pools, **no `XMR.XMR` pool**; `SOL.SOL` is `Available`.
- Mainnet `/thorchain/inbound_addresses`: **no `XMR` chain**; `SOL` present, not halted,
  not paused, `dust_threshold` "100000". `new_swaps_paused` is absent from the live
  response even though the develop-branch schema marks it required.
- Mainnet mimir: `HALTXMRCHAIN=1`, `HALTSCANNERXMR=1`, `HALTMEMOLESS=0`,
  `MEMOLESSTXNCOST=2000000`, `MEMOLESSTXNCOSTSLOPEBPS=10000`; constants
  `MemolessTxnTTL=3600`, `MemolessTxnRefCount=99999`, `MemolessTxnMaxUse=1` (plus a
  `MemolessTxnReuseDelay=43200` constant that no longer exists in develop source).
- `GET /thorchain/quote/swap?from_asset=SOL.SOL&to_asset=XMR.XMR..` -> HTTP 400
  `"failed to calculate min swap amount: fail to convert dest fee to src asset pool does not exist"`.
- The SOL vault address rotated between two probes minutes apart
  (`DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA` -> `553UZzgSqHLA9eTqhvefLFtmBqiGAAPo3yXRqmxgcMnj`),
  which is why `fresh_inbound` never caches.

# Fixtures (`tests/fixtures/`, real mainnet data via liquify, trimmed)

| File | Source GET |
| --- | --- |
| `mainnet_pools.json` | `/thorchain/pools` (SOL.SOL, BTC.BTC, ETH.ETH only) |
| `mainnet_inbound_addresses.json` | `/thorchain/inbound_addresses` (BTC, ETH, GAIA, SOL only) |
| `mainnet_quote_sol_btc.json` | `/thorchain/quote/swap?from_asset=SOL.SOL&to_asset=BTC.BTC&amount=100000000&destination=bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh&streaming_interval=1&streaming_quantity=0` |
| `mainnet_quote_sol_xmr_error.json` | `/thorchain/quote/swap?from_asset=SOL.SOL&to_asset=XMR.XMR&amount=100000000` (HTTP 400 body) |
| `mainnet_memo_check.json` | `/thorchain/memo/check/SOL.SOL/100012345` |
| `mainnet_memo_reference.json` | `/thorchain/memo/SOL.SOL/00001` |
| `mainnet_mimir_subset.json` | `/thorchain/mimir` (memoless / XMR / SOL / global halt keys only) |
| `mainnet_constants_memoless.json` | `/thorchain/constants` (`Memoless*` int values + `block_time_ms`) |
| `mainnet_lastblock.json` | `/thorchain/lastblock` (BTC, SOL only) |

XMR pools / XMR inbound records used in tests are built in `tests/common/mod.rs`
(`synthetic_*`) from the real SOL records, because mainnet has none.

# Non-upstream contracts

THORNode exposes no HTTP endpoint that registers a reference memo (registration is a
signed THORChain tx paying RUNE: `MsgDeposit` with `REFERENCE:ASSET:MEMO`, or
`MsgReferenceMemo`). `RelayServiceRegistrar` and `WhitelabelRegistrar` therefore target
the JSON contracts documented on those types; they are mock-tested only.
