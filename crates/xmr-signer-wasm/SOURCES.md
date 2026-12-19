# Sources

All upstream code below was read, not vendored. Nothing from it is copied verbatim except
constants.

## Monero (`monero-project/monero`, commit `ac5ef17c0a7e0a857e8ee3a575487d5108469190`, master as of 2026-12-18)

`src/wallet/wallet2.cpp`:

| Lines | What | Used for |
|---|---|---|
| 143-145 | `SEGREGATION_FORK_HEIGHT` = 99999999 on every network | no pre/post-fork buckets apply, so every rct pick is plain gamma |
| 152-153 | `GAMMA_SHAPE 19.28`, `GAMMA_SCALE (1/1.61)` | `decoys::GAMMA_SHAPE/SCALE` |
| 162-163 | `DEFAULT_UNLOCK_TIME` (10 * 120 s), `RECENT_SPEND_WINDOW` (15 * 120 s) | `GammaPicker::pick` |
| 1091-1105 | `gamma_picker` constructor: year window, `end`, `num_rct_outputs`, `average_output_time` | `GammaPicker::new` |
| 1109-1156 | `gamma_picker::pick` (exp of gamma, unlock shift, recent window, `lower_bound`, uniform in block) | `GammaPicker::pick` |
| 4587-4625 | `get_rct_distribution` (amount 0, `from_height = 0`) | `OutputDistribution::request_json` |
| 9750-9775 | `tx_add_fake_output` (skip locked, non-main-subgroup key/mask) | our checks, made fail-closed |
| 9958, 9999 | `base_requested_outputs_count = (mixin + 1) * 1.5 + 1`, `+ 60 - 10` for rct = 75 | `REQUESTED_PER_INPUT` |
| 10068, 10153-10196 | real output first, then gamma picks until 75, dedup via `seen_indices` | `DecoyRequest::new` |
| 10269-10271 | sort the request section | batch sorting |
| 10340-10358 | real output must come back with our key + commitment, unlocked | `Error::RealOutputMismatch` |
| 10395-10411 | rings filled from the secret picking order | `DecoyRequest::select` |

`src/cryptonote_config.h`: `CRYPTONOTE_MINED_MONEY_UNLOCK_WINDOW 60` (l.41),
`CRYPTONOTE_DEFAULT_TX_SPENDABLE_AGE 10` (l.46), `DIFFICULTY_TARGET_V2 120` (l.77).

`src/rpc/core_rpc_server_commands_defs.h` l.502-595: `/get_outs` request
(`outputs: [{amount, index}]`, `get_txid`) and `outkey` reply (`key`, `mask`, `unlocked`,
`height`, `txid`; no index field). `src/rpc/core_rpc_server.cpp` l.630-670 (`on_get_outs`,
restricted RPC limit `MAX_RESTRICTED_GLOBAL_FAKE_OUTS_COUNT 5000`, l.64).
`src/rpc/rpc_handler.cpp` l.14-23: with `cumulative: true` the distribution is returned as
absolute cumulative counts including `base`.

### Where this crate deliberately differs from wallet2

- **Gamma parameter wording.** wallet2 builds `std::gamma_distribution(shape, scale)` with
  scale = 1/1.61 (rate 1.61). The phase spec says "rate = 1/1.61"; that number is the scale.
  wallet2 semantics are implemented (`rand_distr::Gamma::new(19.28, 1/1.61)`).
- **Fail-closed reply handling.** wallet2 silently skips locked or non-main-subgroup decoys and
  retries the whole `get_outs` up to 3 times on a sanity-check failure. Here any locked entry,
  any invalid/identity/torsioned key or mask, a short/long/empty reply, height disagreement,
  non-OK status or `untrusted: true` aborts the transaction with zero retries.
- **Order check.** monerod's JSON reply carries no indices, so ordering is checked by heights:
  the distribution fixes the block of every requested global index, and each reply entry's
  `height` must equal it. Swaps of two outputs from the same block are not detectable this way
  (and don't change which block a member comes from). An `index` field, if a proxy adds one,
  must match exactly.
- **One batch for all inputs.** wallet2 sends per-input sorted sections; here the union of all
  inputs' candidates is deduplicated and sorted into one request.
- **Sparse chains.** wallet2 pads with duplicates when fewer than 75 outputs exist; here that is
  `Error::InsufficientOutputs`. Draws are capped (100k per input) to bound hostile inputs.
- **Windowed distributions.** With `from_height > 0`, picks landing before the window are
  redrawn (wallet2 always uses the full range); the year-long average window still matches if
  the window covers at least 262,801 blocks.
- **No ringdb.** wallet2 reuses a previously recorded ring for an output that was spent on
  another fork; this signer has no persistent ring database.

## monero-oxide (crates.io)

`monero-wallet 0.2.0` (`default-features = false, features = ["std"]`, no RPC, no multisig) and
its tree: `monero-oxide 0.1.0`, `monero-clsag 0.1.0`, `monero-bulletproofs 0.1.0`,
`monero-ed25519 0.1.0`, `monero-address 0.1.0`, `monero-interface 0.2.0`. Repository:
<https://github.com/monero-oxide/monero-oxide>. Used: `SignableTransaction` (CLSAG + BP+
signing, fee from weight, change), `OutputWithDecoys::read` to bind our rings, `Transaction`,
`Clsag::verify`, `Bulletproof::verify`, `Extra`. The library's own async `OutputWithDecoys::new`
decoy selection is not used: it issues several RPC calls and retries, which this design forbids.
