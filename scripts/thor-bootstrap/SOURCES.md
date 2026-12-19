# thor-bootstrap: upstream sources

Every protocol fact this tool relies on, where it was checked, and what it said. Checked 2026-12-19.

Upstream repo: https://gitlab.com/thorchain/thornode

- `develop` = commit `c9c38916e841629154d282f49089aab8d7b932c4` (2026-12-18)
- tag `v3.22.0` = commit `ebd7af34944987f6535646036b7f2cea22fbc5ad`. Mainnet reports `application_version 3.22.0` and network `thorchain-1`, from `/cosmos/base/tendermint/v1beta1/node_info`.
- `x/thorchain/memo/memo_thorname.go` is byte-identical at both refs. Every other file below was read at `develop` c9c38916.

## THORName memo grammar

`x/thorchain/memo/memo_thorname.go` (`ParseManageTHORNameMemo`):

```
chain          := p.getChain(2, required)
addr           := p.getAddress(3, required)
owner          := p.getAccAddress(4, optional)
preferredAsset := p.getAsset(5, optional)
expire         := p.getInt64(6, optional, 0)
multiplier     := p.getInt64(7, optional, -1)   // PreferredAssetOutboundFeeMultiplier
```

So the memo is `~:NAME:CHAIN:ADDRESS:?OWNER:?PREFERRED_ASSET:?EXPIRE:?PREFERRED_ASSET_OUTBOUND_FEE_MULTIPLIER`. Field 7 exists, but it is **not** an affiliate bps value. It is the preferred-asset outbound fee multiplier.

- `x/thorchain/handler_manage_thorname.go`: `-1` means not provided (no change), `0` resets to the global default, and `>= 1` sets a custom value.
- `x/thorchain/types/msg_manage_thorname.go` `ValidateBasic` limits it to the range `-1..10000`.
- `proto/thorchain/v1/types/query_thorname.proto` describes it as the "custom multiplier for the outbound fee threshold for affiliate fee payouts". A preferred-asset swap of the accrued affiliate RUNE triggers once `rune > multiplier * outbound_fee`.
- `constants/constants_v1.go` sets `PreferredAssetOutboundFeeMultiplier: 100`. Live mimir `PREFERREDASSETOUTBOUNDFEEMULTIPLIER` is 200.
- Upstream examples of the same shape are in `test/regression/suites/affiliate-collector-payouts.yaml` (`~:few:THOR:{{a}}:{{a}}:BTC.BTC::1`) and `swaps/affiliates-preferred-asset.yaml` (`~:test:THOR:{{a}}::::400`).
- Name rule in the handler: `IsValidTHORName = ^[a-zA-Z0-9+_-]+$` and `len <= 30`. This tool is stricter (`^[a-zA-Z0-9-]{1,30}$`), per spec.
- On ownership change, the handler resets PreferredAsset, Aliases and the multiplier when `msg.Owner != tn.Owner`. Our OWNER is the signer, so no reset happens.

## THORName fees and expiry

- `handler_manage_thorname.go`:
  - A new name needs `coin.Amount > registrationFee`, strictly greater (`LTE` means "not enough funds").
  - `addBlocks = BlocksPerYear` (1 free year) plus `(amount - registrationFee) / feePerBlock`.
  - An existing name: `amount / feePerBlock` extends expiry. An amount of 0 is a pure alias or settings update.
- `x/thorchain/keeper/v1/keeper.go`:
  - `GetTHORNameRegisterFee` and `GetTHORNameRefBlockFee` use the constants `TNSRegisterFee` and `TNSFeePerBlock`.
  - When mimir `EnableUSDFees > 0`, they use the USD variants converted to RUNE instead.
  - `GetNativeTxFee` follows the same pattern, and `DeductNativeTxFeeFromAccount` charges it in the ante handler.
- `constants/constants_v1.go`: `TNSRegisterFee 10_00000000`, `TNSFeePerBlock 20`, `BlocksPerYear 5256000`, `NativeTransactionFee 2_000000`.
- Live `GET /thorchain/constants`: `TNSRegisterFee 1000000000`, `TNSFeePerBlock 20`, `BlocksPerYear 5256000`, `EnableUSDFees 0`, `NativeTransactionFee 2000000`.
- Live `GET /thorchain/network`: `tns_register_fee_rune "1000000000"`, `tns_fee_per_block_rune "20"`, `native_tx_fee_rune "2000000"`, `block_time_ms "6000"`. The tool reads these effective values.
- Live mimir: `THORNAMES 1`. The `SOL.SOL` pool is `Available`, which the handler requires for a preferred asset.
- The minimum deposit for an alias-only update on an existing name is **0**: upstream regression suites use `amount: "0"` for `~:few:BTC:...`. MsgDeposit and the deposit handler skip the transfer when the amount is zero.

## MsgDeposit / MsgSend

- `proto/thorchain/v1/types/msg_deposit.proto`: `MsgDeposit { repeated common.Coin coins = 1; string memo = 2; bytes signer = 3; bytes salt = 4; }`. Type URL `/types.MsgDeposit`, amino name `thorchain/MsgDeposit`. `salt` is a new optional field, max 64 bytes, and is left empty here.
- `proto/thorchain/v1/common/common.proto`:
  - `Asset { string chain = 1; string symbol = 2; string ticker = 3; bool synth = 4; bool trade = 5; bool secured = 6; }`
  - `Coin { Asset asset = 1; string amount = 2 (math.Uint); int64 decimals = 3; }`
- `proto/thorchain/v1/types/msg_send.proto`: `MsgSend { bytes from_address = 1; bytes to_address = 2; repeated cosmos.base.v1beta1.Coin amount = 3; }`. Type URL `/types.MsgSend`. `x/thorchain/handler_send.go` also accepts `/cosmos.bank.v1beta1.MsgSend`, gated by `BankSendEnabled` in `x/thorchain/ante.go`. This tool uses `/types.MsgSend`.
- `x/thorchain/types/msg_deposit.go` `ValidateBasic`:
  - exactly one coin, which must be native
  - memo of 250 bytes or fewer (`constants.MaxMemoSize = 250`)
  - memo passes `common.ValidateMemoCharacters`
- `common/memo.go` `ValidateMemoCharacters` rejects:
  - invalid UTF-8
  - NUL and every Cc character (U+0000–U+001F, U+007F–U+009F)
  - U+2028/U+2029, U+061C, U+200E/U+200F, U+202A–U+202E, U+2066–U+2069
- `x/thorchain/ante.go`:
  - only one deposit per tx (`rejectMultipleDepositMsgs`), so the 3 messages go in 3 sequential txs
  - `InfiniteGasDecorator`, so the gas limit is irrelevant
  - the native fee is deducted per message by `DepositAnteHandler` and `SendAnteHandler`
- Live `GET /cosmos/consensus/v1/params`: `block.max_gas = -1`. The fee coins in AuthInfo are left empty.

## HD path / prefixes

- `cmd/constants.go`: `THORChainCoinType = 931`, ``THORChainHDPath = `m/44'/931'/0'/0/0` ``.
- `cmd/cmd.go` uses prefix `thor`. `cmd/cmd_stagenet.go` uses `sthor` and `cmd/cmd_mocknet.go` uses `tthor`.
- Test vector:
  - `test/regression/cmd/config.go` defines `pigMnemonic = "pig "*23 + "quick"` and derives keys with `hd.Secp256k1.Derive()(m, "", cmd.THORChainHDPath)`.
  - `test/regression/suites/swaps/affiliates-preferred-asset.yaml` asserts `owner == addr_thor_pig == "tthor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjj07k4u"`.
  - The tool derives exactly this address with prefix `tthor`. The mainnet form is `thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve`.

## Solana inbound (bifrost)

- `bifrost/pkg/chainclients/solana/sol_scanner.go` `txInItem`:
  - It accepts exactly one SystemProgram Transfer (`data[0] == 2`, u64 LE lamports at `[4:12]`).
  - It reads the memo from an instruction whose program is `MemoProgramID`, taking `base58.Decode(instruction.Data)` as UTF-8.
  - It ignores other programs. Two or more transfers cause the tx to be rejected.
- `bifrost/pkg/chainclients/solana/types/program_id.go`: `MemoProgramID = MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr`.
- `sol_scanner.go` `convertLamportsToTHORChain`: `lamports / 10` (big.Int `Quo`, which floors).
- `common/chain.go` `DustThreshold`: SOL is `100_000` (0.001 SOL).
- There is no SOL router contract upstream. Live `GET /thorchain/inbound_addresses` SOL entry on 2026-12-19:
  `{"chain":"SOL","address":"DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA","halted":false,"global_trading_paused":false,"chain_trading_paused":false,"dust_threshold":"100000", ...}`. It has **no `router` field**.
- Live `GET /thorchain/quote/swap?from_asset=SOL.SOL&to_asset=THOR.RUNE&...` returns `inbound_address`, `memo` (for example `=:r:<thor1>:<limit>`), `expected_amount_out`, `expiry`, `fees{asset,affiliate,outbound,liquidity,total,slippage_bps,total_bps}`, `dust_threshold` and `recommended_min_amount_in`. It has no `router`.

## THORNode endpoints (live shapes)

- `GET /thorchain/thorname/{name}`:
  - If found, it returns 200 with `{name, expire_block_height, owner, preferred_asset, preferred_asset_swap_threshold_rune, affiliate_collector_rune, aliases[{chain,address}]}`. `preferred_asset_outbound_fee_multiplier` appears only when it is non-zero.
  - If not found, it returns HTTP 400 with `{"code":3,"message":"fail to fetch THORName: ... THORName doesn't exist: <name> ..."}`.
  - Expired names are treated as available when compared with `GET /thorchain/lastblock[0].thorchain`.
- `GET /cosmos/bank/v1beta1/balances/{addr}` returns `{balances:[{denom:"rune",amount}]}`.
- `GET /cosmos/auth/v1beta1/accounts/{addr}` returns `{account:{base_account|...:{address,account_number,sequence}}}`, or 404 if the account is unknown.
- `POST /cosmos/tx/v1beta1/txs` takes `{tx_bytes, mode:"BROADCAST_MODE_SYNC"}`. `GET /cosmos/tx/v1beta1/txs/{hash}` is used for inclusion. This path is used only with `--execute`, and was **not exercised** while building the tool.
- Base URLs:
  - `thornode.ninerealms.com` and `rpc.ninerealms.com`: NXDOMAIN on 2026-12-19.
  - `https://gateway.liquify.com/chain/thorchain_api` (primary) and `https://rest.cosmos.directory/thorchain` (verified fallback): both answer 200.
  - The fallback list treats DNS and transport errors, 5xx and 429 as "try next base".

## Library note

`@scure/base` is pinned to 2.2.0 through `overrides`. Versions 2.3.0 and later reject `limit=Infinity`, which `@cosmjs/encoding@0.39.0` `fromBech32` passes, and fail with `RangeError: limit: expected safe integer`.
