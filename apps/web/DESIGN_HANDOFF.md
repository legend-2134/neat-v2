# Neat frontend handoff

## Integration map

`index.html` owns the shell and native dialogs. `src/style.css` owns layout, color, responsive behavior and state styling. `src/terminal.ts` owns the presentation state and exports the setters below. `src/main.ts` binds those views to existing services. Keep transaction construction, validation and signing in their respective modules.

The interface renders without asset requests to third parties. Existing live data and transactions still need configured services. The only enabled swap pair is SOL ↔ XMR. Private routes, other swap pairs and standalone vault sends need execution adapters. Preview actions never broadcast. Unknown balances use an em dash. The route preview starts with the proposed THORChain rail and affiliate rate. It does not establish availability, total cost or finality.

### Selector conventions

- Every static ID below also has the same `data-testid` after `mount`. For example, use `[data-testid="wallet-open"]`. Dynamic QR uses `qr`. Repeated elements use the data selectors listed below.
- Call `mount(onReset, exists)` once after parsing. The reset callback syncs the direction and invalidates quotes. Call `initialized(exists)` after WASM loads. `el(id)` and `field(id)` are typed DOM helpers.
- `[data-panel]` gives the dialog ID. Each dialog uses `#<id>-title`, `showModal()`, Escape and `[data-close]`. Native dialogs manage focus. `[data-icon]` selects local SVG glyphs. Token SVGs are local constants. Never interpolate provider data, addresses or remote text into HTML.
- Use `hidden` for conditional components, `.hidden` for existing backup and recovery hooks, `disabled` for unavailable actions, `.bad` for errors and `role=status` for progress. `.steps li[data-state]` supports active, done, error and an unset waiting state. Append supporting text as `.note`.

## Header and overlays

| View | Hooks and binding |
| --- | --- |
| Rail status | `#rails`, `#board-state`, `#pool-state`. Call `setBoard("Off" / "Configured" / "Live" / "Offline")` and `setPool("Checking" / "Live" / "Pending" / "Paused" / "Offline")`. Values in quotes are alternatives. Board status reflects the last search. Pool status refreshes on startup, network changes and quotes. |
| Vault drawer | `#wallet-open`, `#vault-label`, `#wallet-card`, `#vault-state`, `#wallet-status`. Call `setVault(false)` for creation, `setVault(true)` for locked, `setVault(true, address)` on unlock. `#pin`, `#vault-create`, `#vault-unlock` use the existing vault handlers. Keep the PIN out of route drafts and logs. |
| Receive and backup | `#vault-tools`, `#xmr-address`, `#copy`, `#xmr-received`, `#seed`, `#vault-backup`, `#backup`. The backup is the existing hex recovery export. Closing the disclosure or drawer clears the displayed key. LWS total received is historical. Only pass a spendable balance to `setBalance("XMR", value)`. |
| Standalone send | `#send-to`, `#send-amount`, `#sweep`, `#send-review`, `#send-note`. Sweep disables amount entry. Replace the preview handler in mount with validated review and explicit approval when available. |
| Solana | `#connect`, `#sol-label`, `#sol-card`, `#wallet-buttons [data-provider]`, `#sol-account`, `#sol-status`. Discovery shows Phantom, Solflare and Backpack only. Missing providers stay disabled. Call `setAccount(pubkey, balance?)` then update the balance after RPC reads. |
| Settings | `#settings` opens `#settings-card`. `#net` selects THORChain network. `#s-rpc`, `#s-lws`, `#s-node`, `#s-node-stagenet`, `#s-relay`, `#s-otc`, `#s-aff`, `#settings-error` bind to renderSettings and bindSettings. Valid changes auto-save. The affiliate defaults to neat · 30 bps. |

## Terminal

`selectTab("route" | "swap" | "book")` maps `#route-tab`, `#swap-tab`, `#book-tab` to `#route-card`, `#swap-card`, `#book-card`. Arrow keys change tabs. Keep aria-selected, tabIndex and hidden synchronized.

`[data-token]` takes source, target, pay or receive. `#tokens` contains `#token-list [data-asset]` buttons with aria-pressed selection. Routing supports SOL, USDC, BTC and ETH. Swap adds ZEC, LTC and XMR. `setBalance(token, value?)` expects an ungrouped decimal string in display units or undefined for unknown. Provide spendable amounts and recheck fees and reserves before execution.

### Private Route

1. Read `routeDraft()` for source, target, amount string, delay label, numeric holdMinutes and recipients as an ordered array of address and integer percent. Inputs are `#route-amount`, `#route-balance`, `#recipients .recipient`, `[data-recipient]`, `[data-share]` and the row remove button. `#add`, `#equal` and `#total` manage 1–4 recipients. Adding or removing redistributes whole percentages. `#review` checks positive amounts, nonempty addresses, percentages totaling 100 and custom timing. Validate addresses, network, precision and dust separately before quoting.
2. `#timing`, `#delay-label`, `#delays [data-delay]`, `#custom-label`, `#minutes` control Instant, 15m, 1h and Custom. Custom uses whole minutes.
3. `#from-hop` and `#to-hop` flank the local vault. Call `setPreview(rail, eta, bps)` with a label such as THORChain Native, P2P OTC or ZEC Live Rail, a formatted ETA and numeric affiliate basis points. This updates `#rail`, `#eta`, `#bps`. Replace stale estimates on draft edits. `#route-status` shows validation, `#summary` and `#review-body` show the draft.
4. Bind the journal through `setRoutes(entries, step)` below. `#route-steps` locks editing during an active route. Step 0 hides progress, 1 locks source, 2 confirms vault receipt and 3 sweeps to destinations. Advance only on confirmed backend events.

### Swap

- `swapTokens()` returns pay and receive. `#amount`, `#pay-balance`, `#receive-balance`, `#estimate`, `[data-part="2"]` (HALF), `[data-part="1"]` (MAX) and `#dir` control the stack. Changing pair clears amount, destination mode and quote. `supported()` gates the existing two directions. Extend the quote and execution adapters before enabling more pairs.
- `#vault-option` and `#local` default to the vault for XMR receipts. `syncDestination()` sets `#address`, `#destination-label` and `#dest`. `#external-option` and `#external` are for XMR funding only. External funding still requires the vault refund address.
- `#quote`, `#go`, `#pool-pill`, `#route-pill`, `#fees .row`, `#status` display quote availability, estimated net rate, costs and progress. Use resetQuote on changed inputs and setExecuting(boolean) during submission. Preserve the existing quote revision checks.
- `showQr(address, piconeros, seconds)` runs after external deposit preflight. It creates a detached image, loads a locally generated payment data URL and inserts `#qr` before `#status` only on load while the revision is current. Reset and expiry remove it. Never add a placeholder, static image or empty QR wrapper.
- The UI does not load third-party challenge scripts. Configuring a Turnstile site key stops the memoless flow with an explicit error. A production relay requiring that challenge needs a compatible first-party integration. The existing development token is for dev relays only. Keep the CSP generator unchanged.

### P2P OTC

`#size` takes XMR. `#refresh` requests matching signed offers from the configured board through loadOtc. `#otc`, `#otc-why`, `#otc-offers tbody`, `tr.best` and `button[data-offer]` render rates, bounds, confirmations, exact amounts, maker and Fill. Only the existing XMR seller flow is connected. Preserve signature verification and fill ranking. `#empty`, `#empty-title`, `#empty-note` and `#empty details` cover initial, unconfigured and zero-match states. The maker snippet opens CLI help.

Fill calls takeOtc. `setOtcActive(boolean)` drives the running badge and quote availability. `#otc-steps` maps TAKER_STEPS and stepState. `#otc-status` receives progress and errors.

### Activity and recovery

`#activity` and `#banner` open `#journal-card`. `#count` counts running OTC and active routes only. `#banner-label` counts pending journal records plus supplied route entries. `setPending(count)` uses the unlocked journal. Keep route entries out of that count if already passed to setRoutes.

Call `setRoutes([{ label, active, resume }], step)` with journal-backed items only. Each resume callback owns navigation to the appropriate recovery view. `#routes button[data-active]` is rendered per entry. Pass `setRoutes([], 0)` when cleared. `#activity-note`, `#resume-card`, `#resume-list .resume-row`, `#resume-status` and `#journal` retain the existing PTLC inspection, recovery actions and pending journal view. Never infer a safe recovery action from a progress label.

## Verification

Run `npm run build` and `npm test` inside apps/web. The existing build regenerates public/_headers and vercel.json. Use the project's current CSP_SERVICES, CSP_TURNSTILE and OTC_REWRITE_DEST environment to preserve configured origins and rewrites. Confirm the diff contains no generated configuration changes.

Check narrow screens, keyboard navigation, all dialogs, 1–4 recipients, invalid totals, custom delay, vault modes and unsupported pairs. Confirm no image is present at rest. Use controlled fixtures for live route progress, deposit expiry and recovery before enabling new transaction paths.
