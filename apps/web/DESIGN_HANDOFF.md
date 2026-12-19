# Neat frontend handoff

## Integration map

`index.html` owns the shell and native dialogs. `src/style.css` owns layout, color, responsive behavior and state styling. `src/terminal.ts` owns the presentation state and exports the setters below. `src/main.ts` binds those views to existing services. Keep transaction construction, validation and signing in their respective modules.

The UI uses local assets and DOM nodes. Existing live features need their configured services. New route funding is gated until local word verification and a release-aware executor are available. Never present an estimated window as a scheduled transfer.

### Selector conventions

- Every static ID below also has the same `data-testid` after `mount`. For example, use `[data-testid="wallet-open"]`. Dynamic QR uses `qr`. Repeated elements use the data selectors listed below.
- Call `mount(onReset, exists, hooks)` with onDraftChange, onTabChange, onReview and onSendReview handlers once after parsing. The reset callback syncs the direction and invalidates quotes. Call `initialized(exists)` after WASM loads. `el(id)` and `field(id)` are typed DOM helpers.
- `[data-panel]` gives the dialog ID. Each dialog uses `#<id>-title`, `showModal()`, Escape and `[data-close]`. Native dialogs manage focus. `[data-icon]` selects local SVG glyphs. Token SVGs use static `template[data-coin]` elements. `#recipient-template` is cloned for each new row. Never interpolate provider data, addresses or remote text into HTML.
- Use `hidden` for conditional components, `.hidden` for existing backup and recovery hooks, `disabled` for unavailable actions, `.bad` for errors and `role=status` for progress. `.steps li[data-state]` supports active, done, error and an unset waiting state. Append supporting text as `.note`.

## Header and overlays

| View | Hooks and binding |
| --- | --- |
| Rail status | `#rails`, `#board-state`, `#pool-state`. Call `setBoard("Off" / "Configured" / "Live" / "Offline")` and `setPool("Checking" / "Live" / "Pending" / "Paused" / "Offline")`. Values in quotes are alternatives. Board status reflects the last search. Pool status refreshes on startup, network changes and quotes. |
| Vault drawer | `#wallet-open`, `#vault-label`, `#wallet-card`, `#vault-state`, `#wallet-status`. Call `setVault(false)` for creation, `setVault(true)` for locked, `setVault(true, address)` on unlock. `#pin`, `#vault-create`, `#vault-unlock` use the existing vault handlers. Keep the PIN out of route drafts and logs. |
| Receive and backup | `#vault-tools`, `#xmr-address`, `#copy`, `#xmr-received`, `#seed`, `#vault-backup`, `#backup`. The backup is the existing hex recovery export. Closing the disclosure or drawer clears the displayed key. LWS total received is historical. Only pass a spendable balance to `setBalance("XMR", value)`. |
| Standalone send | `#send-to`, `#send-amount`, `#sweep`, `#send-review`, `#send-note`. Sweep disables amount entry. The existing send flow uses `#send-confirm` for approval. |
| Solana | `#connect`, `#sol-label`, `#sol-card`, `#wallet-buttons [data-provider]`, `#sol-account`, `#sol-status`. Discovery shows Phantom, Solflare and Backpack only. Missing providers stay disabled. Call `setAccount(pubkey, balance?)` then update the balance after RPC reads. |
| Settings | `#settings` opens `#settings-card`. `#net` selects THORChain network. `#s-rpc`, `#s-lws`, `#s-node`, `#s-node-stagenet`, `#s-relay`, `#s-otc`, `#s-aff`, `#settings-error` bind to renderSettings and bindSettings. Valid changes auto-save. The affiliate defaults to neat · 30 bps. |

## Terminal

`selectTab("route" | "swap" | "book")` maps `#route-tab`, `#swap-tab`, `#book-tab` to `#route-card`, `#swap-card`, `#book-card`. Arrow keys change tabs. Keep aria-selected, tabIndex and hidden synchronized.

`[data-token]` takes source, target, pay or receive. `#tokens` contains `#token-list [data-asset]` buttons with aria-pressed selection. Routing supports SOL, USDC, BTC and ETH. Swap adds ZEC, LTC and XMR. `setBalance(token, value?)` expects an ungrouped decimal string in display units or undefined for unknown. Provide spendable amounts and recheck fees and reserves before execution.

### Private Route

The intermediate asset is always native XMR. The source and destination pickers support SOL, USDC, BTC and ETH. No other intermediate asset is selectable. Keep transaction execution out of the presentation module.

| Component | Contract |
| --- | --- |
| Draft | `terminal.routeDraft()` returns source, target, amount string, ordered recipients with address and integer percent, delay label, legacy holdMinutes and the complete funding plan. Use the funding object for all new work. A single numeric hold cannot represent random windows, Manual Park or confirmation policy. |
| Recipient editor | `#route-amount`, `#route-balance`, `#recipient-template`, `#recipients .recipient`, `[data-recipient]`, `[data-share]`, row remove button, `#add`, `#equal`, `#total`. Adding or removing a row redistributes whole percentages across 1–4 recipients. |
| Route preview | `#from-hop` and `#to-hop` flank the local Neat XMR vault. `setPreview(rail, eta, bps, feeLabel)` updates `#rail`, `#eta`, `#bps`. With affiliate enabled the label reads 0.20% / leg (0.40% total). Network and liquidity fees are separate. |
| Waiting state | `#rail-wait`, `#wait-title`, `#wait-note`, `#view-otc`. The button calls `selectTab("book")`. Only report zero offers after a verified board response. Missing configuration or failed reads leave availability unknown. A halted XMR pool keeps the OTC shortcut visible. |
| Review | `#review`, `#route-status`, `#summary`, `#review-body`, `#route-summary-note`, `#preflight`, `#route-execute`. The handler checks the draft snapshot after quote retrieval. An unavailable rail links to OTC. Native funding remains gated. |
| Progress | `#route-steps` uses step 0 for editing, 1 for source funding, 2 for vault receipt and 3 for recipient sweeps. Supply journal-backed progress via `setRoutes`. |

#### Delay and release policy

`src/funding.ts` owns the timing editor and display. `mountFunding(changed, viewBook)` runs inside `terminal.mount`. `refreshTiming()` updates `#timing`, `#delay-label`, `#delay-hint`, `#custom-label`, `#multi`, `#windows [data-window]` (one-based) and `#window-error`. `timingError()` blocks invalid plans. `planSummary(plan)` supplies text for review.

- `#delays [data-delay]` uses instant, short, medium, long, custom and park. Instant adds zero minutes after 10 confirmations. Short covers 30–120 minutes, medium 120–720 and long 720–1440. Custom reads whole minutes from `#minutes` and `#max-minutes`. Equal positive bounds give an exact delay.
- `fundingPlan()` returns preset, minMinutes, maxMinutes, stagger, release, windows, error and delay. Each window has earliest and latest minute offsets from 10 confirmations, or from manual release for park. Park has null bounds and disables auto. `#confirm-release` defaults to confirm. `#auto-release` opts into auto only while the tab is open.
- `#stagger` appears for 2–4 recipients and defaults on for delayed presets. The preview reserves 25 minutes between adjacent windows and divides remaining time among recipients. A short custom range requires an edit. Actual randomized targets, confirmation checks, notifications, slippage limits, timing persistence and execution belong to the future scheduler. Sample once within the windows and restore those targets on reload.
- `setLegMinimums([false, true, null])` accepts one result per recipient in order. True flags a leg below minimum, false means checked, null means unknown. `#minimum-warning` identifies each short leg and `#minimum-hint` explains missing quote limits. Draft edits clear stale checks. The UI catches splits rounded to zero source base units. Supply real net per-leg quote checks before enabling execution.

#### Backup gate

`#backup-check` and `#backup-label` open `#seed-check` via `openBackup()`. `#word-fields`, `#position-1`, `#position-2`, `#word-1`, `#word-2`, `#verify-words`, `#verify-note` and `#open-vault` provide the two-position challenge. Each opening selects distinct one-based positions from 1–25.

Call `setBackupVault(id, verifier)` on unlock using the active vault identity and a stable local verifier of type `(positions: readonly number[], answers: readonly string[]) => Promise<boolean>`. Clear it with `setBackupVault("")` on lock. `backupVerified()` caches success in memory for this active vault. Closing, changing vaults or switching verifier invalidates pending responses. Never log, transmit, persist or include answers in the draft. Do not supply the full seed to the UI.

Current WASM exports a hex recovery key and has no 25-word checker. The inputs stay disabled without a verifier. The legacy single timer can automatically continue into payout. The new funding UI therefore does not start it. Connect a compatible executor at `#route-execute` only after verifying the active vault, validating the full reviewed funding policy and getting explicit approval. Recheck these conditions in the executor.

### Swap

- `swapTokens()` returns pay and receive. `#amount`, `#pay-balance`, `#receive-balance`, `#estimate`, `[data-part="2"]` (HALF), `[data-part="1"]` (MAX) and `#dir` control the stack. Changing pair clears amount, destination mode and quote. `supported()` requires different assets. Quote and execution availability depend on the selected pair.
- `#vault-option` and `#local` default to the vault for XMR receipts. `syncDestination()` sets `#address`, `#destination-label` and `#dest`. `#external-option` and `#external` are for XMR funding only. External funding still requires the vault refund address.
- `#quote`, `#go`, `#pool-pill`, `#route-pill`, `#fees .row`, `#status` display quote availability, estimated net rate, costs and progress. Use resetQuote on changed inputs and setExecuting(boolean) during submission. Preserve the existing quote revision checks.
- `showQr(address, piconeros, seconds)` runs after external deposit preflight. It creates a detached image, loads a locally generated payment data URL and inserts `#qr` before `#status` only on load while the revision is current. Reset and expiry remove it. Never add a placeholder, static image or empty QR wrapper.
- The UI does not load third-party challenge scripts. Configuring a Turnstile site key stops the memoless flow with an explicit error. A production relay requiring that challenge needs a compatible first-party integration. The existing development token is for dev relays only. Keep the CSP generator unchanged.

### P2P OTC

`#size` takes XMR. `#refresh` requests matching signed offers from the configured board through loadOtc. `#otc`, `#otc-why`, `#otc-offers tbody`, `tr.best` and `button[data-offer]` render rates, bounds, confirmations, exact amounts, maker and Fill. Only the existing XMR seller flow is connected. Preserve signature verification and fill ranking. `#empty`, `#empty-title`, `#empty-note` and `#empty details` cover initial, unconfigured and zero-match states. The maker snippet opens CLI help.

Fill calls takeOtc. `setOtcActive(boolean)` drives the running badge and quote availability. `#otc-steps` maps TAKER_STEPS and stepState. `#otc-status` receives progress and errors.

### Activity and recovery

`#activity` and `#banner` open `#journal-card`. `#count` counts running OTC and active routes only. `#banner-label` counts pending journal records plus supplied route entries. `setPending(count)` uses the unlocked journal. Keep route entries out of that count if already passed to setRoutes.

Call `setRoutes([{ label, active, resume }], step, legs)` with journal-backed items only. Each resume callback owns navigation to the appropriate recovery view. `#routes button[data-active]` is rendered per entry. Pass `setRoutes([], 0)` when cleared. `#activity-note`, `#resume-card`, `#resume-list .resume-row`, `#resume-status` and `#journal` retain the existing PTLC inspection, recovery actions and pending journal view. Never infer a safe recovery action from a progress label.

#### Payouts and existing routes

Pass `setRoutes(entries, step, legs)` with the current journal snapshot. It forwards legs to `funding.setPayouts(legs)`. Empty entries clear both displays and stop the timer. `#banner-legs` shows compact status lines. Open the banner to manage `#release-panel`, `#release-legs [data-leg]`, `[data-countdown]`, `#release-note` and `#custody` in Activity.

Each `PayoutLeg` takes a required label and optional confirmations, releaseAtUnix (seconds), manual, auto, paused, status and three callbacks. Use status for separate stages such as awaiting funding. The clock computes remaining time from the absolute timestamp. It never initiates a transaction. Auto shows “Releases in” and confirmation mode shows “Confirm in”. Missing confirmation counts cannot enable spending. A slippage pause overrides readiness.

| Selector | Callback | UI prerequisites |
| --- | --- | --- |
| `[data-action="release"]` | release | At least 10 confirmations and no slippage pause |
| `[data-action="sweep"]` | sweep | At least 10 confirmations |
| `[data-action="cancel"]` | cancel | Cancel available from the route controller |

A missing callback disables that control. Handlers should open a review, validate current state and refresh the legs after success, failure or cancellation. The existing route records provide a shared timer and recipient state only. No confirmation counts, per-recipient timestamps or release callbacks are inferred.

`reviewLegacy(label, resume)` opens `#legacy-review`, `#legacy-label` and `#legacy-continue`. Existing funded routes may resume under the original policy only after explicit confirmation. Unfunded legacy records cannot start through Activity.

## Verification

Run `npm run build` and `npm test` inside apps/web. The existing build regenerates public/_headers and vercel.json. Use the project's current CSP_SERVICES, CSP_TURNSTILE and OTC_REWRITE_DEST environment to preserve configured origins and rewrites. Confirm the diff contains no generated configuration changes.

Check narrow screens, keyboard navigation, all dialogs, 1–4 recipients, invalid totals, custom delay, vault modes and unsupported pairs. Confirm no image is present at rest. Use controlled fixtures for live route progress, deposit expiry and recovery before enabling new transaction paths.
