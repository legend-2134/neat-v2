# NEAT v2 engineering review

**Release recommendation — hold pending control verification.** This review covers the working tree based on 3358409, with emphasis on NeatV2, web screening, exports and local tests. It excludes the legacy v1 proofs, live deployment verification and legal certification.

## What the proofs establish

Run `./formal/NeatV2/check.sh` with Lean 4.37.1. A fresh build passed all 20 named theorems. The gate rejects warnings and checks each named theorem's axiom report against propext, Classical.choice and Quot.sound. No theorem statements needed changes.

| Evidence | Scope and remaining assumption |
| --- | --- |
| Conservation, RailgunSolvency, MayanMath | Natural-number arithmetic under each theorem's bounds. The overflow theorem covers one product up to 5,000 USDC and 18 feed decimals. Check deployed parameters, oracle freshness and token behavior separately. |
| StateMachine, MultiSplit | Reachable states obey the specified transition guards. PPOI status is an input. The proofs cannot establish provider accuracy, freshness, runtime guard enforcement or eventual refunds. |
| MultiSplit, AnyAmount | Conservation, schedules and size under modeled assumptions. A smaller individual leg does not establish anonymity. The size bound assumes the modeled encoding and fixed overhead. |

## Release evidence still needed

1. **Sender coverage.** In `apps/web/src/v2/ui.ts`, only Wallet Connect calls the source screening function. A refund address cannot identify the actual funder. Demonstrate authoritative enforcement tied to the actual source and transaction for each ingress path, including direct submissions. Keep unsupported paths out of releases that require this control. Test blocked, unavailable and changed-source cases before accepting funds.
2. **Provider and policy.** Set VITE_COMPLIANCE_API_URL to a reviewed HTTPS service and include its origin alongside all relay origins in CSP_SERVICES at build time. Confirm CORS and availability in a browser. The client requires HTTP 200, boolean allowed=true, no error field, optional flagged/sanctioned values strictly false and optional risk low or clean. Timeout is ten seconds. Verify the provider's schema, list provenance, refresh process, decision records and escalation procedure. The bundled denylist has no documented currency.
3. **PPOI and deployment.** Compare deployed hashes, attestation and configuration with reviewed sources. Exercise stale, unavailable, pending, blocked and clean responses through settlement and recovery. Record decision timestamps, policy versions and outcomes with access controls. Review exception handling and retention with the responsible compliance owner.
4. **Exports.** Check both downloads in a browser with synthetic transfers. The private backup contains plaintext secrets. Never attach it or legacy combined receipts to a review ticket. The unsigned summary contains sensitive wallet data and a client approval marker. It cannot independently establish clearance, settlement, tax treatment or all multi-wallet payouts.
5. **Operating scope.** Document jurisdictions, operators, custody and control responsibilities. Obtain qualified review of applicable obligations and sign-off before making regulatory claims.

## Local test evidence

- Web typecheck and Vitest passed with 98 tests passing and one skipped. Production build requires explicit service origins to preserve the intended connection policy.
- Foundry offline passed 11 EVM and 8 Sapphire tests using `forge test --offline --no-match-test '(?i)fork'` in each contract directory. Four live fork tests were excluded.
- Rust library tests using `cargo test --locked --offline -p PACKAGE --lib` passed 19 for neat-rofl and 7 for neat-coprover. Four tests failed when the sandbox denied socket binding. Rerun the RPC failover, appd, claim/complete and three-party mTLS tests on a socket-enabled runner. Live network checks were disabled.
