# Neat web app

Neat — Non-Custodial Solana ↔ Monero Wallet & Swap Terminal. Vite + TypeScript, no Solana JS dependencies (Wallet Standard +
wasm-built transactions). Monero keys live in an encrypted in-browser vault; XMR transactions are signed in a zero-network WebWorker.

```bash
npm ci
npm run wasm && npm run signer-wasm   # build the two wasm modules (needs wasm-bindgen-cli 0.2.130)
npm run typecheck && npx vitest run
npm run build                         # also generates strict CSP headers (see scripts/headers.mjs for CSP_* env vars)
```
Config: `VITE_AFFILIATE_THORNAME` (default `neat`), `VITE_AFFILIATE_BPS` (default `30`), `VITE_MEMOLESS_RELAY_URL`, `VITE_OTC_BOARD_URL`,
`VITE_XMR_PTLC_PROGRAM_ID`, `VITE_TURNSTILE_SITEKEY`.
