# Neat memoless relay

Cloudflare Worker that registers THORChain memoless references for Neat XMR → SOL swaps, paying the RUNE fee from a dedicated
hot wallet (`RELAY_MNEMONIC`, set via `wrangler secret`; never the THORName owner wallet). The swap memo, including Neat's affiliate tag,
is built server-side. Guards: Turnstile, per-IP rate limit, daily RUNE cap, strict address validation, and refusal before spending
RUNE whenever THORChain's XMR chain is unavailable.

```bash
npm ci && npx tsc --noEmit && npx vitest run
# deploy (not done): npx wrangler secret put RELAY_MNEMONIC; npx wrangler secret put TURNSTILE_SECRET; npx wrangler deploy
```
Env: `AFFILIATE_THORNAME` (`neat`), `AFFILIATE_BPS` (`30`), `MEMOLESS_DEPOSIT_RUNE_1E8` (`0`), `MAX_DAILY_RUNE_1E8`, `CORS_ALLOWED_ORIGINS`, `THORNODE_API_BASES` (Liquify primary, `rest.cosmos.directory/thorchain` fallback).
