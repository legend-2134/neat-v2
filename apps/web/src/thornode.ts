// THORNode fetch layer: base-URL fallback (transport error / 429 / 5xx) and a
// <= 1 req/s limiter on /thorchain/quote/swap. Paths and parsing come from wasm.

export interface ThorResponse { status: number; body: string; base: string }

let lastQuoteAt = 0;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export async function thorGet(bases: string[], path: string, fetchImpl: typeof fetch = fetch): Promise<ThorResponse> {
  if (path.startsWith("/thorchain/quote/")) {
    const wait = lastQuoteAt + 1000 - Date.now();
    if (wait > 0) await sleep(wait);
    lastQuoteAt = Date.now();
  }
  let lastErr = "no THORNode base URL configured";
  for (const base of bases) {
    try {
      const r = await fetchImpl(base.replace(/\/$/, "") + path, { headers: { accept: "application/json" } });
      const body = await r.text();
      if (r.status === 429 || r.status >= 500) {
        lastErr = `${base}: HTTP ${r.status}`;
        continue;
      }
      return { status: r.status, body, base };
    } catch (e) {
      lastErr = `${base}: ${(e as Error).message}`;
    }
  }
  throw new Error(`all THORNode endpoints failed (${lastErr})`);
}

/** THORNode error bodies look like {"code":3,"message":"..."}; fall back to raw text. */
export function errorMessage(body: string): string {
  try {
    const j = JSON.parse(body);
    return j.message ?? j.error ?? body;
  } catch {
    return body.slice(0, 200);
  }
}
