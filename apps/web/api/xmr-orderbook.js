// Read-only Vercel serverless endpoint returning live auto-accepting BasicSwap DEX native XMR
// atomic-swap orderbook depth across LTC, ETH, and BTC (zero wrapped tokens, zero CEX APIs).
// Runs server-side to avoid browser CORS restrictions and caches 30s at Vercel Edge.

const ORDERBOOK_URL = "https://orderbook.basicswapdex.com/orderbook.json";
const ALLOWED_BRIDGES = new Set(["LTC", "ETH", "BTC"]);

export default async function handler(_req, res) {
  try {
    const upstream = await fetch(ORDERBOOK_URL, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(8_000),
    });
    if (!upstream.ok) {
      res.status(502).json({ error: `BasicSwap orderbook HTTP ${upstream.status}` });
      return;
    }
    const raw = await upstream.json();
    const list = Array.isArray(raw) ? raw : Array.isArray(raw?.offers) ? raw.offers : [];

    const pairs = {};
    for (const o of list) {
      if (!o || o.auto_accept_type !== 1) continue;
      const from = String(o.coin_from || "").toUpperCase();
      const to = String(o.coin_to || "").toUpperCase();
      const isBuyXmr = from === "XMR" && ALLOWED_BRIDGES.has(to);
      const isSellXmr = to === "XMR" && ALLOWED_BRIDGES.has(from);
      if (!isBuyXmr && !isSellXmr) continue;

      const amountFrom = Number(o.amount_from_str);
      const amountTo = Number(o.amount_to_str);
      const minBidFrom = Number(o.min_bid_amount_str);
      const rate = Number(o.rate);
      if (
        !Number.isFinite(amountFrom) ||
        amountFrom <= 0 ||
        !Number.isFinite(amountTo) ||
        amountTo <= 0 ||
        !Number.isFinite(rate) ||
        rate <= 0
      ) {
        continue;
      }

      const key = `${from}->${to}`;
      if (!pairs[key]) pairs[key] = [];
      pairs[key].push({
        offerId: String(o.msg_id || ""),
        coinFrom: from,
        coinTo: to,
        amountFrom,
        amountTo,
        minBidFrom: Number.isFinite(minBidFrom) && minBidFrom > 0 ? minBidFrom : 0,
        rate,
        amountNegotiable: Boolean(o.amount_negotiable),
        protocol: Number(o.swap_type) === 7 ? "evm_xmr_swap_1" : "xmr_swap_1",
        networks: Array.isArray(o.networks) ? o.networks : [],
      });
    }

    // Sort each pair best-rate-first for the taker:
    // - For XMR->BRIDGE (taker sends BRIDGE, receives XMR): lower BRIDGE/XMR `rate` is better for taker!
    // - For BRIDGE->XMR (taker sends XMR, receives BRIDGE): lower XMR/BRIDGE `rate` is better for taker!
    for (const key of Object.keys(pairs)) {
      pairs[key].sort((a, b) => a.rate - b.rate);
      // Keep top 25 best auto-accepting offers per pair to keep payload tiny & fast
      pairs[key] = pairs[key].slice(0, 25);
    }

    res.setHeader("Cache-Control", "public, s-maxage=30, stale-while-revalidate=120");
    res.status(200).json({
      source: "basicswap-dex",
      updatedAt: new Date().toISOString(),
      pairs,
    });
  } catch (e) {
    res.status(502).json({ error: String(e?.message || e) });
  }
}
