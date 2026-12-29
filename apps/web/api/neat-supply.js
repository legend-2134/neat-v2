// Read-only Vercel serverless endpoint returning live on-chain `$Neat` SPL token supply & burned amount.
// Runs server-side (no browser Origin CORS/403 restriction) and caches 60s at Vercel Edge.

const NEAT_MINT = "62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX";
const INITIAL_SUPPLY = 1_000_000_000;
const SOLANA_RPC = "https://api.mainnet-beta.solana.com";

export default async function handler(_req, res) {
  try {
    const rpcRes = await fetch(SOLANA_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "getTokenSupply",
        params: [NEAT_MINT],
      }),
      signal: AbortSignal.timeout(8_000),
    });
    if (!rpcRes.ok) {
      res.status(502).json({ error: `Solana RPC HTTP ${rpcRes.status}` });
      return;
    }
    const j = await rpcRes.json();
    const cur = Number(j?.result?.value?.uiAmountString ?? j?.result?.value?.uiAmount ?? NaN);
    if (!Number.isFinite(cur) || cur <= 0) {
      res.status(502).json({ error: "Invalid supply response" });
      return;
    }
    const burned = Math.max(0, INITIAL_SUPPLY - cur);
    res.setHeader("Cache-Control", "public, s-maxage=60, stale-while-revalidate=300");
    res.status(200).json({
      mint: NEAT_MINT,
      initialSupply: INITIAL_SUPPLY,
      currentSupply: cur,
      burned,
    });
  } catch (e) {
    res.status(502).json({ error: String(e?.message || e) });
  }
}
