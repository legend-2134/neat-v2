// Generates the strict security headers (Vercel vercel.json + Cloudflare/Netlify _headers)
// from explicit origin allowlists. No wildcards, no third-party scripts or CDNs.
//   CSP_SOLANA_RPC   comma-separated Solana RPC origins
//   CSP_THORNODE     comma-separated THORNode API origins
//   CSP_MONERO       comma-separated Monero node / LWS origins (kept separate from Solana)
//   CSP_ZK_RAIL      comma-separated ZK Rail origins (deBridge DLN, Mayan Swift, Railgun PPOI/IPFS/QuickSync, Arb/Eth RPCs)
//   OTC_REWRITE_DEST optional HTTPS origin to proxy /api/otc/:path* to in vercel.json
//   CSP_SERVICES     comma-separated relay / OTC board origins. The P2P OTC rail fetches
//                    {VITE_OTC_BOARD_URL or the Settings URL}/api/otc/*, so that board's origin
//                    MUST be listed here, e.g.
//                    CSP_SERVICES=https://relay.example,https://otc.example npm run build
//                    (the board sets no CORS headers: serve it same-origin behind your proxy, or
//                    in dev set OTC_BOARD_PROXY so vite proxies /api/otc, see vite.config.ts)
import { writeFileSync, mkdirSync } from "node:fs";

const list = (v, d) => (process.env[v] ?? d).split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
const origin = (u) => {
  const x = new URL(u);
  if (x.protocol !== "https:" && x.hostname !== "localhost" && x.hostname !== "127.0.0.1") throw new Error(`${u}: https required`);
  return x.origin;
};
const solana = list("CSP_SOLANA_RPC", "https://api.mainnet-beta.solana.com,https://solana-rpc.publicnode.com,https://solana.drpc.org").map(origin);
const thor = list("CSP_THORNODE", "https://gateway.liquify.com,https://rest.cosmos.directory").map(origin);
const monero = list("CSP_MONERO", "https://node.sethforprivacy.com,https://mainnet.xmr.kernal.eu:18089,https://stagenet.xmr.kernal.eu:38089").map(origin);
const defaultZkRail = [
  // Keyless Leg 1 parallel bridges: NEAR Intents 1Click, LI.FI & deBridge DLN
  "https://1click.chaindefuser.com",
  "https://li.quest",
  "https://dln.debridge.finance",
  // Mayan Swift quote, explorer, gas, and relayer APIs
  "https://price-api.mayan.finance",
  "https://explorer-api.mayan.finance",
  "https://gas-estimate.mayan.finance",
  "https://swift-relayer-api.mayan.finance",
  "https://relayer-api.mayan.finance",
  // Railgun PPOI aggregator, QuickSync Subsquid indexer, and lazy IPFS Groth16 artifacts
  "https://ppoi.fdi.network",
  "https://rail-squid.squids.live",
  "https://ipfs-lb.com",
  // Waku DNS-over-HTTPS peer discovery (ENR tree resolution)
  "https://cloudflare-dns.com",
  "https://dns.google",
  // Verified Arbitrum, Ethereum & Oasis Sapphire public failover RPCs
  "https://arb1.arbitrum.io",
  "https://arbitrum-one-rpc.publicnode.com",
  "https://arbitrum.drpc.org",
  "https://ethereum-rpc.publicnode.com",
  "https://eth.drpc.org",
  "https://sapphire.oasis.io",
  "https://1rpc.io",
  "https://testnet.sapphire.oasis.io",
  "https://nexus.oasis.io",
  "https://testnet.nexus.oasis.io",
  // Verified Neat v2.5.1 burned-admin Intel TDX ROFL enclave replicas
  "https://p8080.m369.opf-mainnet-rofl-55.rofl.app",
  "https://p8080.m370.opf-mainnet-rofl-55.rofl.app",
  // Verified Neat v3.6 Post-Quantum Native Monero Intel TDX ROFL enclave
  "https://p8080.m372.opf-mainnet-rofl-55.rofl.app",
  // Verified Neat v4.3 Zcash Ironwood Intel TDX ROFL enclave + Jupiter live quote API
  "https://p8080.m374.opf-mainnet-rofl-55.rofl.app",
  "https://lite-api.jup.ag",
].join(",");
const zkRail = list("CSP_ZK_RAIL", defaultZkRail).map(origin);
const services = list("CSP_SERVICES", "").map(origin);
const otcRewriteDest = process.env.OTC_REWRITE_DEST ? origin(process.env.OTC_REWRITE_DEST) : "";
const overlap = monero.filter((m) => solana.some((s) => new URL(s).host === new URL(m).host));
if (overlap.length) throw new Error(`Monero origins must not share a host with Solana RPC: ${overlap.join(", ")}`);
const thorSolOverlap = thor.filter((t) => monero.some((m) => new URL(m).host === new URL(t).host));
if (thorSolOverlap.length) throw new Error(`Monero origins must not share a host with THORNode: ${thorSolOverlap.join(", ")}`);

// Turnstile (relay anti-abuse) is the only third-party origin, and only when opted in.
const turnstile = process.env.CSP_TURNSTILE === "1" ? " https://challenges.cloudflare.com" : "";

const connectOrigins = Array.from(new Set([...solana, ...thor, ...monero, ...zkRail, ...services]));

export const csp = [
  "default-src 'self'",
  `script-src 'self' 'wasm-unsafe-eval'${turnstile}`,
  `frame-src${turnstile || " 'none'"}`,
  "worker-src 'self' blob:",
  "style-src 'self' https://fonts.googleapis.com",
  "img-src 'self' data:",
  "font-src 'self' https://fonts.gstatic.com",
  `connect-src 'self' ${connectOrigins.join(" ")}`.trim(),
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
].join("; ");

const headers = {
  "Content-Security-Policy": csp,
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Embedder-Policy": "require-corp",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
};

// OFAC comprehensively sanctioned ISO-3166-1 alpha-2 country codes & sanctioned Ukraine regions
// (43 = Crimea, 40 = Sevastopol, 14 = Donetsk, 09 = Luhansk). Rewrites to `/api/blocked` (HTTP 451)
// at the Vercel Edge with zero cold-start overhead for non-restricted visitors.
export const GEOBLOCK_COUNTRY_REGEX = "(?i)^(CU|IR|KP|SY|RU|BY)$";
export const GEOBLOCK_UA_REGION_REGEX = "(?i)^(43|40|14|09)$";

if (process.argv[1]?.endsWith("headers.mjs")) {
  mkdirSync("public", { recursive: true });
  writeFileSync("public/_headers", "/*\n" + Object.entries(headers).map(([k, v]) => `  ${k}: ${v}`).join("\n") + "\n");
  const geoRewrites = [
    {
      source: "/((?!api/blocked).*)",
      has: [{ type: "header", key: "x-vercel-ip-country", value: GEOBLOCK_COUNTRY_REGEX }],
      destination: "/api/blocked",
    },
    {
      source: "/((?!api/blocked).*)",
      has: [
        { type: "header", key: "x-vercel-ip-country", value: "(?i)^UA$" },
        { type: "header", key: "x-vercel-ip-country-region", value: GEOBLOCK_UA_REGION_REGEX },
      ],
      destination: "/api/blocked",
    },
  ];
  const rewrites = [
    ...geoRewrites,
    ...(otcRewriteDest ? [{ source: "/api/otc/:path*", destination: `${otcRewriteDest}/api/otc/:path*` }] : []),
  ];
  const vercelCfg = {
    rewrites,
    headers: [{ source: "/(.*)", headers: Object.entries(headers).map(([key, value]) => ({ key, value })) }],
  };
  writeFileSync("vercel.json", JSON.stringify(vercelCfg, null, 2) + "\n");
  console.log("wrote public/_headers and vercel.json");
}
