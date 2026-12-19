import { describe, expect, it } from "vitest";
import { bps, formatUnits, parseUnits, SOL_DECIMALS, XMR_DECIMALS } from "../amounts";
import { base58Encode } from "../base58";
import {
  DEFAULT_MEMOLESS_RELAY_URL,
  DEFAULT_MONERO_MAINNET_NODE,
  DEFAULT_XMR_PTLC_PROGRAM_ID,
  LEGACY_PUBLIC_SOLANA_RPC_URL,
  MONERO_STAGENET_NODE_PRESET,
  THORNODE,
  isLegacyPublicSolanaRpc,
  load,
  sameHost,
  validate,
  defaults,
} from "../settings";
import { thorGet } from "../thornode";

describe("amounts", () => {
  it("parses and formats without floats", () => {
    expect(parseUnits("1.5", SOL_DECIMALS)).toBe(1_500_000_000n);
    expect(parseUnits("0.000000000001", XMR_DECIMALS)).toBe(1n);
    expect(formatUnits(1_500_000_000n, SOL_DECIMALS)).toBe("1.5");
    expect(formatUnits(10n ** 12n, XMR_DECIMALS)).toBe("1");
    for (const bad of ["", "-1", "1e9", "1.0000000001", "abc", "1,5"]) expect(() => parseUnits(bad, SOL_DECIMALS)).toThrow();
    expect(bps(35n, 10_000n)).toBe(35n);
  });
});

describe("base58", () => {
  it("matches known Solana encodings", () => {
    expect(base58Encode(new Uint8Array(32))).toBe("11111111111111111111111111111111");
    const one = new Uint8Array(32);
    one[31] = 1;
    expect(base58Encode(one)).toBe("11111111111111111111111111111112");
  });
});

describe("settings", () => {
  it("keeps the Monero LWS host separate from the Solana RPC host", () => {
    expect(sameHost("https://rpc.example.com/x", "https://RPC.example.com")).toBe(true);
    const s = { ...defaults(), solanaRpc: "https://node.example.com", moneroLws: "https://node.example.com:8443" };
    expect(validate(s)).toBeNull(); // different host:port
    expect(validate({ ...s, moneroLws: "https://node.example.com/lws" })).toMatch(/must not share/);
    expect(validate({ ...s, affiliateBps: 1001 })).toMatch(/0–1000/);
  });

  it("ships neat affiliate defaults, Liquify-primary THORNodes, mainnet Monero default, and a valid Stagenet preset", () => {
    const d = defaults();
    expect(d.affiliate).toBe("neat");
    expect(d.affiliateBps).toBe(30);
    expect(d.moneroNode).toBe(DEFAULT_MONERO_MAINNET_NODE);
    expect(d.memolessRelay).toBe(DEFAULT_MEMOLESS_RELAY_URL);
    expect(DEFAULT_XMR_PTLC_PROGRAM_ID).toBe("69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c");
    expect(THORNODE.mainnet).toEqual([
      "https://gateway.liquify.com/chain/thorchain_api",
      "https://rest.cosmos.directory/thorchain",
    ]);
    expect(MONERO_STAGENET_NODE_PRESET).toBe("https://stagenet.xmr.kernal.eu:38089");
    expect(validate(d)).toBeNull();
    expect(validate({ ...d, moneroNode: MONERO_STAGENET_NODE_PRESET })).toBeNull();
    expect(isLegacyPublicSolanaRpc(LEGACY_PUBLIC_SOLANA_RPC_URL)).toBe(true);
    expect(isLegacyPublicSolanaRpc("https://api.mainnet-beta.solana.com/")).toBe(true);
    expect(isLegacyPublicSolanaRpc("https://neat-web-gules.vercel.app/api/rpc")).toBe(false);
  });

  it("auto-migrates stale api.mainnet-beta.solana.com in localStorage to https origin /api/rpc while keeping custom RPCs", () => {
    const store = new Map<string, string>();
    const prevStorage = (globalThis as { localStorage?: Storage }).localStorage;
    const prevLocation = (globalThis as { location?: Location }).location;
    (globalThis as unknown as { localStorage: Pick<Storage, "getItem" | "setItem"> }).localStorage = {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => { store.set(k, v); },
    };
    (globalThis as unknown as { location: { protocol: string; hostname: string; origin: string } }).location = {
      protocol: "https:",
      hostname: "neat-web-gules.vercel.app",
      origin: "https://neat-web-gules.vercel.app",
    };
    try {
      // Stale public RPC saved in localStorage gets migrated automatically and persisted.
      store.set(
        "xmr-sol-settings-v1",
        JSON.stringify({ solanaRpc: "https://api.mainnet-beta.solana.com", moneroNode: DEFAULT_MONERO_MAINNET_NODE }),
      );
      const migrated = load();
      expect(migrated.solanaRpc).toBe("https://neat-web-gules.vercel.app/api/rpc");
      expect(JSON.parse(store.get("xmr-sol-settings-v1")!).solanaRpc).toBe("https://neat-web-gules.vercel.app/api/rpc");

      // Custom user-configured RPC URL is preserved untouched.
      store.set(
        "xmr-sol-settings-v1",
        JSON.stringify({ solanaRpc: "https://my-private-rpc.example/sol" }),
      );
      expect(load().solanaRpc).toBe("https://my-private-rpc.example/sol");
    } finally {
      (globalThis as { localStorage?: Storage }).localStorage = prevStorage;
      (globalThis as { location?: Location }).location = prevLocation;
    }
  });
});

describe("thornode fallback", () => {
  it("falls through dead and 5xx bases, returns 4xx directly", async () => {
    const calls: string[] = [];
    const fake = (async (url: string) => {
      calls.push(url);
      if (url.startsWith("https://dead")) throw new Error("ENOTFOUND");
      if (url.startsWith("https://busy")) return new Response("x", { status: 503 });
      return new Response('{"code":3,"message":"pool does not exist"}', { status: 400 });
    }) as unknown as typeof fetch;
    const r = await thorGet(["https://dead", "https://busy", "https://ok"], "/thorchain/pools", fake);
    expect(r.status).toBe(400);
    expect(r.base).toBe("https://ok");
    expect(calls.length).toBe(3);
  });
});

describe("/api/rpc proxy guard", () => {
  it("enforces origin lock, strict method allowlist, rejects batches, and never leaks upstream API keys", async () => {
    const { createRpcProxyHandler } = await import("../../api/rpc.js");
    const secretUpstream = "https://rpc.secret.test/?api-key=SUPER_SECRET_KEY_1234";
    const upstreamCalls: string[] = [];
    const handler = createRpcProxyHandler({
      upstreamUrl: secretUpstream,
      allowedOrigin: "https://neat-web-gules.vercel.app",
      fetchImpl: (async (url: RequestInfo | URL, init?: RequestInit) => {
        upstreamCalls.push(String(url));
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (body.method === "getSlot") {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 483568187 }), { status: 200 });
        }
        throw new Error(`network failure contacting ${secretUpstream}`);
      }) as typeof fetch,
    });

    const invoke = async (req: { method: string; headers?: Record<string, string>; body?: unknown }) => {
      const headers: Record<string, string> = {};
      let statusCode = 200;
      let raw = "";
      const res = {
        set statusCode(v: number) { statusCode = v; },
        get statusCode() { return statusCode; },
        setHeader(k: string, v: string) { headers[k.toLowerCase()] = v; },
        end(s?: string) { raw = s ?? ""; },
      };
      await handler(req, res);
      return { status: statusCode, headers, body: raw ? JSON.parse(raw) : null };
    };

    // Foreign origin rejected 403 before touching upstream
    const badOrigin = await invoke({
      method: "POST",
      headers: { origin: "https://evil.example", "content-type": "application/json" },
      body: { jsonrpc: "2.0", id: 1, method: "getSlot", params: [] },
    });
    expect(badOrigin.status).toBe(403);
    expect(upstreamCalls).toHaveLength(0);

    // Non-allowlisted method rejected 403 before touching upstream
    const badMethod = await invoke({
      method: "POST",
      headers: { origin: "https://neat-web-gules.vercel.app", "content-type": "application/json" },
      body: { jsonrpc: "2.0", id: 1, method: "getProgramAccounts", params: [] },
    });
    expect(badMethod.status).toBe(403);
    expect(badMethod.body.error).toBe("rpc_method_not_allowed");
    expect(upstreamCalls).toHaveLength(0);

    // Batch array rejected 400
    const batch = await invoke({
      method: "POST",
      headers: { origin: "https://neat-web-gules.vercel.app", "content-type": "application/json" },
      body: [{ jsonrpc: "2.0", id: 1, method: "getSlot", params: [] }],
    });
    expect(batch.status).toBe(400);

    // Allowlisted method succeeds from allowed origin
    const ok = await invoke({
      method: "POST",
      headers: { origin: "https://neat-web-gules.vercel.app", "content-type": "application/json" },
      body: { jsonrpc: "2.0", id: 1, method: "getSlot", params: [] },
    });
    expect(ok.status).toBe(200);
    expect(ok.body.result).toBe(483568187);

    // Same-origin Referer fallback succeeds when privacy extension strips Origin
    const refOk = await invoke({
      method: "POST",
      headers: { referer: "https://neat-web-gules.vercel.app/", "content-type": "application/json" },
      body: { jsonrpc: "2.0", id: 1, method: "getSlot", params: [] },
    });
    expect(refOk.status).toBe(200);
    expect(refOk.body.result).toBe(483568187);

    // Upstream error never echoes API key
    const err = await invoke({
      method: "POST",
      headers: { origin: "https://neat-web-gules.vercel.app", "content-type": "application/json" },
      body: { jsonrpc: "2.0", id: 1, method: "getBalance", params: ["F8oh..."] },
    });
    expect(err.status).toBe(502);
    expect(JSON.stringify(err.body)).not.toContain("SUPER_SECRET_KEY_1234");
  });
});
