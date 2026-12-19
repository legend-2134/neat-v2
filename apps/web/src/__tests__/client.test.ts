import { describe, expect, it } from "vitest";
import { bps, formatUnits, parseUnits, SOL_DECIMALS, XMR_DECIMALS } from "../amounts";
import { base58Encode } from "../base58";
import {
  DEFAULT_MEMOLESS_RELAY_URL,
  DEFAULT_MONERO_MAINNET_NODE,
  DEFAULT_XMR_PTLC_PROGRAM_ID,
  MONERO_STAGENET_NODE_PRESET,
  THORNODE,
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
