import { describe, expect, it } from "vitest";
import { bps, formatUnits, parseUnits, SOL_DECIMALS, XMR_DECIMALS } from "../amounts";
import { base58Encode } from "../base58";
import { sameHost, validate, defaults } from "../settings";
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
