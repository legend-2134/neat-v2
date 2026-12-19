import { describe, expect, it } from "vitest";
import { Thornode, parseBases } from "../src/thornode.ts";

function dnsError(): Error {
  const e = new TypeError("fetch failed") as Error & { cause?: unknown };
  e.cause = Object.assign(new Error("getaddrinfo ENOTFOUND thornode.ninerealms.com"), { code: "ENOTFOUND" });
  return e;
}

function fakeFetch(routes: Record<string, (url: string) => Response | Error>): { fetch: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const f = (async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    for (const [prefix, h] of Object.entries(routes)) {
      if (url.startsWith(prefix)) {
        const r = h(url);
        if (r instanceof Error) throw r;
        return r;
      }
    }
    throw dnsError();
  }) as typeof fetch;
  return { fetch: f, calls };
}

const A = "https://dead.example";
const B = "https://alive.example";

describe("THORNode base fallback", () => {
  it("falls through DNS NXDOMAIN to the next base and then prefers it", async () => {
    const { fetch, calls } = fakeFetch({ [A]: () => dnsError(), [B]: () => new Response("[]", { status: 200 }) });
    const t = new Thornode({ bases: [A, B], fetchImpl: fetch, log: () => {} });
    expect(await t.inboundAddresses()).toEqual([]);
    expect(t.activeBase).toBe(B);
    await t.inboundAddresses();
    expect(calls).toEqual([`${A}/thorchain/inbound_addresses`, `${B}/thorchain/inbound_addresses`, `${B}/thorchain/inbound_addresses`]);
  });
  it("falls through 5xx but not 4xx", async () => {
    const five = fakeFetch({ [A]: () => new Response("x", { status: 503 }), [B]: () => new Response("{}", { status: 200 }) });
    await new Thornode({ bases: [A, B], fetchImpl: five.fetch, log: () => {} }).network();
    expect(five.calls).toHaveLength(2);
    const four = fakeFetch({
      [A]: () => new Response('{"code":3,"message":"THORName doesn\'t exist: zz"}', { status: 400 }),
      [B]: () => new Response("{}", { status: 200 }),
    });
    expect(await new Thornode({ bases: [A, B], fetchImpl: four.fetch, log: () => {} }).thorname("zz")).toBeNull();
    expect(four.calls).toHaveLength(1);
  });
  it("reports all failures when every base is down", async () => {
    const { fetch } = fakeFetch({});
    await expect(new Thornode({ bases: [A, B], fetchImpl: fetch, log: () => {} }).network()).rejects.toThrow(/all THORNode bases failed[\s\S]*ENOTFOUND/);
  });
  it("parses base lists and requires https", () => {
    expect(parseBases("https://a.example/, https://b.example")).toEqual(["https://a.example", "https://b.example"]);
    expect(() => parseBases("http://a.example")).toThrow(/https/);
  });
  it("runeBalance / account handle missing accounts", async () => {
    const { fetch } = fakeFetch({
      [`${B}/cosmos/bank`]: () => new Response('{"balances":[{"denom":"btc/btc","amount":"5"},{"denom":"rune","amount":"1234"}]}', { status: 200 }),
      [`${B}/cosmos/auth`]: () => new Response('{"code":5,"message":"account thor1x not found"}', { status: 404 }),
    });
    const t = new Thornode({ bases: [B], fetchImpl: fetch, log: () => {} });
    expect(await t.runeBalance("thor1x")).toBe(1234n);
    expect(await t.account("thor1x")).toBeNull();
  });
});
