import { describe, expect, it } from "vitest";
import { fromBech32 } from "@cosmjs/encoding";
import { AuthInfo } from "cosmjs-types/cosmos/tx/v1beta1/tx";
import { ReferenceCodec, decodeXmrAmount } from "../src/memo.ts";
import { utcDay } from "../src/limits.ts";
import { XMR_NET } from "../src/address.ts";
import { decodeBroadcast, harness, req, SOL_DEST, VALID_BODY, XMR_GENERAL_FUND, XMR_VAULT, xmrAddr } from "./helpers.ts";

const EXPECTED_MEMO = `=:SOL.SOL:${SOL_DEST}/${XMR_GENERAL_FUND}:123456/1/0:xsol:30`;
// default cost: deposit 0 + native fee 0.02 + MemolessTxnCost 0.02 * 4 (slope set) = 0.10 RUNE
const COST = 10_000_000n;

async function body(res: Response): Promise<Record<string, unknown>> {
  return (await res.json()) as Record<string, unknown>;
}

describe("happy path against mocked THORNode", () => {
  it("registers, polls, preflights and returns the exact amount; broadcast decodes to the expected MsgDeposit", async () => {
    const h = harness();
    const res = await h.handle(req(VALID_BODY));
    const b = await body(res);
    expect(res.status, JSON.stringify(b)).toBe(200);
    expect(res.headers.get("access-control-allow-origin")).toBe("https://swap.example");

    // --- broadcast body ---
    expect(h.thor.broadcasts).toHaveLength(1);
    const { msg, typeUrl, raw, body: txBody } = decodeBroadcast(h.thor.broadcasts[0]!);
    expect(typeUrl).toBe("/types.MsgDeposit");
    expect(msg.memo).toBe(`REFERENCE:XMR.XMR:${EXPECTED_MEMO}`);
    expect(msg.coins).toEqual([{ asset: { chain: "THOR", symbol: "RUNE", ticker: "RUNE" }, amount: "0" }]);
    expect(Array.from(msg.signer)).toEqual(Array.from(fromBech32(h.signer.address, 90).data));
    expect(txBody.memo).toBe("");
    const auth = AuthInfo.decode(raw.authInfoBytes);
    expect(auth.signerInfos[0]!.sequence).toBe(7n); // from /cosmos/auth/v1beta1/accounts

    // --- response ---
    const hash = [...h.thor.registrations.keys()][0]!;
    expect(b).toEqual({
      registration_hash: hash,
      reference: "04242",
      inbound_address: XMR_VAULT,
      exact_piconeros: "1499042420000",
      amount_1e8: "149904242",
      expiry_height: String(29_159_035n + 3600n),
      ttl_seconds: expect.any(Number),
    });
    expect(b.ttl_seconds as number).toBeGreaterThan(3590 * 6);
    // exact amount: reference round-trips, <= requested, x10_000 exact
    const exact = BigInt(b.exact_piconeros as string);
    expect(exact <= BigInt(VALID_BODY.amount_piconeros)).toBe(true);
    expect(exact).toBe(BigInt(b.amount_1e8 as string) * 10_000n);
    expect(decodeXmrAmount(new ReferenceCodec(99_999n), exact)).toBe("04242");

    // --- upstream call shape ---
    expect(h.thor.calls.filter((c) => c.startsWith("GET /thorchain/memo/" + hash))).toHaveLength(3); // 2 x 404 then found
    expect(h.thor.calls).toContain("GET /thorchain/memo/check/XMR.XMR/149904242");
    expect(h.thor.calls).toContain("GET /thorchain/memo/XMR.XMR/04242");
    expect(h.thor.calls.filter((c) => c === "GET /thorchain/lastblock").length).toBeGreaterThanOrEqual(2); // same-block wait
    expect(h.thor.calls.some((c) => c.startsWith("UNEXPECTED"))).toBe(false);
    expect(h.turnstile.calls).toEqual([{ secret: "turnstile-test-secret", response: "good-token", remoteip: "203.0.113.7" }]);
    expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(COST);
  });

  it("exact amount for many references stays <= requested and decodes to the reference", async () => {
    for (const ref of ["00001", "00099", "50000", "99999", "12345"]) {
      const h = harness();
      h.thor.nextReference = ref;
      const res = await h.handle(req({ ...VALID_BODY, amount_piconeros: "1000000009999" }));
      const b = await body(res);
      expect(res.status, JSON.stringify(b)).toBe(200);
      const exact = BigInt(b.exact_piconeros as string);
      expect(exact <= 1_000_000_009_999n).toBe(true);
      expect(1_000_000_009_999n - exact < 100_000n * 10_000n + 10_000n).toBe(true);
      expect(exact % 10_000n).toBe(0n);
      expect(decodeXmrAmount(new ReferenceCodec(99_999n), exact)).toBe(ref);
      expect(b.reference).toBe(ref);
    }
  });
});

describe("Turnstile", () => {
  it("rejects a failed token with 403 before touching THORNode", async () => {
    const h = harness();
    const res = await h.handle(req({ ...VALID_BODY, turnstile_token: "bad-token" }));
    expect(res.status).toBe(403);
    expect((await body(res)).error).toBe("turnstile_failed");
    expect(h.thor.calls).toEqual([]);
    expect(h.turnstile.calls).toHaveLength(1);
  });

  it("enforces expected hostname / action when configured", async () => {
    const h = harness({ TURNSTILE_EXPECTED_HOSTNAMES: "other.example" });
    expect((await h.handle(req(VALID_BODY))).status).toBe(403);
    const h2 = harness({ TURNSTILE_EXPECTED_ACTION: "something_else" });
    expect((await h2.handle(req(VALID_BODY))).status).toBe(403);
    const h3 = harness({ TURNSTILE_EXPECTED_HOSTNAMES: "swap.example", TURNSTILE_EXPECTED_ACTION: "memoless_register" });
    expect((await h3.handle(req(VALID_BODY))).status).toBe(200);
  });

  it("dev bypass works only in dev mode with the flag + exact token; prod mode refuses bypass", async () => {
    const token = "dev-bypass-token-0123456789";
    const dev = harness({ RELAY_MODE: "dev", TURNSTILE_DEV_BYPASS: "1", TURNSTILE_DEV_BYPASS_TOKEN: token, CORS_ALLOWED_ORIGINS: "http://localhost:5173" });
    const ok = await dev.handle(req({ ...VALID_BODY, turnstile_token: token }, { origin: "http://localhost:5173" }));
    expect(ok.status).toBe(200);
    expect(dev.turnstile.calls).toHaveLength(0);
    // near-miss token still goes to siteverify and fails
    const miss = await dev.handle(req({ ...VALID_BODY, turnstile_token: token + "x" }, { origin: "http://localhost:5173", ip: "198.51.100.1" }));
    expect(miss.status).toBe(403);

    // production: bypass configuration makes the relay refuse to start at all
    expect(() => harness({ TURNSTILE_DEV_BYPASS: "1", TURNSTILE_DEV_BYPASS_TOKEN: token })).toThrow(/production refuses bypass/);
    // production without bypass config: the would-be bypass token is just an invalid token
    const prod = harness();
    const res = await prod.handle(req({ ...VALID_BODY, turnstile_token: token }));
    expect(res.status).toBe(403);
    expect(prod.turnstile.calls).toHaveLength(1);
    expect(prod.thor.broadcasts).toHaveLength(0);
  });
});

describe("per-IP rate limit", () => {
  it("rejects the 6th request within the window (429 + Retry-After) and recovers after expiry", async () => {
    const h = harness();
    for (let i = 0; i < 5; i++) {
      h.clock.now += 1000;
      const r = await h.handle(req({ ...VALID_BODY, turnstile_token: "bad-token" })); // attempts count even when they fail later
      expect(r.status).toBe(403);
    }
    h.clock.now += 1000;
    const sixth = await h.handle(req(VALID_BODY));
    expect(sixth.status).toBe(429);
    expect((await body(sixth)).error).toBe("rate_limited");
    expect(Number(sixth.headers.get("retry-after"))).toBe(595);
    expect(h.turnstile.calls).toHaveLength(5); // the 6th never reached Turnstile
    // another IP is unaffected
    expect((await h.handle(req(VALID_BODY, { ip: "198.51.100.9" }))).status).toBe(200);
    // after the window slides past the first hit, one slot frees up
    h.clock.now += 600_000 - 5000;
    expect((await h.handle(req(VALID_BODY))).status).toBe(200);
    expect((await h.handle(req(VALID_BODY))).status).toBe(429);
  });

  it("limit and window are configurable", async () => {
    const h = harness({ RATE_LIMIT_MAX: "2", RATE_LIMIT_WINDOW_SECONDS: "60" });
    expect((await h.handle(req({ ...VALID_BODY, turnstile_token: "x" }))).status).toBe(403);
    expect((await h.handle(req({ ...VALID_BODY, turnstile_token: "x" }))).status).toBe(403);
    expect((await h.handle(req(VALID_BODY))).status).toBe(429);
    h.clock.now += 61_000;
    expect((await h.handle(req(VALID_BODY))).status).toBe(200);
  });

  it("requires CF-Connecting-IP in production", async () => {
    const h = harness();
    const r = await h.handle(req(VALID_BODY, { ip: null }));
    expect(r.status).toBe(400);
    expect((await body(r)).error).toBe("missing_client_ip");
  });
});

describe("input validation", () => {
  const cases: Array<[string, Record<string, unknown>, string]> = [
    ["sol not base58", { sol_destination: "0OIl0OIl0OIl0OIl0OIl0OIl0OIl0OIl" }, "sol_address_invalid"],
    ["sol wrong length", { sol_destination: "abc" }, "sol_address_invalid"],
    ["sol is an XMR address", { sol_destination: XMR_GENERAL_FUND }, "sol_address_invalid"],
    ["xmr subaddress", { xmr_refund_address: xmrAddr(XMR_NET.mainnet.subaddress) }, "xmr_address_subaddress"],
    ["xmr integrated", { xmr_refund_address: xmrAddr(XMR_NET.mainnet.integrated, 7n, new Uint8Array(8)) }, "xmr_address_integrated"],
    ["xmr testnet", { xmr_refund_address: xmrAddr(XMR_NET.testnet.standard) }, "xmr_address_testnet"],
    ["xmr stagenet", { xmr_refund_address: xmrAddr(XMR_NET.stagenet.standard) }, "xmr_address_stagenet"],
    ["xmr bad checksum", { xmr_refund_address: XMR_GENERAL_FUND.slice(0, 94) + (XMR_GENERAL_FUND.endsWith("A") ? "B" : "A") }, "xmr_address_checksum"],
    ["xmr garbage", { xmr_refund_address: "hello" }, "xmr_address_invalid"],
    ["xmr not a string", { xmr_refund_address: 5 }, "xmr_address_invalid"],
    ["amount float", { amount_piconeros: 1.5 }, "invalid_number"],
    ["amount negative", { amount_piconeros: "-1" }, "invalid_number"],
    ["amount exponent", { amount_piconeros: "1e12" }, "invalid_number"],
    ["amount leading zero", { amount_piconeros: "01500000000000" }, "invalid_number"],
    ["amount > u64", { amount_piconeros: "18446744073709551616" }, "invalid_number"],
    ["amount too small (< 0.05 XMR dust floor)", { amount_piconeros: "49999999999" }, "amount_too_small"],
    ["amount too large", { amount_piconeros: "100000000000001" }, "amount_too_large"],
    ["affiliate_bps 20 rejected", { affiliate_bps: 20 }, "invalid_affiliate_bps"],
    ["affiliate_bps 15 rejected", { affiliate_bps: 15 }, "invalid_affiliate_bps"],
    ["affiliate_bps 25 rejected", { affiliate_bps: 25 }, "invalid_affiliate_bps"],
    ["affiliate_bps 50 rejected", { affiliate_bps: 50 }, "invalid_affiliate_bps"],
    ["affiliate_bps 1000 rejected", { affiliate_bps: 1000 }, "invalid_affiliate_bps"],
    ["affiliate_bps string 20 rejected", { affiliate_bps: "20" }, "invalid_affiliate_bps"],
    ["affiliate_bps float rejected", { affiliate_bps: 20.5 }, "invalid_affiliate_bps"],
    ["limit not numeric", { limit_1e8: "abc" }, "invalid_number"],
    ["interval too big", { streaming_interval: 14_401 }, "invalid_number"],
    ["quantity too big", { streaming_quantity: 1001 }, "invalid_number"],
    ["quantity negative", { streaming_quantity: -1 }, "invalid_number"],
  ];
  for (const [name, patch, code] of cases) {
    it(`rejects ${name} -> ${code} without spending`, async () => {
      const h = harness();
      const res = await h.handle(req({ ...VALID_BODY, ...patch }));
      expect(res.status).toBe(400);
      expect((await body(res)).error).toBe(code);
      expect(h.thor.broadcasts).toHaveLength(0);
      expect(h.turnstile.calls).toHaveLength(0);
    });
  }

  it("rejects user-supplied memo and any extra field; enforces affiliate_bps allowlist {0, 30}, untagged exit memo, streaming 1/0, and 0.05 XMR dust floor", async () => {
    for (const [extra, code] of [
      [{ memo: "=:SOL.SOL:x:0:evil:1000" }, "memo_not_allowed"],
      [{ swap_memo: "x" }, "memo_not_allowed"],
      [{ affiliate: "evil" }, "unknown_field"],
      [{ affiliate_bps: 1000 }, "invalid_affiliate_bps"],
      [{ affiliate_bps: 20 }, "invalid_affiliate_bps"],
      [{ __proto__x: 1 }, "unknown_field"],
    ] as const) {
      const h = harness();
      const res = await h.handle(req({ ...VALID_BODY, ...extra }));
      expect(res.status).toBe(400);
      expect((await body(res)).error).toBe(code);
      expect(h.thor.broadcasts).toHaveLength(0);
    }
    // missing field
    const { streaming_quantity: _q, ...missing } = VALID_BODY;
    const h = harness();
    expect((await body(await h.handle(req(missing)))).error).toBe("missing_field");

    // Untagged exit (affiliate_bps=0) with streaming 1/0 omits affiliate & bps completely (zero fingerprint!)
    const h2 = harness({ AFFILIATE_THORNAME: "ourname", AFFILIATE_BPS: "30" });
    expect((await h2.handle(req({ ...VALID_BODY, amount_piconeros: "50000000000", streaming_interval: 1, streaming_quantity: 0, affiliate_bps: 0 }))).status).toBe(200);
    const memoUntagged = decodeBroadcast(h2.thor.broadcasts[0]!).msg.memo;
    expect(memoUntagged).not.toContain("ourname");
    expect(memoUntagged.endsWith("/1/0")).toBe(true);
    expect(memoUntagged.split(":").length).toBe(6); // REFERENCE:XMR.XMR:=:SOL.SOL:dest/refund:lim/int/qty

    // Standard Swap (30 bps) keeps affiliate=ourname and bps=30
    h2.thor.nextReference = "04243";
    expect((await h2.handle(req({ ...VALID_BODY, amount_piconeros: "50000000000", affiliate_bps: 30 }))).status).toBe(200);
    const memo30 = decodeBroadcast(h2.thor.broadcasts[1]!).msg.memo;
    expect(memo30.endsWith(":ourname:30")).toBe(true);
    expect(memo30.split(":").length).toBe(8);

    // Tight daily untagged RUNE spend cap blocks untagged exits once exhausted
    const hCap = harness({ MAX_DAILY_RUNE_1E8: "100000000", MAX_DAILY_UNTAGGED_RUNE_1E8: "1000000" });
    const cappedRes = await hCap.handle(req({ ...VALID_BODY, amount_piconeros: "50000000000", affiliate_bps: 0 }));
    expect(cappedRes.status).toBe(503);
    expect((await body(cappedRes)).error).toBe("daily_cap_reached");
    expect(hCap.thor.broadcasts).toHaveLength(0);
  });

  it("rejects non-JSON, arrays, wrong content-type and oversized bodies", async () => {
    const h = harness();
    expect((await h.handle(req(null, { raw: "{not json" }))).status).toBe(400);
    expect((await body(await h.handle(req([VALID_BODY], { ip: "1.1.1.1" })))).error).toBe("invalid_body");
    expect((await h.handle(req(VALID_BODY, { ip: "1.1.1.2", headers: { "content-type": "text/plain" } }))).status).toBe(415);
    const big = { ...VALID_BODY, turnstile_token: "x".repeat(5000) };
    const r = await h.handle(req(big, { ip: "1.1.1.3" }));
    expect(r.status).toBe(413);
    // lying content-length is still capped by the streaming reader
    const r2 = await h.handle(req(big, { ip: "1.1.1.4", headers: { "content-length": "10" } }));
    expect(r2.status).toBe(413);
    expect(h.thor.broadcasts).toHaveLength(0);
  });

  it("enforces the 250-byte memo cap server-side", async () => {
    // Worst case the validators allow: 30-char THORName, 2-digit bps (20/30), u64 limit, max interval/qty,
    // 44-char SOL + 95-char XMR = 234 bytes, so the cap holds for every accepted input. The
    // rejection path itself is covered in memo.test.ts (buildRegistrationMemo).
    const h = harness({ AFFILIATE_THORNAME: "a".repeat(30), AFFILIATE_BPS: "30" });
    const res = await h.handle(req({ ...VALID_BODY, limit_1e8: "18446744073709551615", streaming_interval: 14_400, streaming_quantity: 1000 }));
    const b = await body(res);
    expect(res.status, JSON.stringify(b)).toBe(200);
    const memo = decodeBroadcast(h.thor.broadcasts[0]!).msg.memo;
    expect(new TextEncoder().encode(memo).length).toBe(234);
  });
});

describe("pool / chain availability", () => {
  it("returns a clean 503 when XMR.XMR inbound/pool is absent (mainnet today), before spending RUNE", async () => {
    const h = harness();
    h.thor.xmrLive = false;
    const res = await h.handle(req(VALID_BODY));
    expect(res.status).toBe(503);
    const b = await body(res);
    expect(b.error).toBe("xmr_unavailable");
    expect(String(b.message)).toMatch(/HALTXMRCHAIN/);
    expect(h.thor.broadcasts).toHaveLength(0);
    expect(h.thor.calls.some((c) => c.startsWith("POST"))).toBe(false);
    expect(h.thor.calls.some((c) => c.includes("/cosmos/auth"))).toBe(false);
    expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(0n);
  });

  it("503 when only the inbound is missing, or only the pool, or HaltMemoless is set", async () => {
    const h = harness();
    h.thor.mimirOverrides = { HALTXMRCHAIN: 0 };
    h.thor.xmrLive = false;
    h.thor.mimirOverrides = { HALTXMRCHAIN: 0, HALTSCANNERXMR: 0 };
    const r1 = await h.handle(req(VALID_BODY));
    expect(r1.status).toBe(503);
    expect(String((await body(r1)).message)).toMatch(/inbound_addresses/);

    const h2 = harness();
    h2.thor.mimirOverrides = { HALTMEMOLESS: 1 };
    const r2 = await h2.handle(req(VALID_BODY));
    expect(r2.status).toBe(503);
    expect((await body(r2)).error).toBe("memoless_halted");
    expect(h2.thor.broadcasts).toHaveLength(0);
  });

  it("refuses when the estimated registration cost exceeds the per-registration maximum", async () => {
    const h = harness({ MAX_REGISTRATION_COST_1E8: "5000000" });
    const r = await h.handle(req(VALID_BODY));
    expect(r.status).toBe(503);
    expect((await body(r)).error).toBe("registration_cost_too_high");
    expect(h.thor.broadcasts).toHaveLength(0);
  });

  it("503 when the relay wallet account does not exist, reservation refunded", async () => {
    const h = harness();
    h.thor.accountExists = false;
    const r = await h.handle(req(VALID_BODY));
    expect(r.status).toBe(503);
    expect((await body(r)).error).toBe("relay_wallet_unfunded");
    expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(0n);
  });
});

describe("daily RUNE cap", () => {
  it("enforces MAX_DAILY_RUNE across registrations (cost = deposit + native fee + memoless estimate)", async () => {
    // cap 0.25 RUNE, each costs 0.10 -> 2 succeed, 3rd refused
    const h = harness({ MAX_DAILY_RUNE_1E8: "25000000", RATE_LIMIT_MAX: "100" });
    for (let i = 0; i < 2; i++) {
      h.thor.nextReference = String(100 + i).padStart(5, "0");
      expect((await h.handle(req(VALID_BODY))).status).toBe(200);
    }
    const third = await h.handle(req(VALID_BODY));
    expect(third.status).toBe(503);
    expect((await body(third)).error).toBe("daily_cap_reached");
    expect(Number(third.headers.get("retry-after"))).toBe(12 * 3600);
    expect(h.thor.broadcasts).toHaveLength(2);
    expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(2n * COST);
    // next UTC day
    h.clock.now += 12 * 3600 * 1000;
    h.thor.nextReference = "00777";
    expect((await h.handle(req(VALID_BODY))).status).toBe(200);
  });

  it("counts a higher upstream native fee and the configured deposit", async () => {
    const h = harness({ MEMOLESS_DEPOSIT_RUNE_1E8: "1000000" });
    h.thor.nativeFee = "3000000";
    expect((await h.handle(req(VALID_BODY))).status).toBe(200);
    expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(1_000_000n + 3_000_000n + 8_000_000n);
    expect(decodeBroadcast(h.thor.broadcasts[0]!).msg.coins[0]!.amount).toBe("1000000");
  });

  for (const mode of ["http500", "code", "network"] as const) {
    it(`refunds the reservation when broadcast fails (${mode})`, async () => {
      const h = harness({ MAX_DAILY_RUNE_1E8: String(COST) });
      h.thor.broadcastMode = mode;
      const r = await h.handle(req(VALID_BODY));
      expect(r.status).toBe(502);
      expect(["broadcast_failed", "broadcast_rejected"]).toContain((await body(r)).error);
      expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(0n);
      expect(h.logs.some((l) => l.event === "reservation_refunded")).toBe(true);
      // budget is available again for a successful attempt
      h.thor.broadcastMode = "ok";
      expect((await h.handle(req(VALID_BODY))).status).toBe(200);
      expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(COST);
    });
  }
});

describe("post-broadcast checks", () => {
  it("504 with registration_hash when the reference is never indexed; spend stays counted", async () => {
    const h = harness({ POLL_MAX_ATTEMPTS: "3" });
    h.thor.indexAfterPolls = 10;
    const r = await h.handle(req(VALID_BODY));
    expect(r.status).toBe(504);
    const b = await body(r);
    expect(b.error).toBe("registration_not_indexed");
    expect(b.registration_hash).toMatch(/^[0-9A-F]{64}$/);
    expect(await h.limits.spentOn(utcDay(h.clock.now))).toBe(COST);
  });

  it("preflight rejects a different memo, usage >= max_use, expiry, availability and reference mismatch", async () => {
    for (const patch of [{ memo: "=:SOL.SOL:someoneelse" }, { usage_count: "1", max_use: "1" }, { expires_at: "1" }, { available: true }, { reference: "00001" }]) {
      const h = harness();
      const inner = h.thor.fetch;
      const patched = async (input: string, init?: RequestInit) => {
        const res = await inner(input, init);
        if (!input.includes("/thorchain/memo/check/")) return res;
        const j = (await res.json()) as Record<string, unknown>;
        return new Response(JSON.stringify({ ...j, ...patch }), { status: 200 });
      };
      const h2 = harness({}, { fetch: patched, signer: h.signer, limits: h.limits });
      const r = await h2.handle(req(VALID_BODY));
      expect(r.status, JSON.stringify(patch)).toBe(502);
      expect((await body(r)).error).toBe("preflight_failed");
    }
  });

  it("503 ttl_too_short when the reference expires too soon", async () => {
    const h = harness({ MIN_TTL_SECONDS: "86400" });
    const r = await h.handle(req(VALID_BODY));
    expect(r.status).toBe(503);
    expect((await body(r)).error).toBe("ttl_too_short");
  });
});

describe("CORS / method", () => {
  it("allowlists origins for preflight and POST", async () => {
    const h = harness();
    const pre = await h.handle(req(null, { method: "OPTIONS" }));
    expect(pre.status).toBe(204);
    expect(pre.headers.get("access-control-allow-origin")).toBe("https://swap.example");
    expect(pre.headers.get("access-control-allow-methods")).toContain("POST");
    expect((await h.handle(req(null, { method: "OPTIONS", origin: "https://evil.example" }))).status).toBe(403);
    const evil = await h.handle(req(VALID_BODY, { origin: "https://evil.example" }));
    expect(evil.status).toBe(403);
    expect(evil.headers.get("access-control-allow-origin")).toBeNull();
    expect((await h.handle(req(null, { method: "GET" }))).status).toBe(405);
    expect((await h.handle(new Request("https://relay.example/other", { method: "POST" }))).status).toBe(404);
    expect(h.thor.calls).toEqual([]);
  });
});
