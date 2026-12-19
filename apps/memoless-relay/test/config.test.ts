import { describe, expect, it, vi } from "vitest";
import { ConfigError, loadConfig } from "../src/config.ts";
import worker from "../src/index.ts";
import { BASE_ENV, THROWAWAY_MNEMONIC, VALID_BODY, req } from "./helpers.ts";

describe("config", () => {
  it("loads defaults", () => {
    const c = loadConfig(BASE_ENV);
    expect(c.mode).toBe("production");
    expect(c.maxDailyRune1e8).toBe(100_000_000n);
    expect(c.maxDailyUntaggedRune1e8).toBe(100_000_000n);
    expect(c.rateLimitMax).toBe(5);
    expect(c.rateLimitWindowMs).toBe(600_000);
    expect(c.devBypassToken).toBeNull();
    expect(loadConfig({ ...BASE_ENV, THORNODE_API_BASES: undefined }).thornodeBases).toEqual([
      "https://gateway.liquify.com/chain/thorchain_api",
      "https://rest.cosmos.directory/thorchain",
    ]);
  });

  it("refuses to start without our affiliate THORName/bps, mnemonic, Turnstile secret or CORS list", () => {
    for (const k of ["AFFILIATE_THORNAME", "AFFILIATE_BPS", "RELAY_MNEMONIC", "TURNSTILE_SECRET", "CORS_ALLOWED_ORIGINS"]) {
      expect(() => loadConfig({ ...BASE_ENV, [k]: undefined }), k).toThrow(ConfigError);
      expect(() => loadConfig({ ...BASE_ENV, [k]: "  " }), k).toThrow(ConfigError);
    }
    expect(() => loadConfig({ ...BASE_ENV, AFFILIATE_THORNAME: "not a name" })).toThrow(ConfigError);
    for (const badBps of ["0", "1", "19", "20", "25", "31", "100", "1001"]) {
      expect(() => loadConfig({ ...BASE_ENV, AFFILIATE_BPS: badBps }), badBps).toThrow(ConfigError);
    }
    expect(loadConfig({ ...BASE_ENV, AFFILIATE_BPS: "30" }).affiliateBps).toBe(30);
    expect(() => loadConfig({ ...BASE_ENV, MAX_DAILY_UNTAGGED_RUNE_1E8: "100000001" })).toThrow(ConfigError);
    expect(loadConfig({ ...BASE_ENV, MAX_DAILY_UNTAGGED_RUNE_1E8: "50000000" }).maxDailyUntaggedRune1e8).toBe(50_000_000n);
    expect(loadConfig({ ...BASE_ENV, MIN_PICONEROS: undefined }).minPiconeros).toBe(50_000_000_000n);
    expect(() => loadConfig({ ...BASE_ENV, MIN_PICONEROS: "49999999999" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...BASE_ENV, MIN_PICONEROS: "10000000000" })).toThrow(ConfigError);
    expect(loadConfig({ ...BASE_ENV, MIN_PICONEROS: "50000000000" }).minPiconeros).toBe(50_000_000_000n);
    expect(() => loadConfig({ ...BASE_ENV, CORS_ALLOWED_ORIGINS: "http://swap.example" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...BASE_ENV, CORS_ALLOWED_ORIGINS: "https://swap.example/path" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...BASE_ENV, THORNODE_API_BASES: "http://thornode.test" })).toThrow(ConfigError);
  });

  it("production refuses any Turnstile bypass configuration", () => {
    expect(() => loadConfig({ ...BASE_ENV, TURNSTILE_DEV_BYPASS: "1", TURNSTILE_DEV_BYPASS_TOKEN: "x".repeat(32) })).toThrow(/production refuses bypass/);
    expect(() => loadConfig({ ...BASE_ENV, TURNSTILE_DEV_BYPASS: "1" })).toThrow(ConfigError);
    expect(() => loadConfig({ ...BASE_ENV, RELAY_MODE: "prod" })).toThrow(ConfigError);
    // dev needs both the flag and a long token
    expect(() => loadConfig({ ...BASE_ENV, RELAY_MODE: "dev", TURNSTILE_DEV_BYPASS_TOKEN: "x".repeat(32) })).toThrow(ConfigError);
    expect(() => loadConfig({ ...BASE_ENV, RELAY_MODE: "dev", TURNSTILE_DEV_BYPASS: "1", TURNSTILE_DEV_BYPASS_TOKEN: "short" })).toThrow(ConfigError);
    expect(loadConfig({ ...BASE_ENV, RELAY_MODE: "dev", TURNSTILE_DEV_BYPASS: "1", TURNSTILE_DEV_BYPASS_TOKEN: "x".repeat(32) }).devBypassToken).toBe("x".repeat(32));
  });

  it("worker returns 500 relay_misconfigured and never logs the mnemonic", async () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const env = { ...BASE_ENV, TURNSTILE_DEV_BYPASS: "1", TURNSTILE_DEV_BYPASS_TOKEN: "x".repeat(32), LIMITER: { idFromName: () => 1, get: () => ({ fetch: async () => new Response() }) } };
    const res = await worker.fetch(req(VALID_BODY), env);
    expect(res.status).toBe(500);
    expect(await res.json()).toEqual({ error: "relay_misconfigured", message: "relay is not configured" });
    const logged = spy.mock.calls.flat().join(" ");
    expect(logged).toContain("relay_misconfigured");
    expect(logged).not.toContain(THROWAWAY_MNEMONIC.split(" ")[0]! + " " + THROWAWAY_MNEMONIC.split(" ")[1]!);
    spy.mockRestore();
  });

  it("worker with a bad mnemonic does not echo it", async () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => undefined);
    const secret = "legal winner thank year wave sausage worth useful legal winner thank yellow extra";
    const env = { ...BASE_ENV, RELAY_MNEMONIC: secret, LIMITER: { idFromName: () => 1, get: () => ({ fetch: async () => new Response() }) } };
    const res = await worker.fetch(req(VALID_BODY), env);
    expect(res.status).toBe(500);
    expect(spy.mock.calls.flat().join(" ")).not.toContain("sausage");
    spy.mockRestore();
  });
});
