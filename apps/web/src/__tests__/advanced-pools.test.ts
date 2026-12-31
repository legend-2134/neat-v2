import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import {
  DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
  DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
  DEFAULT_XMR_ROFL_RELAY_URL,
  DEFAULT_ZEC_ROFL_RELAY_URL,
  NEAT_BURN_COLLECTOR_SOL,
  NEAT_SBF_FEE_ROUTER_PROGRAM,
} from "../v2/config";
import { HELIUS_SPR_PROGRAM_ID } from "../v2/helius-ring";
import {
  PRIVACY_POOLS,
  RAILGUN_BURNED_ADMIN,
  VERIFIED_CONTRACTS,
  getPool,
  isRoutable,
  poolForMode,
  shortHex,
} from "../redesign/pools";

const src = resolve(__dirname, "..");
const html = readFileSync(resolve(__dirname, "../../index.html"), "utf8");
const pool = (id: string) => {
  const p = getPool(id);
  if (!p) throw new Error(`missing pool ${id}`);
  return p;
};

describe("privacy pool registry", () => {
  it("has seven uniquely-identified pools with honest statuses", () => {
    expect(PRIVACY_POOLS).toHaveLength(7);
    expect(new Set(PRIVACY_POOLS.map((p) => p.id)).size).toBe(7);
    expect(pool("zcash-ironwood").status).toBe("live");
    expect(pool("monero").status).toBe("live");
    expect(pool("railgun").status).toBe("live");
    expect(pool("helius-rings").status).toBe("live");
    expect(PRIVACY_POOLS.filter((p) => p.status === "soon").map((p) => p.id)).toEqual([
      "namada",
      "aztec",
      "privacy-pools",
    ]);
  });

  it("never makes an upcoming pool routable", () => {
    for (const p of PRIVACY_POOLS.filter((x) => x.status === "soon")) {
      expect(p.outputs, p.id).toHaveLength(0);
      expect(p.action.kind, p.id).toBe("roadmap");
      expect(p.enclave, p.id).toBeNull();
      expect(isRoutable(p), p.id).toBe(false);
    }
  });

  it("wires live pools to the real enclaves and route modes", () => {
    const z = pool("zcash-ironwood");
    expect(z.outputs.map((o) => o.mode)).toEqual(["send", "zec"]);
    expect(z.enclave).toEqual({ id: "m374", relayUrl: DEFAULT_ZEC_ROFL_RELAY_URL, jobQueue: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE });
    const x = pool("monero");
    expect(x.outputs.map((o) => o.mode)).toEqual(["xmr-send", "xmr"]);
    expect(x.enclave).toEqual({ id: "m372", relayUrl: DEFAULT_XMR_ROFL_RELAY_URL, jobQueue: DEFAULT_SAPPHIRE_XMR_JOB_QUEUE });
    const r = pool("railgun");
    expect(r.action.kind).toBe("route");
    expect(r.outputs.map((o) => o.mode)).toEqual(["railgun"]);
    expect(isRoutable(r)).toBe(true);
    const h = pool("helius-rings");
    expect(h.action.kind).toBe("route");
    expect(h.outputs.map((o) => o.mode)).toEqual(["helius-unlink", "helius-shield"]);
    expect(isRoutable(h)).toBe(true);
    expect(poolForMode("send").id).toBe("zcash-ironwood");
    expect(poolForMode("zec").id).toBe("zcash-ironwood");
    expect(poolForMode("xmr").id).toBe("monero");
    expect(poolForMode("railgun").id).toBe("railgun");
    expect(poolForMode("helius-unlink").id).toBe("helius-rings");
    expect(poolForMode("helius-shield").id).toBe("helius-rings");
  });

  it("shortens hex without touching short strings", () => {
    expect(shortHex("0x0123456789abcdef", 6, 4)).toBe("0x0123…cdef");
    expect(shortHex("0xabc")).toBe("0xabc");
  });

  it("only talks to enclave origins already allowed by the CSP", () => {
    const vercel = JSON.parse(readFileSync(resolve(__dirname, "../../vercel.json"), "utf8")) as {
      headers: { headers: { key: string; value: string }[] }[];
    };
    const csp = vercel.headers.flatMap((h) => h.headers).find((h) => h.key === "Content-Security-Policy")!.value;
    const connect = csp.split(";").find((d) => d.trim().startsWith("connect-src"))!;
    for (const p of PRIVACY_POOLS) {
      if (p.enclave) expect(connect.split(/\s+/), p.id).toContain(new URL(p.enclave.relayUrl).origin);
    }
  });

  it("lists the verified mainnet contracts", () => {
    const addrs = VERIFIED_CONTRACTS.map((c) => c.address);
    expect(addrs).toContain(NEAT_SBF_FEE_ROUTER_PROGRAM);
    expect(addrs).toContain(NEAT_BURN_COLLECTOR_SOL);
    expect(addrs).toContain(RAILGUN_BURNED_ADMIN);
    expect(addrs).toContain(HELIUS_SPR_PROGRAM_ID);
    for (const c of VERIFIED_CONTRACTS) expect(c.href.startsWith("https://"), c.label).toBe(true);
  });
});

describe("Advanced view markup and DOM safety", () => {
  it("ships the Advanced shell in index.html without inline styles", () => {
    expect(html).toContain('href="#advanced"');
    for (const id of [
      "adv",
      "adv-rail",
      "adv-title",
      "adv-route",
      "adv-slot",
      "adv-alt",
      "adv-receipt",
      "adv-recover",
      "adv-recover-body",
      "vt",
    ]) {
      expect(html.split(`id="${id}"`), id).toHaveLength(2);
    }
    expect(html).not.toMatch(/\sstyle\s*=/);
  });

  it("every byId() lookup in advanced.ts exists exactly once in index.html", () => {
    const code = readFileSync(resolve(src, "redesign/advanced.ts"), "utf8");
    const ids = [...code.matchAll(/byId(?:<[^>]+>)?\(\s*"([A-Za-z0-9_-]+)"\s*\)/g)].map((m) => m[1]);
    expect(ids.length).toBeGreaterThanOrEqual(8);
    for (const id of ids) expect(html.split(`id="${id}"`), id).toHaveLength(2);
  });

  it("uses no HTML-string DOM APIs or inline style writes in the redesign", () => {
    const dir = resolve(src, "redesign");
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
      const code = readFileSync(resolve(dir, f), "utf8");
      expect(code, f).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML/);
    }
    for (const f of ["advanced.ts", "pools.ts"]) {
      const code = readFileSync(resolve(dir, f), "utf8");
      expect(code, f).not.toContain(".style.");
      expect(code, f).not.toContain('setAttribute("style"');
    }
  });
});
