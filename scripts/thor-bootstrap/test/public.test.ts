import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { writePublicEnv } from "../src/commands/public.ts";

const OWNER = "thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve";
const RELAY = "thor1uuds8pd92qnnq0udw0rpg0szpgcslc9prgwvqh";

describe("--write-public", () => {
  it("writes only validated public values and preserves other lines", () => {
    const p = join(mkdtempSync(join(tmpdir(), "thor-bootstrap-env-")), ".env.example");
    writeFileSync(p, "OTHER=1\nTHOR_OWNER_PUBADDR=old\n");
    writePublicEnv({ VITE_AFFILIATE_THORNAME: "xmr-sol", THOR_OWNER_PUBADDR: OWNER, THOR_RELAY_PUBADDR: RELAY }, p);
    const s = readFileSync(p, "utf8");
    expect(s).toContain("OTHER=1");
    expect(s).toContain(`THOR_OWNER_PUBADDR=${OWNER}`);
    expect(s).toContain("VITE_AFFILIATE_BPS=30");
    expect(s).not.toContain("=old");
    writePublicEnv({ VITE_AFFILIATE_THORNAME: "xmr-sol", THOR_OWNER_PUBADDR: OWNER, THOR_RELAY_PUBADDR: RELAY }, p);
    expect(readFileSync(p, "utf8")).toBe(s); // idempotent
  });
  it("refuses anything that is not a name / thor1 address", () => {
    const p = join(mkdtempSync(join(tmpdir(), "thor-bootstrap-env-")), ".env.example");
    const words = Array(24).fill("abandon").join(" ");
    expect(() => writePublicEnv({ VITE_AFFILIATE_THORNAME: "x", THOR_OWNER_PUBADDR: words, THOR_RELAY_PUBADDR: RELAY }, p)).toThrow();
    expect(() => writePublicEnv({ VITE_AFFILIATE_THORNAME: "a b", THOR_OWNER_PUBADDR: OWNER, THOR_RELAY_PUBADDR: RELAY }, p)).toThrow();
    expect(() => writePublicEnv({ VITE_AFFILIATE_THORNAME: "xmr-sol", THOR_OWNER_PUBADDR: OWNER, THOR_RELAY_PUBADDR: RELAY, VITE_AFFILIATE_BPS: "1001" }, p)).toThrow();
  });
});
