import { describe, expect, it } from "vitest";
// @ts-expect-error untyped Vercel Edge JS handler
import blockedHandler from "../../api/blocked.js";
// @ts-expect-error untyped ESM header generator
import { GEOBLOCK_COUNTRY_REGEX, GEOBLOCK_UA_REGION_REGEX } from "../../scripts/headers.mjs";

function compileCaseInsensitive(vercelRegex: string): RegExp {
  return new RegExp(vercelRegex.replace(/^\(\?i\)/, ""), "i");
}

describe("Vercel Edge OFAC Geoblock", () => {
  const countryRe = compileCaseInsensitive(GEOBLOCK_COUNTRY_REGEX);
  const uaRegionRe = compileCaseInsensitive(GEOBLOCK_UA_REGION_REGEX);

  it("blocks comprehensively OFAC-sanctioned countries and Ukraine sanctioned regions", () => {
    for (const c of ["CU", "IR", "KP", "SY", "RU", "BY", "kp", "ir"]) {
      expect(countryRe.test(c)).toBe(true);
    }
    for (const r of ["43", "40", "14", "09"]) {
      expect(uaRegionRe.test(r)).toBe(true);
    }
  });

  it("allows non-restricted jurisdictions including Kyiv (UA-30)", () => {
    for (const c of ["US", "GB", "CA", "DE", "SG", "JP", "CH", "UA"]) {
      expect(countryRe.test(c)).toBe(false);
    }
    expect(uaRegionRe.test("30")).toBe(false);
  });

  it("returns HTTP 451 with no-store and zero script tags from /api/blocked", async () => {
    const res = blockedHandler();
    expect(res.status).toBe(451);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const html = await res.text();
    expect(html).toContain("Service Unavailable in Your Jurisdiction");
    expect(html.toLowerCase()).not.toContain("<script");
  });
});
