import { describe, expect, it } from "vitest";
import { buildThornameMemo, registrationMemo, thorAliasMemo, validateMemo } from "../src/memo.ts";
import { NAME_RE, isValidName } from "../src/name.ts";

const OWNER = "thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve";
const SOL = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";

describe("memo validation (thornode ValidateMemoCharacters + MaxMemoSize)", () => {
  it("accepts a normal swap memo and returns UTF-8 bytes", () => {
    const m = "=:r:thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve:3801500703";
    expect(new TextDecoder().decode(validateMemo(m))).toBe(m);
  });
  it("250-byte cap counts UTF-8 bytes", () => {
    expect(() => validateMemo("a".repeat(250))).not.toThrow();
    expect(() => validateMemo("a".repeat(251))).toThrow(/251 bytes/);
    // 'é' is 2 bytes in UTF-8: 125 chars = 250 bytes ok, 126 = 252 fails
    expect(() => validateMemo("é".repeat(125))).not.toThrow();
    expect(() => validateMemo("é".repeat(126))).toThrow(/252 bytes/);
    expect(() => validateMemo("a".repeat(248) + "é")).not.toThrow();
    expect(() => validateMemo("a".repeat(249) + "é")).toThrow();
  });
  it("rejects every C0/C1 control character and DEL", () => {
    const cps = [...Array(0x20).keys(), ...Array.from({ length: 0x9f - 0x7f + 1 }, (_, i) => 0x7f + i)];
    for (const cp of cps) {
      expect(() => validateMemo(`=:r:x${String.fromCodePoint(cp)}y`), `U+${cp.toString(16)}`).toThrow(/control character/);
    }
  });
  it("rejects line/paragraph separators and bidi controls", () => {
    for (const cp of [0x2028, 0x2029, 0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]) {
      expect(() => validateMemo(`a${String.fromCodePoint(cp)}b`)).toThrow(/control character/);
    }
  });
  it("rejects empty and lone surrogates; allows space and non-control unicode", () => {
    expect(() => validateMemo("")).toThrow();
    expect(() => validateMemo("a\uD800b")).toThrow(/well-formed/);
    expect(() => validateMemo("=:r:x | note ✓")).not.toThrow();
  });
});

describe("THORName memo grammar (memo_thorname.go: ~:NAME:CHAIN:ADDR:OWNER:ASSET:EXPIRE:MULTIPLIER)", () => {
  it("registration memo has the upstream 8-field shape", () => {
    const m = registrationMemo("myname", SOL, OWNER, 50);
    expect(m).toBe(`~:myname:SOL:${SOL}:${OWNER}:SOL.SOL::50`);
    const parts = m.split(":");
    expect(parts).toHaveLength(8);
    expect(parts[6]).toBe(""); // EXPIRE left empty -> 0 (no change)
    expect(parts[7]).toBe("50"); // PreferredAssetOutboundFeeMultiplier
  });
  it("THOR alias memo", () => {
    expect(thorAliasMemo("myname", OWNER)).toBe(`~:myname:THOR:${OWNER}`);
  });
  it("reproduces upstream regression memo shapes", () => {
    // test/regression/suites/swaps/affiliates-preferred-asset.yaml: "~:test:THOR:{{addr}}::::400"
    expect(buildThornameMemo({ name: "test", chain: "THOR", address: OWNER, multiplier: 400 })).toBe(`~:test:THOR:${OWNER}::::400`);
    // affiliate-collector-payouts.yaml: "~:few:THOR:{{a}}:{{a}}:BTC.BTC::1"
    expect(buildThornameMemo({ name: "few", chain: "THOR", address: OWNER, owner: OWNER, preferredAsset: "BTC.BTC", multiplier: 1 })).toBe(
      `~:few:THOR:${OWNER}:${OWNER}:BTC.BTC::1`,
    );
    // affiliates-preferred-asset.yaml: "~:test:THOR:{{a}}:{{a}}:BTC.BTC"
    expect(buildThornameMemo({ name: "test", chain: "THOR", address: OWNER, owner: OWNER, preferredAsset: "BTC.BTC" })).toBe(
      `~:test:THOR:${OWNER}:${OWNER}:BTC.BTC`,
    );
  });
  it("multiplier bounds follow MsgManageTHORName.ValidateBasic (-1..10000)", () => {
    expect(() => registrationMemo("n", SOL, OWNER, 10000)).not.toThrow();
    expect(() => registrationMemo("n", SOL, OWNER, 10001)).toThrow();
    expect(() => registrationMemo("n", SOL, OWNER, -2)).toThrow();
    expect(() => registrationMemo("n", SOL, OWNER, 1.5)).toThrow();
  });
  it("rejects ':' injection in fields", () => {
    expect(() => buildThornameMemo({ name: "n", chain: "SOL", address: `${SOL}:x` })).toThrow();
  });
});

describe("THORName regex ^[a-zA-Z0-9-]{1,30}$", () => {
  it("accepts", () => {
    for (const n of ["a", "A", "0", "xmr-sol", "a".repeat(30), "Ab-9"]) expect(isValidName(n), n).toBe(true);
  });
  it("rejects _ and + (stricter than upstream) and others", () => {
    for (const n of ["", "a_b", "a+b", "a".repeat(31), "a b", "a.b", "a:b", "é", "a/b", "a\n"]) expect(isValidName(n), n).toBe(false);
    expect(NAME_RE.source).toBe("^[a-zA-Z0-9-]{1,30}$");
  });
});
