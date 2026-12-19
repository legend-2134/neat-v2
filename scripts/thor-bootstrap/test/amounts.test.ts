import { describe, expect, it } from "vitest";
import {
  assertBridgeCap,
  e8ToLamports,
  formatUnits,
  lamportsTo1e8,
  parseDecimal,
  parseRune,
  parseSolToLamports,
} from "../src/amounts.ts";
import { MAX_SOL_BRIDGE } from "../src/constants.ts";

/** Independent reference: drop the last decimal digit of the lamport string. */
function refTo1e8(lamports: bigint): bigint {
  const s = lamports.toString();
  return s.length <= 1 ? 0n : BigInt(s.slice(0, -1));
}

describe("SOL decimal parsing (no floats)", () => {
  it("parses exact decimals", () => {
    expect(parseSolToLamports("0")).toBe(0n);
    expect(parseSolToLamports("1")).toBe(1_000_000_000n);
    expect(parseSolToLamports("0.4")).toBe(400_000_000n);
    expect(parseSolToLamports("0.40")).toBe(400_000_000n);
    expect(parseSolToLamports("0.400000000")).toBe(400_000_000n);
    expect(parseSolToLamports("0.000000001")).toBe(1n);
    expect(parseSolToLamports("0.1")).toBe(100_000_000n); // 0.1 is not representable as a float
    expect(parseSolToLamports("0.3")).toBe(300_000_000n);
    expect(parseSolToLamports("123456789.123456789")).toBe(123456789123456789n);
  });
  it("rejects malformed or over-precise input", () => {
    for (const bad of ["", ".4", "4.", "-0.1", "+1", "1e-1", "0x10", " 0.1", "0.1 ", "0,1", "NaN", "Infinity", "0.0000000001", "1.2.3"]) {
      expect(() => parseSolToLamports(bad), bad).toThrow();
    }
  });
  it("RUNE parsing is 8 decimals", () => {
    expect(parseRune("15")).toBe(1_500_000_000n);
    expect(parseRune("0.02")).toBe(2_000_000n);
    expect(parseRune("0.00000001")).toBe(1n);
    expect(() => parseRune("0.000000001")).toThrow();
  });
  it("formatUnits round-trips parseDecimal", () => {
    for (const s of ["0.0", "1.0", "0.4", "0.000000001", "12.345678901"]) {
      expect(formatUnits(parseDecimal(s, 9), 9)).toBe(s);
    }
  });
});

describe("1e9 lamports -> 1e8 THORChain units = floor(lamports / 10)", () => {
  it("exhaustive for 0..100000", () => {
    for (let i = 0n; i <= 100_000n; i++) {
      const got = lamportsTo1e8(i);
      expect(got).toBe(refTo1e8(i));
      expect(got * 10n <= i && i < got * 10n + 10n).toBe(true);
    }
  });
  it("exhaustive window around the cap and around powers of ten", () => {
    const centers = [MAX_SOL_BRIDGE, 10n ** 9n, 10n ** 10n, 10n ** 18n, 2n ** 64n - 1n];
    for (const c of centers) {
      for (let d = -2000n; d <= 2000n; d++) {
        const v = c + d;
        if (v < 0n) continue;
        expect(lamportsTo1e8(v)).toBe(refTo1e8(v));
      }
    }
  });
  it("known values and inverse", () => {
    expect(lamportsTo1e8(400_000_000n)).toBe(40_000_000n);
    expect(lamportsTo1e8(9n)).toBe(0n);
    expect(lamportsTo1e8(19n)).toBe(1n);
    expect(e8ToLamports(40_000_000n)).toBe(400_000_000n);
    for (let e = 0n; e < 5000n; e++) expect(lamportsTo1e8(e8ToLamports(e))).toBe(e);
    expect(() => lamportsTo1e8(-1n)).toThrow();
  });
});

describe("MAX_SOL_BRIDGE hard cap", () => {
  it("is exactly 0.40 SOL", () => {
    expect(MAX_SOL_BRIDGE).toBe(400_000_000n);
  });
  it("0.40 ok, 0.400000001 fails", () => {
    expect(() => assertBridgeCap(parseSolToLamports("0.40"))).not.toThrow();
    expect(() => assertBridgeCap(parseSolToLamports("0.4"))).not.toThrow();
    expect(() => assertBridgeCap(parseSolToLamports("0.399999999"))).not.toThrow();
    expect(() => assertBridgeCap(parseSolToLamports("0.400000001"))).toThrow(/exceeds hard cap/);
    expect(() => assertBridgeCap(parseSolToLamports("0.41"))).toThrow(/exceeds hard cap/);
    expect(() => assertBridgeCap(parseSolToLamports("1"))).toThrow(/exceeds hard cap/);
    expect(() => assertBridgeCap(0n)).toThrow();
  });
});
