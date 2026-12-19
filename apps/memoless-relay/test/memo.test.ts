import { describe, expect, it } from "vitest";
import {
  buildRegistrationMemo,
  buildSwapMemo,
  decodeXmrAmount,
  encodeXmrAmount,
  MAX_MEMO_SIZE,
  memoCharacterError,
  ReferenceCodec,
  REFERENCE_PREFIX,
  validateMemo,
} from "../src/memo.ts";
import { RelayError } from "../src/errors.ts";
import { SOL_DEST, XMR_GENERAL_FUND } from "./helpers.ts";

describe("reference codec (ported vectors from crates/thorchain-router/src/memoless.rs)", () => {
  it("reference length follows MemolessTxnRefCount digits", () => {
    for (const [rc, len, m] of [
      [1n, 1, 10n],
      [9n, 1, 10n],
      [10n, 2, 100n],
      [99_999n, 5, 100_000n],
      [100_000n, 6, 1_000_000n],
    ] as const) {
      const c = new ReferenceCodec(rc);
      expect([c.len, c.modulus]).toEqual([len, m]);
    }
    expect(() => new ReferenceCodec(0n)).toThrow();
    expect(() => new ReferenceCodec(0xffffffffffffffffn)).toThrow(); // 20 digits
  });

  it("extracts like upstream", () => {
    const c = new ReferenceCodec(99_999n);
    expect(c.extractReference(5_020_002n)).toBe("20002");
    expect(c.extractReference(100_012_345n)).toBe("12345"); // live mainnet preflight fixture
    expect(c.extractReference(1n)).toBe("00001");
    expect(() => c.extractReference(50_000_000n)).toThrow(/zero reference/);
    expect(() => c.extractReference(0n)).toThrow();
  });

  it("encodes the largest amount <= desired (docs example rounds down)", () => {
    const c = new ReferenceCodec(99_999n);
    expect(c.encodeAmount(5_000_000n, "20002", 0n)).toBe(4_920_002n);
    expect(c.encodeAmount(5_020_002n, "20002", 0n)).toBe(5_020_002n);
    expect(c.encodeAmount(5_020_001n, "20002", 0n)).toBe(4_920_002n);
    expect(c.encodeAmount(1_000_000n, "00001", 0n)).toBe(900_001n);
    for (const bad of ["1", "000001", "00000", "12a45"]) expect(() => c.encodeAmount(1_000_000n, bad, 0n)).toThrow();
    expect(() => c.encodeAmount(20_001n, "20002", 0n)).toThrow(/too small/);
    expect(() => c.encodeAmount(20_002n, "00005", 10_000n)).toThrow(/dust/);
    expect(() => new ReferenceCodec(50_000n).encodeAmount(10_000_000n, "50001", 0n)).toThrow();
  });

  it("round-trips exhaustively: reference preserved, never above desired, within one modulus", () => {
    for (const rc of [9n, 99n, 999n, 99_999n, 5n, 50_000n]) {
      const c = new ReferenceCodec(rc);
      const m = c.modulus;
      for (const r of [1n, 2n, rc / 2n, rc - 1n, rc].filter((x) => x >= 1n)) {
        const rs = r.toString().padStart(c.len, "0");
        for (const desired of [r, m, m * 3n + 1n, m * 8n - 1n, 123_456_789_012n, 0xffffffffffffffffn]) {
          let a: bigint;
          try {
            a = c.encodeAmount(desired, rs, 0n);
          } catch {
            expect(desired < r).toBe(true);
            continue;
          }
          expect(a <= desired).toBe(true);
          expect(desired - a < m).toBe(true);
          expect(c.extractReference(a)).toBe(rs);
        }
      }
    }
  });

  it("XMR scaling: exact = amount_1e8 * 10_000, floor-safe, <= requested", () => {
    const c = new ReferenceCodec(99_999n);
    const desired = 1_500_000_000_000n; // 1.5 XMR
    const a = encodeXmrAmount(c, desired, "04242", 10_000n);
    expect(a.amount1e8).toBe(149_904_242n);
    expect(a.piconeros).toBe(1_499_042_420_000n);
    expect(a.piconeros).toBe(a.amount1e8 * 10_000n);
    expect(a.piconeros <= desired).toBe(true);
    expect(decodeXmrAmount(c, a.piconeros)).toBe("04242");
    expect(decodeXmrAmount(c, a.piconeros + 9_999n)).toBe("04242");
    expect(decodeXmrAmount(c, a.piconeros + 10_000n)).toBe("04243");
    expect(encodeXmrAmount(c, 1_500_000_009_999n, "04242", 10_000n)).toEqual(a);
  });
});

describe("memo rules", () => {
  it("character rules match upstream ValidateMemoCharacters", () => {
    expect(memoCharacterError("=:a:b |free text ünïcødé 🙂")).toBeNull();
    for (const bad of ["\0", "\t", "\n", "\r", "\u007f", "\u0085", "\u009f", " ", " ", "؜", "‎", "‏", "‪", "‮", "⁦", "⁩"]) {
      expect(memoCharacterError(`=:a${bad}b`)).not.toBeNull();
    }
    for (const ok of [" ", "‍", "‧", " ", "⁥", "⁪"]) expect(memoCharacterError(`=:a${ok}b`)).toBeNull();
  });

  it("250-byte cap counts bytes, including the REFERENCE prefix", () => {
    expect(() => validateMemo("a".repeat(250))).not.toThrow();
    expect(() => validateMemo("a".repeat(251))).toThrow(RelayError);
    expect(() => validateMemo("é".repeat(126))).toThrow(/252 bytes/);
    const inner = "a".repeat(MAX_MEMO_SIZE - REFERENCE_PREFIX.length);
    expect(buildRegistrationMemo(inner)).toHaveLength(250);
    try {
      buildRegistrationMemo(inner + "a");
      expect.unreachable();
    } catch (e) {
      expect((e as RelayError).code).toBe("memo_too_long");
    }
  });

  it("builds the exact swap memo with our affiliate", () => {
    const memo = buildSwapMemo({ solDestination: SOL_DEST, xmrRefund: XMR_GENERAL_FUND, limit1e8: 123456n, streamingInterval: 1, streamingQuantity: 0, affiliate: "xsol", affiliateBps: 25 });
    expect(memo).toBe(`=:SOL.SOL:${SOL_DEST}/${XMR_GENERAL_FUND}:123456/1/0:xsol:25`);
    const reg = buildRegistrationMemo(memo);
    expect(reg).toBe(`REFERENCE:XMR.XMR:${memo}`);
    expect(new TextEncoder().encode(reg).length).toBeLessThanOrEqual(250);
  });

  it("realistic worst case still fits: 44-char SOL, 95-char XMR, u64 limit, max interval/qty, 30-char THORName", () => {
    const memo = buildSwapMemo({
      solDestination: SOL_DEST + "", // 44 chars
      xmrRefund: XMR_GENERAL_FUND,
      limit1e8: 0xffffffffffffffffn,
      streamingInterval: 14_400,
      streamingQuantity: 1_000,
      affiliate: "a".repeat(30),
      affiliateBps: 1000,
    });
    const reg = buildRegistrationMemo(memo);
    expect(new TextEncoder().encode(reg).length).toBeLessThanOrEqual(250);
  });

  it("rejects reserved characters and bad affiliate params", () => {
    const base = { solDestination: SOL_DEST, xmrRefund: XMR_GENERAL_FUND, limit1e8: 0n, streamingInterval: 0, streamingQuantity: 0, affiliate: "xsol", affiliateBps: 25 };
    expect(() => buildSwapMemo({ ...base, solDestination: "a:b" })).toThrow();
    expect(() => buildSwapMemo({ ...base, xmrRefund: "x/y" })).toThrow();
    expect(() => buildSwapMemo({ ...base, affiliate: "bad name" })).toThrow();
    expect(() => buildSwapMemo({ ...base, affiliateBps: 1001 })).toThrow();
  });
});
