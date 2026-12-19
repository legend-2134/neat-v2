// Decimal string <-> integer base units, with no floating point anywhere.

export const SOL_DECIMALS = 9;
export const XMR_DECIMALS = 12;

/** "1.5" -> 1_500_000_000n for 9 decimals. Rejects signs, exponents, excess precision. */
export function parseUnits(input: string, decimals: number): bigint {
  const s = input.trim();
  if (!/^\d+(\.\d+)?$/.test(s)) throw new Error("enter a plain decimal amount");
  const [whole, frac = ""] = s.split(".");
  if (frac.length > decimals) throw new Error(`at most ${decimals} decimal places`);
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
}

/** 1_500_000_000n -> "1.5" for 9 decimals. */
export function formatUnits(v: bigint, decimals: number): string {
  const neg = v < 0n;
  const a = neg ? -v : v;
  const base = 10n ** BigInt(decimals);
  const frac = (a % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${a / base}${frac ? "." + frac : ""}`;
}

/** THORChain 1e8 units -> display string. */
export const format1e8 = (v: bigint | string) => formatUnits(BigInt(v), 8);

/** bps of `part` relative to `whole` (integer, floor). */
export function bps(part: bigint, whole: bigint): bigint {
  return whole === 0n ? 0n : (part * 10_000n) / whole;
}
