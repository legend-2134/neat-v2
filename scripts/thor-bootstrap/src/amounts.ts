// Exact decimal <-> integer conversions. No floating point anywhere.

import { LAMPORTS_PER_SOL, MAX_SOL_BRIDGE, THOR_ONE } from "./constants.ts";

const DECIMAL_RE = /^(\d+)(?:\.(\d+))?$/;

/** Parse a non-negative decimal string into integer base units with `decimals` places.
 * Rejects exponents, signs, whitespace, and more fractional digits than `decimals`
 * (never rounds silently). */
export function parseDecimal(input: string, decimals: number): bigint {
  if (typeof input !== "string") throw new Error("amount must be a string");
  const m = input.match(DECIMAL_RE);
  if (!m) throw new Error(`invalid decimal amount "${input}" (digits with optional '.' only)`);
  const whole = m[1] ?? "0";
  const frac = m[2] ?? "";
  if (frac.length > decimals) {
    throw new Error(`amount "${input}" has more than ${decimals} fractional digits`);
  }
  return BigInt(whole) * 10n ** BigInt(decimals) + BigInt(frac.padEnd(decimals, "0") || "0");
}

/** Format integer base units as a decimal string (trailing zeros trimmed, at least one decimal). */
export function formatUnits(value: bigint, decimals: number): string {
  const neg = value < 0n;
  const v = neg ? -value : value;
  const base = 10n ** BigInt(decimals);
  const whole = v / base;
  let frac = (v % base).toString().padStart(decimals, "0").replace(/0+$/, "");
  if (frac === "") frac = "0";
  return `${neg ? "-" : ""}${whole}.${frac}`;
}

export function parseSolToLamports(input: string): bigint {
  return parseDecimal(input, 9);
}

export function parseRune(input: string): bigint {
  return parseDecimal(input, 8);
}

/** Enforce the hard bridge cap. Throws above MAX_SOL_BRIDGE, or for a zero amount. */
export function assertBridgeCap(lamports: bigint): void {
  if (lamports <= 0n) throw new Error("amount must be greater than zero");
  if (lamports > MAX_SOL_BRIDGE) {
    throw new Error(
      `amount ${formatUnits(lamports, 9)} SOL exceeds hard cap MAX_SOL_BRIDGE=${formatUnits(MAX_SOL_BRIDGE, 9)} SOL`,
    );
  }
}

/** Lamports (1e9) -> THORChain 1e8 units: floor(lamports / 10), exactly as bifrost
 * convertLamportsToTHORChain (sol_scanner.go) does. */
export function lamportsTo1e8(lamports: bigint): bigint {
  if (lamports < 0n) throw new Error("negative lamports");
  return lamports / 10n;
}

/** 1e8 units -> lamports. */
export function e8ToLamports(e8: bigint): bigint {
  if (e8 < 0n) throw new Error("negative amount");
  return e8 * 10n;
}

export function lamportsToSolString(lamports: bigint): string {
  return formatUnits(lamports, 9);
}

export function e8ToString(e8: bigint): string {
  return formatUnits(e8, 8);
}

/** Parse a THORNode string integer field strictly. */
export function parseUintString(v: unknown, field: string): bigint {
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= 0) return BigInt(v);
  if (typeof v !== "string" || !/^\d+$/.test(v)) {
    throw new Error(`THORNode field ${field} is not an unsigned integer string: ${JSON.stringify(v)}`);
  }
  return BigInt(v);
}

export { LAMPORTS_PER_SOL, THOR_ONE };
