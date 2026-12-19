// THORChain memo construction + memoless amount codec (ports of
// crates/thorchain-router/src/{memo,memoless}.rs; upstream refs in that crate's SOURCES.md).

import { badRequest } from "./errors.ts";
import { enc } from "./bytes.ts";

/** constants.MaxMemoSize (bytes, including the REFERENCE:ASSET: prefix for MsgDeposit). */
export const MAX_MEMO_SIZE = 250;
/** constants.MaxBasisPts cap on affiliate bps. */
export const MAX_AFFILIATE_BPS = 1000;
export const XMR_ASSET = "XMR.XMR";
export const SOL_ASSET = "SOL.SOL";
export const REFERENCE_PREFIX = `REFERENCE:${XMR_ASSET}:`;
/** Bifrost XMR scanner: 1e8 = floor(piconero / 10_000). */
export const PICONEROS_PER_1E8 = 10_000n;

export const byteLength = (s: string): number => enc.encode(s).length;

/**
 * Upstream common.ValidateMemoCharacters: no Unicode Cc (U+0000..U+001F, U+007F..U+009F),
 * U+2028/U+2029, or bidi controls (U+061C, U+200E/F, U+202A..U+202E, U+2066..U+2069).
 */
export function memoCharacterError(memo: string): string | null {
  for (const ch of memo) {
    const c = ch.codePointAt(0)!;
    if (
      c <= 0x1f ||
      (c >= 0x7f && c <= 0x9f) ||
      c === 0x2028 ||
      c === 0x2029 ||
      c === 0x061c ||
      c === 0x200e ||
      c === 0x200f ||
      (c >= 0x202a && c <= 0x202e) ||
      (c >= 0x2066 && c <= 0x2069)
    ) {
      return `control character U+${c.toString(16).toUpperCase().padStart(4, "0")}`;
    }
  }
  return null;
}

/** Non-empty, <= 250 bytes, no control characters. */
export function validateMemo(memo: string): void {
  if (memo.length === 0) throw badRequest("memo_invalid", "memo is empty");
  const n = byteLength(memo);
  if (n > MAX_MEMO_SIZE) throw badRequest("memo_too_long", `memo is ${n} bytes, max ${MAX_MEMO_SIZE}`);
  const e = memoCharacterError(memo);
  if (e) throw badRequest("memo_invalid", `memo contains a ${e}`);
}

/** THORName rules (x/thorchain/memo/memo_thorname.go): 1-30 chars of [a-zA-Z0-9+_-]. */
export function isValidThorName(s: string): boolean {
  return /^[a-zA-Z0-9+_-]{1,30}$/.test(s);
}

export interface XmrToSolMemoParams {
  solDestination: string;
  xmrRefund: string;
  limit1e8: bigint;
  streamingInterval: number;
  streamingQuantity: number;
  affiliate?: string;
  affiliateBps: number;
}

/**
 * Tagged swap:  `=:SOL.SOL:<sol_dest>/<xmr_refund>:<limit>/<interval>/<qty>:<AFFILIATE>:<BPS>`
 * Untagged exit (`affiliateBps === 0`): `=:SOL.SOL:<sol_dest>/<xmr_refund>:<limit>/<interval>/<qty>`
 * (omits affiliate THORName and bps entirely so Midgard/indexers cannot fingerprint the exit).
 */
export function buildSwapMemo(p: XmrToSolMemoParams): string {
  for (const [name, v] of [
    ["sol_destination", p.solDestination],
    ["xmr_refund_address", p.xmrRefund],
  ] as const) {
    if (!v || /[:/\s]/.test(v)) throw badRequest("memo_invalid", `${name} contains a reserved character`);
  }
  if (!Number.isInteger(p.affiliateBps) || p.affiliateBps < 0 || p.affiliateBps > MAX_AFFILIATE_BPS) {
    throw badRequest("memo_invalid", `affiliate bps must be 0..${MAX_AFFILIATE_BPS}`);
  }
  const base = `=:${SOL_ASSET}:${p.solDestination}/${p.xmrRefund}:${p.limit1e8}/${p.streamingInterval}/${p.streamingQuantity}`;
  let memo: string;
  if (p.affiliateBps === 0) {
    memo = base;
  } else {
    const aff = p.affiliate ?? "";
    if (!aff || /[:/\s]/.test(aff)) throw badRequest("memo_invalid", "affiliate contains a reserved character");
    if (!isValidThorName(aff)) throw badRequest("memo_invalid", "affiliate THORName is invalid");
    memo = `${base}:${aff}:${p.affiliateBps}`;
  }
  validateMemo(memo);
  return memo;
}

/** `REFERENCE:XMR.XMR:<memo>`, capped at 250 bytes total (MsgDeposit.ValidateBasic). */
export function buildRegistrationMemo(swapMemo: string): string {
  const s = REFERENCE_PREFIX + swapMemo;
  validateMemo(s);
  return s;
}

/** Amount <-> reference codec for a given MemolessTxnRefCount (handler_observed_tx_helpers.go). */
export class ReferenceCodec {
  readonly len: number;
  readonly modulus: bigint;
  constructor(readonly refCount: bigint) {
    if (refCount <= 0n) throw new Error("MemolessTxnRefCount must be > 0");
    this.len = refCount.toString().length;
    if (this.len > 19) throw new Error(`reference length ${this.len} exceeds 19`);
    this.modulus = 10n ** BigInt(this.len);
  }

  /** Parses a reference exactly as THORNode returns it: `len` digits, 1..=refCount. */
  parseReference(s: string): bigint {
    if (s.length !== this.len || !/^\d+$/.test(s)) throw new Error(`reference ${JSON.stringify(s)} must be exactly ${this.len} digits`);
    const n = BigInt(s);
    if (n === 0n || n > this.refCount) throw new Error(`reference ${s} outside 1..=${this.refCount}`);
    return n;
  }

  /** Port of ExtractReferenceFromAmount for a 1e8-normalised amount. */
  extractReference(amount1e8: bigint): string {
    if (amount1e8 <= 0n) throw new Error("zero amount");
    const r = amount1e8 % this.modulus;
    if (r === 0n) throw new Error(`amount ${amount1e8} is divisible by ${this.modulus}: zero reference`);
    return r.toString().padStart(this.len, "0");
  }

  /** Largest A <= desired with A % 10^len == reference (never rounds up). */
  encodeAmount(desired1e8: bigint, reference: string, dust1e8: bigint): bigint {
    const r = this.parseReference(reference);
    const m = this.modulus;
    const base = desired1e8 - (desired1e8 % m);
    let a: bigint;
    if (base + r <= desired1e8) a = base + r;
    else if (base >= m) a = base - m + r;
    else throw new Error(`amount ${desired1e8} too small to encode reference ${reference}`);
    if (a < dust1e8) throw new Error(`encoded amount ${a} below dust ${dust1e8}`);
    if (a > 0xffffffffffffffffn) throw new Error("encoded amount exceeds uint64");
    return a;
  }
}

export const piconerosTo1e8 = (p: bigint): bigint => p / PICONEROS_PER_1E8;

export interface XmrMemolessAmount {
  amount1e8: bigint;
  /** amount1e8 * 10_000 exactly, so Bifrost's floor division returns amount1e8. */
  piconeros: bigint;
}

export function encodeXmrAmount(codec: ReferenceCodec, desiredPiconeros: bigint, reference: string, dust1e8: bigint): XmrMemolessAmount {
  const amount1e8 = codec.encodeAmount(piconerosTo1e8(desiredPiconeros), reference, dust1e8);
  return { amount1e8, piconeros: amount1e8 * PICONEROS_PER_1E8 };
}

export function decodeXmrAmount(codec: ReferenceCodec, piconeros: bigint): string {
  return codec.extractReference(piconerosTo1e8(piconeros));
}
