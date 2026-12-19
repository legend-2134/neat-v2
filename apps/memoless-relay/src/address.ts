// Address validation for the two chains the relay handles.
//
// Monero: Monero's own block base58 (8-byte blocks -> 11 chars) + Keccak-256 (the original
// Keccak padding, NOT NIST SHA3-256) 4-byte checksum + varint network byte. THORChain only
// pays Monero MAINNET addresses (common/xmr_address.go: 0x12 standard, 0x2a subaddress);
// our policy is stricter: refund addresses must be mainnet STANDARD (0x12). Integrated
// addresses are refused upstream as well.
//
// Solana: bitcoin-alphabet base58 decoding to exactly 32 bytes (no on-curve check: PDAs are
// valid destinations, and upstream IsValidSOLAddress only checks the length too).

import { keccak_256 } from "@noble/hashes/sha3.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { base58 } from "@scure/base";
import { badRequest } from "./errors.ts";

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ALPHABET_MAP: Record<string, number> = Object.fromEntries([...ALPHABET].map((c, i) => [c, i]));
/** Encoded length for a raw block of 0..8 bytes. */
const ENCODED_BLOCK_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11] as const;
const FULL_BLOCK = 8;
const FULL_ENCODED = 11;

export function moneroBase58Encode(data: Uint8Array): string {
  let out = "";
  for (let off = 0; off < data.length; off += FULL_BLOCK) {
    const chunk = data.subarray(off, off + FULL_BLOCK);
    let num = 0n;
    for (const b of chunk) num = (num << 8n) | BigInt(b);
    const size = ENCODED_BLOCK_SIZES[chunk.length]!;
    const buf: string[] = new Array<string>(size).fill("1");
    let i = size;
    while (num > 0n) {
      i -= 1;
      buf[i] = ALPHABET[Number(num % 58n)]!;
      num /= 58n;
    }
    out += buf.join("");
  }
  return out;
}

export function moneroBase58Decode(s: string): Uint8Array {
  const out: number[] = [];
  for (let off = 0; off < s.length; off += FULL_ENCODED) {
    const chunk = s.slice(off, off + FULL_ENCODED);
    const outLen = ENCODED_BLOCK_SIZES.indexOf(chunk.length as (typeof ENCODED_BLOCK_SIZES)[number]);
    if (outLen < 0) throw new Error("invalid Monero base58 length");
    let num = 0n;
    for (const c of chunk) {
      const d = ALPHABET_MAP[c];
      if (d === undefined) throw new Error("invalid Monero base58 character");
      num = num * 58n + BigInt(d);
    }
    if (num >> BigInt(8 * outLen) !== 0n) throw new Error("Monero base58 block overflow");
    for (let i = outLen - 1; i >= 0; i--) out.push(Number((num >> BigInt(8 * i)) & 0xffn));
  }
  return Uint8Array.from(out);
}

/** Monero network bytes (cryptonote_config.h). */
export const XMR_NET = {
  mainnet: { standard: 18, integrated: 19, subaddress: 42 },
  testnet: { standard: 53, integrated: 54, subaddress: 63 },
  stagenet: { standard: 24, integrated: 25, subaddress: 36 },
} as const;

export type XmrNetwork = keyof typeof XMR_NET;
export type XmrKind = "standard" | "integrated" | "subaddress";

export interface DecodedXmrAddress {
  network: XmrNetwork;
  kind: XmrKind;
  networkByte: number;
  spendPub: Uint8Array;
  viewPub: Uint8Array;
}

function classify(byte: number): { network: XmrNetwork; kind: XmrKind } | null {
  for (const network of Object.keys(XMR_NET) as XmrNetwork[]) {
    const n = XMR_NET[network];
    for (const kind of ["standard", "integrated", "subaddress"] as const) {
      if (n[kind] === byte) return { network, kind };
    }
  }
  return null;
}

/** Decodes any standard/subaddress (69-byte) or integrated (77-byte) Monero address. */
export function decodeXmrAddress(s: string): DecodedXmrAddress {
  if (typeof s !== "string" || s.length === 0) throw badRequest("xmr_address_invalid", "XMR address is empty");
  let raw: Uint8Array;
  try {
    raw = moneroBase58Decode(s);
  } catch (e) {
    throw badRequest("xmr_address_invalid", `XMR address is not valid Monero base58: ${(e as Error).message}`);
  }
  if (raw.length !== 69 && raw.length !== 77) {
    throw badRequest("xmr_address_invalid", `XMR address payload must be 69 or 77 bytes, got ${raw.length}`);
  }
  const body = raw.subarray(0, raw.length - 4);
  const ck = raw.subarray(raw.length - 4);
  const h = keccak_256(body);
  if (h[0] !== ck[0] || h[1] !== ck[1] || h[2] !== ck[2] || h[3] !== ck[3]) {
    throw badRequest("xmr_address_checksum", "XMR address checksum mismatch (Keccak-256)");
  }
  const networkByte = body[0]!;
  if (networkByte >= 0x80) throw badRequest("xmr_address_network", "XMR address uses an unknown multi-byte network prefix");
  const c = classify(networkByte);
  if (!c) throw badRequest("xmr_address_network", `XMR address network byte ${networkByte} is not a known Monero prefix`);
  const expectedLen = c.kind === "integrated" ? 77 : 69;
  if (raw.length !== expectedLen) {
    throw badRequest("xmr_address_invalid", `XMR ${c.kind} address must decode to ${expectedLen} bytes, got ${raw.length}`);
  }
  return { ...c, networkByte, spendPub: body.slice(1, 33), viewPub: body.slice(33, 65) };
}

function isPrimeOrderPoint(b: Uint8Array): boolean {
  try {
    const p = ed25519.Point.fromBytes(b);
    return !p.is0() && p.isTorsionFree();
  } catch {
    return false;
  }
}

/**
 * Relay refund-address policy: Monero MAINNET STANDARD only. Each rejected class gets its own
 * error code so the UI can explain it.
 */
export function validateXmrRefundAddress(s: string): DecodedXmrAddress {
  if (typeof s !== "string") throw badRequest("xmr_address_invalid", "xmr_refund_address must be a string");
  const d = decodeXmrAddress(s);
  if (d.network === "testnet") throw badRequest("xmr_address_testnet", "XMR testnet addresses are not accepted; use a Monero mainnet address");
  if (d.network === "stagenet") throw badRequest("xmr_address_stagenet", "XMR stagenet addresses are not accepted; use a Monero mainnet address");
  if (d.kind === "integrated") throw badRequest("xmr_address_integrated", "XMR integrated addresses are not accepted (THORChain cannot refund to them)");
  if (d.kind === "subaddress") throw badRequest("xmr_address_subaddress", "XMR subaddresses are not accepted; use your primary (standard, starts with 4) address");
  if (s.length !== 95) throw badRequest("xmr_address_invalid", "XMR standard address must be 95 characters");
  if (!isPrimeOrderPoint(d.spendPub) || !isPrimeOrderPoint(d.viewPub)) {
    throw badRequest("xmr_address_keys", "XMR address keys are not valid prime-order ed25519 points");
  }
  return d;
}

/** Vault (inbound) address sanity check: any Monero MAINNET standard or subaddress. */
export function isMainnetXmrVaultAddress(s: string): boolean {
  try {
    const d = decodeXmrAddress(s);
    return d.network === "mainnet" && d.kind !== "integrated";
  } catch {
    return false;
  }
}

export function encodeXmrAddress(networkByte: number, spendPub: Uint8Array, viewPub: Uint8Array, paymentId?: Uint8Array): string {
  const body = new Uint8Array(65 + (paymentId?.length ?? 0));
  body[0] = networkByte;
  body.set(spendPub, 1);
  body.set(viewPub, 33);
  if (paymentId) body.set(paymentId, 65);
  const ck = keccak_256(body).subarray(0, 4);
  const raw = new Uint8Array(body.length + 4);
  raw.set(body);
  raw.set(ck, body.length);
  return moneroBase58Encode(raw);
}

export function validateSolAddress(s: string): Uint8Array {
  if (typeof s !== "string" || s.length < 32 || s.length > 44) {
    throw badRequest("sol_address_invalid", "sol_destination must be a 32-44 character base58 Solana address");
  }
  let raw: Uint8Array;
  try {
    raw = base58.decode(s);
  } catch {
    throw badRequest("sol_address_invalid", "sol_destination is not valid base58");
  }
  if (raw.length !== 32) throw badRequest("sol_address_invalid", `sol_destination must decode to 32 bytes, got ${raw.length}`);
  if (raw.every((b) => b === 0)) throw badRequest("sol_address_invalid", "sol_destination is the System Program id");
  return raw;
}
