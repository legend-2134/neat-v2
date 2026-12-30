// Client-side Hidden Monero Address vault for Neat Settings.
// Hardened per Claude Code (C6, M4) & Gemini Neon (HIGH-2) adversarial red-teams:
// - Strict Monero Base58 + Keccak-256 4-byte checksum validation for BOTH mainnet standard (4..., 0x12)
//   and mainnet subaddresses (8..., 0x2a); rejects testnet, stagenet, integrated, and bad checksums.
// - Defaults to Session-Only RAM storage (zero localStorage writes).
// - Opt-in browser persistence uses AES-256-GCM with PBKDF2-SHA256 (600,000 iters, >= 12-char passphrase)
//   OR HKDF-SHA256 from a deterministic wallet signature — strictly BANS brute-forceable 6-digit numeric PINs.
// - Never transmitted to any Neat/Vercel API; only sealed inside client-side X25519 enclave ciphertexts.

import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { keccak256, toUtf8Bytes } from "ethers";

const XMR_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const XMR_B58_MAP = new Map<string, bigint>(
  Array.from(XMR_B58_ALPHABET).map((ch, idx) => [ch, BigInt(idx)]),
);
const FULL_BLOCK_CHARS = 11;
const FULL_BLOCK_BYTES = 8;
const LAST_BLOCK_BYTES = 5; // 95 = 8 * 11 + 7 -> 8 * 8 + 5 = 69 bytes

const MAINNET_STANDARD_PREFIX = 18; // 0x12 -> '4...'
const MAINNET_SUBADDRESS_PREFIX = 42; // 0x2a -> '8...'

export const XMR_HIDDEN_ADDR_STORAGE_KEY = "neat_xmr_hidden_addr_v1";
export const XMR_MIN_PASSPHRASE_LENGTH = 12;
const PBKDF2_ITERATIONS = 600_000;

export type XmrAddressValidationResult =
  | {
      ok: true;
      address: string;
      kind: "standard" | "subaddress";
      masked: string;
      /** 4-hex-char checksum fingerprint for pre-seal user visual confirmation. */
      fingerprint: string;
    }
  | {
      ok: false;
      error: string;
    };

function decodeMoneroB58Block(block: string, outLen: number): Uint8Array | null {
  let num = 0n;
  for (let i = 0; i < block.length; i++) {
    const digit = XMR_B58_MAP.get(block[i]);
    if (digit === undefined) return null;
    num = num * 58n + digit;
  }
  const maxVal = 1n << BigInt(outLen * 8);
  if (num >= maxVal) return null;
  const out = new Uint8Array(outLen);
  for (let i = outLen - 1; i >= 0; i--) {
    out[i] = Number(num & 0xffn);
    num >>= 8n;
  }
  return out;
}

/**
 * Validates a mainnet Monero address (95-char standard `4...` or subaddress `8...`)
 * using exact Monero Base58 block decoding + Keccak-256 4-byte checksum verification.
 */
export function validateMainnetMoneroAddress(raw: string): XmrAddressValidationResult {
  const addr = raw.trim();
  if (addr.length !== 95) {
    return {
      ok: false,
      error: "Mainnet Monero address must be 95 characters (4… primary or 8… subaddress).",
    };
  }
  const decoded = new Uint8Array(69);
  let offset = 0;
  for (let i = 0; i < 8; i++) {
    const chunk = decodeMoneroB58Block(
      addr.slice(i * FULL_BLOCK_CHARS, (i + 1) * FULL_BLOCK_CHARS),
      FULL_BLOCK_BYTES,
    );
    if (!chunk) return { ok: false, error: "Invalid Base58 characters in Monero address." };
    decoded.set(chunk, offset);
    offset += FULL_BLOCK_BYTES;
  }
  const tail = decodeMoneroB58Block(addr.slice(8 * FULL_BLOCK_CHARS), LAST_BLOCK_BYTES);
  if (!tail) return { ok: false, error: "Invalid Base58 tail in Monero address." };
  decoded.set(tail, offset);

  const prefix = decoded[0];
  let kind: "standard" | "subaddress";
  if (prefix === MAINNET_STANDARD_PREFIX) {
    kind = "standard";
  } else if (prefix === MAINNET_SUBADDRESS_PREFIX) {
    kind = "subaddress";
  } else {
    return {
      ok: false,
      error: "Only Monero Mainnet standard (4…) and subaddress (8…) addresses are supported.",
    };
  }

  // Keccak-256 over first 65 bytes; first 4 bytes must match bytes [65..69]
  const payload = decoded.slice(0, 65);
  const checksumHex = keccak256(payload).slice(2, 10).toLowerCase();
  const actualHex = Array.from(decoded.slice(65, 69))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  if (checksumHex !== actualHex) {
    return { ok: false, error: "Monero address checksum mismatch — verify every character." };
  }

  // Real Ed25519 curve-point decompression on BOTH public spend [1..33] and public view [33..65]
  // keys (rejects off-curve points & identity/low-order torsion points — Neon M3 / Claude M6).
  try {
    const spendPt = ed25519.Point.fromBytes(decoded.slice(1, 33));
    const viewPt = ed25519.Point.fromBytes(decoded.slice(33, 65));
    if (spendPt.equals(ed25519.Point.ZERO) || viewPt.equals(ed25519.Point.ZERO)) {
      return { ok: false, error: "Monero address contains an invalid identity curve point." };
    }
    if (spendPt.isSmallOrder() || viewPt.isSmallOrder() || !spendPt.isTorsionFree() || !viewPt.isTorsionFree()) {
      return { ok: false, error: "Monero address contains a weak low-order or non-prime torsion point." };
    }
  } catch {
    return { ok: false, error: "Monero address contains an off-curve Ed25519 public key." };
  }

  return {
    ok: true,
    address: addr,
    kind,
    masked: `${addr.slice(0, 4)}…${addr.slice(-4)}`,
    fingerprint: checksumHex.slice(0, 4).toUpperCase(),
  };
}

export interface EncryptedHiddenXmrRecord {
  version: 1;
  kdf: "pbkdf2-sha256-600k" | "wallet-sig-hkdf";
  saltB64: string;
  ivB64: string;
  ctB64: string;
  fingerprint: string;
  kind: "standard" | "subaddress";
}

function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Rejects weak/short/numeric-only/low-diversity passphrases (Claude C6 & M9 / Neon M6). */
export function validateSettingsPassphrase(rawPassphrase: string): string | null {
  const passphrase = rawPassphrase.normalize("NFC");
  if (passphrase.length < XMR_MIN_PASSPHRASE_LENGTH) {
    return `Passphrase must be at least ${XMR_MIN_PASSPHRASE_LENGTH} characters (numeric PINs are not allowed).`;
  }
  if (/^\d+$/.test(passphrase)) {
    return "Numeric-only PINs are blocked — include letters or words in your passphrase.";
  }
  const uniqueChars = new Set(Array.from(passphrase)).size;
  if (uniqueChars < 6) {
    return "Passphrase is too repetitive — use at least 6 distinct characters.";
  }
  let classes = 0;
  if (/[a-z]/.test(passphrase)) classes++;
  if (/[A-Z]/.test(passphrase)) classes++;
  if (/\d/.test(passphrase)) classes++;
  if (/[^A-Za-z0-9]/.test(passphrase)) classes++;
  if (classes < 2) {
    return "Passphrase must combine at least 2 character classes (e.g. words + digits or symbols).";
  }
  return null;
}

/** Mandatory origin- and salt-bound wallet signature message template (blocks cross-dApp replay — Neon H9 / Claude M9). */
export function buildHiddenXmrWalletSignMessage(origin: string, saltB64: string): string {
  return `Neat v3 Private XMR Settings Key\nOrigin: ${origin}\nSalt: ${saltB64}\nVersion: 2`;
}

async function deriveAesKeyFromPassphrase(
  rawPassphrase: string,
  salt: Uint8Array,
): Promise<CryptoKey> {
  if (salt.length !== 16) throw new Error("Invalid KDF salt length (expected 16 bytes).");
  const passphrase = rawPassphrase.normalize("NFC");
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toUtf8Bytes(passphrase) as BufferSource,
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: salt as BufferSource, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function deriveAesKeyFromWalletSig(
  walletSignature: Uint8Array,
  salt: Uint8Array,
  origin: string,
): Promise<CryptoKey> {
  if (salt.length !== 16) throw new Error("Invalid KDF salt length (expected 16 bytes).");
  if (walletSignature.length !== 64) {
    throw new Error("Wallet signature must be a 64-byte Ed25519 signature.");
  }
  const raw = hkdf(
    sha256,
    walletSignature,
    salt,
    toUtf8Bytes(`neat-v3-xmr-settings:${origin}`),
    32,
  );
  const key = await crypto.subtle.importKey("raw", raw as BufferSource, "AES-GCM", false, [
    "encrypt",
    "decrypt",
  ]);
  raw.fill(0);
  return key;
}

/** Encrypts a validated Monero address strictly client-side under a strong passphrase. */
export async function encryptHiddenXmrAddressWithPassphrase(
  address: string,
  passphrase: string,
): Promise<EncryptedHiddenXmrRecord> {
  const check = validateMainnetMoneroAddress(address);
  if (!check.ok) throw new Error(check.error);
  const pwErr = validateSettingsPassphrase(passphrase);
  if (pwErr) throw new Error(pwErr);

  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(salt);
  crypto.getRandomValues(iv);

  const key = await deriveAesKeyFromPassphrase(passphrase, salt);
  const aad = toUtf8Bytes(`neat-xmr-settings-v1:${check.fingerprint}`);
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
    key,
    toUtf8Bytes(check.address) as BufferSource,
  );

  return {
    version: 1,
    kdf: "pbkdf2-sha256-600k",
    saltB64: bytesToB64(salt),
    ivB64: bytesToB64(iv),
    ctB64: bytesToB64(new Uint8Array(ctBuf)),
    fingerprint: check.fingerprint,
    kind: check.kind,
  };
}

/** Decrypts a passphrase-encrypted hidden Monero address record in browser RAM. */
export async function decryptHiddenXmrAddressWithPassphrase(
  record: EncryptedHiddenXmrRecord,
  passphrase: string,
): Promise<string> {
  if (record.version !== 1 || record.kdf !== "pbkdf2-sha256-600k") {
    throw new Error("Unsupported encrypted XMR settings record.");
  }
  const salt = b64ToBytes(record.saltB64);
  const iv = b64ToBytes(record.ivB64);
  if (salt.length !== 16 || iv.length !== 12) {
    throw new Error("Invalid salt or IV length in encrypted XMR settings record.");
  }
  const ct = b64ToBytes(record.ctB64);
  const key = await deriveAesKeyFromPassphrase(passphrase, salt);
  const aad = toUtf8Bytes(`neat-xmr-settings-v1:${record.fingerprint}`);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
    key,
    ct as BufferSource,
  );
  const addr = new TextDecoder().decode(ptBuf);
  const check = validateMainnetMoneroAddress(addr);
  if (!check.ok || check.fingerprint !== record.fingerprint) {
    throw new Error("Decrypted Monero address failed integrity verification.");
  }
  return check.address;
}

/** Encrypts a validated Monero address under a deterministic Solana wallet signature (256-bit entropy). */
export async function encryptHiddenXmrAddressWithWalletSig(
  address: string,
  walletSignature: Uint8Array,
  origin: string,
  providedSaltB64?: string,
): Promise<EncryptedHiddenXmrRecord> {
  const check = validateMainnetMoneroAddress(address);
  if (!check.ok) throw new Error(check.error);

  const salt = new Uint8Array(16);
  if (providedSaltB64) {
    const decodedSalt = b64ToBytes(providedSaltB64);
    if (decodedSalt.length !== 16) throw new Error("Invalid KDF salt length (expected 16 bytes).");
    salt.set(decodedSalt);
  } else {
    crypto.getRandomValues(salt);
  }
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);

  const key = await deriveAesKeyFromWalletSig(walletSignature, salt, origin);
  const aad = toUtf8Bytes(`neat-xmr-settings-v1:${check.fingerprint}`);
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
    key,
    toUtf8Bytes(check.address) as BufferSource,
  );

  return {
    version: 1,
    kdf: "wallet-sig-hkdf",
    saltB64: bytesToB64(salt),
    ivB64: bytesToB64(iv),
    ctB64: bytesToB64(new Uint8Array(ctBuf)),
    fingerprint: check.fingerprint,
    kind: check.kind,
  };
}

export async function decryptHiddenXmrAddressWithWalletSig(
  record: EncryptedHiddenXmrRecord,
  walletSignature: Uint8Array,
  origin: string,
): Promise<string> {
  if (record.version !== 1 || record.kdf !== "wallet-sig-hkdf") {
    throw new Error("Unsupported wallet-encrypted XMR settings record.");
  }
  const salt = b64ToBytes(record.saltB64);
  const iv = b64ToBytes(record.ivB64);
  if (salt.length !== 16 || iv.length !== 12) {
    throw new Error("Invalid salt or IV length in encrypted XMR settings record.");
  }
  const ct = b64ToBytes(record.ctB64);
  const key = await deriveAesKeyFromWalletSig(walletSignature, salt, origin);
  const aad = toUtf8Bytes(`neat-xmr-settings-v1:${record.fingerprint}`);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: iv as BufferSource, additionalData: aad as BufferSource },
    key,
    ct as BufferSource,
  );
  const addr = new TextDecoder().decode(ptBuf);
  const check = validateMainnetMoneroAddress(addr);
  if (!check.ok || check.fingerprint !== record.fingerprint) {
    throw new Error("Decrypted Monero address failed integrity verification.");
  }
  return check.address;
}

/**
 * Module-private session RAM cache (default mode: zero localStorage writes, cleared on tab close).
 */
let sessionOnlyXmrAddress: string | null = null;

export function setSessionHiddenXmrAddress(raw: string): XmrAddressValidationResult {
  const res = validateMainnetMoneroAddress(raw);
  if (!res.ok) return res;
  sessionOnlyXmrAddress = res.address;
  return res;
}

export function getSessionHiddenXmrAddress(): string | null {
  return sessionOnlyXmrAddress;
}

/** Wipes unlocked Monero address from browser RAM ONLY without deleting persisted encrypted storage (Neon M6). */
export function lockSessionHiddenXmrAddress(): void {
  sessionOnlyXmrAddress = null;
}

export function clearHiddenXmrAddress(storage?: Storage): void {
  sessionOnlyXmrAddress = null;
  try {
    (storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined))?.removeItem(
      XMR_HIDDEN_ADDR_STORAGE_KEY,
    );
  } catch {
    // Ignore storage access errors in restricted frames
  }
}

export function loadEncryptedHiddenXmrRecord(storage?: Storage): EncryptedHiddenXmrRecord | null {
  try {
    const raw = (
      storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined)
    )?.getItem(XMR_HIDDEN_ADDR_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as EncryptedHiddenXmrRecord;
    if (parsed?.version !== 1 || !parsed.ctB64 || !parsed.ivB64 || !parsed.saltB64) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function saveEncryptedHiddenXmrRecord(
  record: EncryptedHiddenXmrRecord,
  storage?: Storage,
): void {
  const st = storage ?? (typeof localStorage !== "undefined" ? localStorage : undefined);
  if (!st) throw new Error("Browser storage unavailable.");
  st.setItem(XMR_HIDDEN_ADDR_STORAGE_KEY, JSON.stringify(record));
}
