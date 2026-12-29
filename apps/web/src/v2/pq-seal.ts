// Hybrid Post-Quantum Job & Recovery Transcript Sealing (`NIST FIPS 203 ML-KEM-768 + X25519 + AES-256-GCM`)
// Defeats Harvest-Now-Decrypt-Later (HNDL) attacks against Oasis Sapphire ciphertexts & WAL transcripts:
// decrypting a harvested payload requires breaking BOTH ML-KEM-768 (Module-LWE) AND X25519 AND AES-256-GCM.

import { gcm } from "@noble/ciphers/aes.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { toUtf8Bytes } from "ethers";
import { MAX_SEALED_PAYLOAD_BYTES } from "./crypto";

export const PQ_HYBRID_ENVELOPE_VERSION = 2;
export const MLKEM768_PUBLIC_KEY_BYTES = 1184;
export const MLKEM768_SECRET_KEY_BYTES = 2400;
export const MLKEM768_CIPHERTEXT_BYTES = 1088;
export const PQ_HYBRID_OVERHEAD_BYTES = 1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + 16; // 1149 bytes

const HKDF_PQ_SALT = toUtf8Bytes("neat-pq-hybrid-mlkem768-x25519-v2");
const CTX_JOB_TAG = toUtf8Bytes("neat-pq-ctx-job-v2");
const CTX_WAL_TAG = toUtf8Bytes("neat-pq-ctx-wal-v2");

export type PqEnvelopeContext = "job" | "wal";

function contextTagBytes(ctx: PqEnvelopeContext): Uint8Array {
  return ctx === "wal" ? CTX_WAL_TAG : CTX_JOB_TAG;
}

function buildContextAad(jobIdBytes: Uint8Array, ctx: PqEnvelopeContext): Uint8Array {
  const tag = contextTagBytes(ctx);
  const aad = new Uint8Array(1 + 32 + tag.length);
  aad[0] = PQ_HYBRID_ENVELOPE_VERSION;
  aad.set(jobIdBytes, 1);
  aad.set(tag, 33);
  return aad;
}

export interface HybridPqPublicKey {
  x25519PublicKey: Uint8Array; // 32 bytes
  mlKem768PublicKey: Uint8Array; // 1184 bytes
}

export interface HybridPqSecretKey {
  x25519SecretKey: Uint8Array; // 32 bytes
  mlKem768SecretKey: Uint8Array; // 2400 bytes
}

export interface HybridPqKeypair {
  publicKey: HybridPqPublicKey;
  secretKey: HybridPqSecretKey;
}

/** Generate a fresh Hybrid Post-Quantum (`ML-KEM-768 + X25519`) keypair using OS CSPRNG. */
export function generateHybridPqKeypair(): HybridPqKeypair {
  const x25519SecretKey = new Uint8Array(32);
  crypto.getRandomValues(x25519SecretKey);
  const x25519PublicKey = x25519.getPublicKey(x25519SecretKey);

  const kemSeed = new Uint8Array(64);
  crypto.getRandomValues(kemSeed);
  try {
    const kem = ml_kem768.keygen(kemSeed);
    return {
      publicKey: {
        x25519PublicKey,
        mlKem768PublicKey: kem.publicKey,
      },
      secretKey: {
        x25519SecretKey,
        mlKem768SecretKey: kem.secretKey,
      },
    };
  } finally {
    kemSeed.fill(0);
  }
}

/**
 * Full-transcript hybrid KEM combiner:
 *   `ikm  = mlkem_ss[32] || x25519_ss[32]`
 *   `info = eph_x25519_pub[32] || rx_x25519_pub[32] || SHA256(mlkem_ct)[32] || SHA256(rx_mlkem_pk)[32]`
 *   `key  = HKDF-SHA256(ikm, "neat-pq-hybrid-mlkem768-x25519-v2", info, 32)`
 */
function deriveHybridPqAeadKey(
  mlKemShared: Uint8Array,
  x25519Shared: Uint8Array,
  ephX25519Pub: Uint8Array,
  rxX25519Pub: Uint8Array,
  mlKemCt: Uint8Array,
  rxMlKemPub: Uint8Array,
  ctx: PqEnvelopeContext,
): Uint8Array {
  const ikm = new Uint8Array(64);
  ikm.set(mlKemShared, 0);
  ikm.set(x25519Shared, 32);

  const tag = contextTagBytes(ctx);
  const info = new Uint8Array(128 + 1 + tag.length);
  info.set(ephX25519Pub, 0);
  info.set(rxX25519Pub, 32);
  info.set(sha256(mlKemCt), 64);
  info.set(sha256(rxMlKemPub), 96);
  info[128] = PQ_HYBRID_ENVELOPE_VERSION;
  info.set(tag, 129);

  try {
    return hkdf(sha256, ikm, HKDF_PQ_SALT, info, 32);
  } finally {
    ikm.fill(0);
  }
}

/**
 * Frame plaintext with a 4-byte big-endian length prefix and optional zero-padding to a fixed
 * constant bucket size so ciphertext lengths never leak address count or split-leg count.
 */
function frameAndPadPlaintext(plaintext: Uint8Array, padToBodyBytes?: number): Uint8Array {
  const minBody = 4 + plaintext.length;
  let targetBody = minBody;
  if (padToBodyBytes !== undefined) {
    if (minBody > padToBodyBytes) {
      throw new Error(`Plaintext (${minBody}B) exceeds fixed constant pad bucket (${padToBodyBytes}B)`);
    }
    targetBody = padToBodyBytes;
  }
  const buf = new Uint8Array(targetBody);
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  dv.setUint32(0, plaintext.length, false);
  buf.set(plaintext, 4);
  return buf;
}

const X25519_SMALL_ORDER_HEX = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
  "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]);

function isSmallOrderX25519(pub: Uint8Array): boolean {
  let h = "";
  for (let i = 0; i < pub.length; i++) h += pub[i].toString(16).padStart(2, "0");
  return X25519_SMALL_ORDER_HEX.has(h);
}

/** FIPS 203 §7.2 encapsulation key modulus check: every 12-bit coefficient in [0..1152) must be < 3329. */
function assertValidMlKem768PublicKey(pk: Uint8Array): void {
  if (pk.length !== MLKEM768_PUBLIC_KEY_BYTES) {
    throw new Error(`recipient mlKem768PublicKey must be ${MLKEM768_PUBLIC_KEY_BYTES} bytes`);
  }
  for (let i = 0; i < 1152; i += 3) {
    const c0 = pk[i] | ((pk[i + 1] & 0x0f) << 8);
    const c1 = (pk[i + 1] >> 4) | (pk[i + 2] << 4);
    if (c0 >= 3329 || c1 >= 3329) {
      throw new Error("Invalid ML-KEM-768 public key coefficient (>= 3329)");
    }
  }
}

function unframePlaintext(framed: Uint8Array): Uint8Array {
  if (framed.length < 4) throw new Error("Truncated PQ hybrid framed payload");
  const dv = new DataView(framed.buffer, framed.byteOffset, framed.byteLength);
  const len = dv.getUint32(0, false);
  if (4 + len > framed.length) {
    throw new Error("Corrupted PQ hybrid plaintext length prefix");
  }
  // Enforce canonical zero padding on all trailing bytes (parity with Rust pq_crypto.rs)
  let nonZeroPad = 0;
  for (let i = 4 + len; i < framed.length; i++) {
    nonZeroPad |= framed[i];
  }
  if (nonZeroPad !== 0) {
    throw new Error("Non-canonical PQ hybrid zero padding");
  }
  return framed.slice(4, 4 + len);
}

/**
 * Seals arbitrary bytes using Hybrid Post-Quantum `ML-KEM-768 + X25519 + AES-256-GCM` (Envelope v2)
 * bound to 32-byte `jobIdBytes` as authenticated AAD.
 *
 * Wire layout:
 *   `[0]`          version (`0x02`)
 *   `[1..33]`      ephemeral X25519 pubkey (`32 B`)
 *   `[33..1121]`   ML-KEM-768 ciphertext (`1088 B`)
 *   `[1121..1133]` AES-256-GCM nonce (`12 B`)
 *   `[1133..]`     AES-256-GCM ciphertext + 16B tag
 */
export function sealHybridPqBytes(
  recipient: HybridPqPublicKey,
  jobIdBytes: Uint8Array,
  plaintext: Uint8Array,
  padToBodyBytes?: number,
  ctx: PqEnvelopeContext = "job",
): Uint8Array {
  if (recipient.x25519PublicKey.length !== 32) {
    throw new Error("recipient x25519PublicKey must be 32 bytes");
  }
  if (isSmallOrderX25519(recipient.x25519PublicKey)) {
    throw new Error("Rejected small-order X25519 recipient public key");
  }
  assertValidMlKem768PublicKey(recipient.mlKem768PublicKey);
  if (jobIdBytes.length !== 32) {
    throw new Error("jobIdBytes must be 32 bytes");
  }

  const ephX25519Secret = new Uint8Array(32);
  const kemRand = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(ephX25519Secret);
  crypto.getRandomValues(kemRand);
  crypto.getRandomValues(nonce);

  const framed = frameAndPadPlaintext(plaintext, padToBodyBytes);
  let x25519Shared: Uint8Array | null = null;
  let mlKemShared: Uint8Array | null = null;
  let aeadKey: Uint8Array | null = null;

  try {
    const ephX25519Pub = x25519.getPublicKey(ephX25519Secret);
    x25519Shared = x25519.getSharedSecret(ephX25519Secret, recipient.x25519PublicKey);

    const encap = ml_kem768.encapsulate(recipient.mlKem768PublicKey, kemRand);
    mlKemShared = encap.sharedSecret;
    const mlKemCt = encap.cipherText;

    aeadKey = deriveHybridPqAeadKey(
      mlKemShared,
      x25519Shared,
      ephX25519Pub,
      recipient.x25519PublicKey,
      mlKemCt,
      recipient.mlKem768PublicKey,
      ctx,
    );

    const aad = buildContextAad(jobIdBytes, ctx);
    const ct = gcm(aeadKey, nonce, aad).encrypt(framed);
    const out = new Uint8Array(1 + 32 + MLKEM768_CIPHERTEXT_BYTES + 12 + ct.length);
    out[0] = PQ_HYBRID_ENVELOPE_VERSION;
    out.set(ephX25519Pub, 1);
    out.set(mlKemCt, 33);
    out.set(nonce, 1121);
    out.set(ct, 1133);

    if (out.length > MAX_SEALED_PAYLOAD_BYTES) {
      throw new Error(
        `PQ sealed payload ${out.length} exceeds ${MAX_SEALED_PAYLOAD_BYTES}-byte Sapphire cap`,
      );
    }
    return out;
  } finally {
    ephX25519Secret.fill(0);
    kemRand.fill(0);
    nonce.fill(0);
    framed.fill(0);
    x25519Shared?.fill(0);
    mlKemShared?.fill(0);
    aeadKey?.fill(0);
  }
}

/** Opens a Hybrid Post-Quantum (`ML-KEM-768 + X25519 + AES-256-GCM`, Envelope v2) sealed payload. */
export function openHybridPqBytes(
  secretKey: HybridPqSecretKey,
  recipientPublicKey: HybridPqPublicKey,
  jobIdBytes: Uint8Array,
  sealed: Uint8Array,
  ctx: PqEnvelopeContext = "job",
): Uint8Array {
  if (sealed.length < PQ_HYBRID_OVERHEAD_BYTES + 4 || sealed.length > MAX_SEALED_PAYLOAD_BYTES) {
    throw new Error("Invalid PQ hybrid sealed payload length");
  }
  if (sealed[0] !== PQ_HYBRID_ENVELOPE_VERSION) {
    throw new Error(`Unsupported PQ hybrid envelope version: ${sealed[0]}`);
  }
  if (jobIdBytes.length !== 32) {
    throw new Error("jobIdBytes must be 32 bytes");
  }

  const ephX25519Pub = sealed.slice(1, 33);
  if (isSmallOrderX25519(ephX25519Pub)) {
    throw new Error("Rejected small-order ephemeral X25519 public key");
  }
  assertValidMlKem768PublicKey(recipientPublicKey.mlKem768PublicKey);
  const mlKemCt = sealed.slice(33, 1121);
  const nonce = sealed.slice(1121, 1133);
  const ct = sealed.slice(1133);

  let x25519Shared: Uint8Array | null = null;
  let mlKemShared: Uint8Array | null = null;
  let aeadKey: Uint8Array | null = null;
  let framed: Uint8Array | null = null;

  try {
    x25519Shared = x25519.getSharedSecret(secretKey.x25519SecretKey, ephX25519Pub);
    mlKemShared = ml_kem768.decapsulate(mlKemCt, secretKey.mlKem768SecretKey);

    aeadKey = deriveHybridPqAeadKey(
      mlKemShared,
      x25519Shared,
      ephX25519Pub,
      recipientPublicKey.x25519PublicKey,
      mlKemCt,
      recipientPublicKey.mlKem768PublicKey,
      ctx,
    );

    const aad = buildContextAad(jobIdBytes, ctx);
    framed = gcm(aeadKey, nonce, aad).decrypt(ct);
    return unframePlaintext(framed);
  } finally {
    x25519Shared?.fill(0);
    mlKemShared?.fill(0);
    aeadKey?.fill(0);
    framed?.fill(0);
  }
}
