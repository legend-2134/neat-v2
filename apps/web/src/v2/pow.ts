// Stateless SHA-256 Hashcash PoW client matching `crates/neat-rofl/src/queue.rs`:
//   digest = SHA256("neat-rofl-pow-v2:" || job_id[32] || not_before_be[8] || SHA256(payload)[32] || utf8(nonce))
//
// In browsers, runs inside `pow.worker.ts` (Web Worker) so UI stays 60fps.
// In Node/Vitest (no Worker), runs directly with the exact same algorithm.

import { sha256 } from "@noble/hashes/sha256";
import { getBytes } from "ethers";
import { V2_DEFAULT_POW_DIFFICULTY_BITS } from "./config";

export const POW_HEADER_NAME = "X-Neat-Pow";
const POW_DOMAIN_PREFIX = new TextEncoder().encode("neat-rofl-pow-v2:");
const MAX_POW_NONCE_LEN = 64;

export interface PowSolution {
  nonce: string;
  iterations: number;
  elapsedMs: number;
}

export function leadingZeroBits(digest: Uint8Array): number {
  let bits = 0;
  for (let i = 0; i < digest.length; i++) {
    const b = digest[i];
    if (b === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(b) - 24;
      break;
    }
  }
  return bits;
}

export function computeHashcashPowDigest(
  jobIdBytes: Uint8Array,
  notBefore: number,
  encryptedPayload: Uint8Array,
  nonce: string,
): Uint8Array {
  if (jobIdBytes.length !== 32) throw new Error("jobIdBytes must be 32 bytes");
  const payloadHash = sha256(encryptedPayload);
  const notBeforeBe = new Uint8Array(8);
  new DataView(notBeforeBe.buffer).setBigUint64(0, BigInt(notBefore), false);
  const nonceBytes = new TextEncoder().encode(nonce);

  const buf = new Uint8Array(POW_DOMAIN_PREFIX.length + 32 + 8 + 32 + nonceBytes.length);
  let off = 0;
  buf.set(POW_DOMAIN_PREFIX, off);
  off += POW_DOMAIN_PREFIX.length;
  buf.set(jobIdBytes, off);
  off += 32;
  buf.set(notBeforeBe, off);
  off += 8;
  buf.set(payloadHash, off);
  off += 32;
  buf.set(nonceBytes, off);
  return sha256(buf);
}

export function verifyHashcashPow(
  jobIdHexOrBytes: string | Uint8Array,
  notBefore: number,
  encryptedPayload: Uint8Array,
  nonce: string,
  difficultyBits = V2_DEFAULT_POW_DIFFICULTY_BITS,
): boolean {
  if (!nonce || nonce.length > MAX_POW_NONCE_LEN) return false;
  if (difficultyBits === 0) return true;
  const jobIdBytes =
    typeof jobIdHexOrBytes === "string" ? getBytes(jobIdHexOrBytes) : jobIdHexOrBytes;
  const digest = computeHashcashPowDigest(jobIdBytes, notBefore, encryptedPayload, nonce);
  return leadingZeroBits(digest) >= difficultyBits;
}

export function solveHashcashPowSync(
  jobIdHexOrBytes: string | Uint8Array,
  notBefore: number,
  encryptedPayload: Uint8Array,
  difficultyBits = V2_DEFAULT_POW_DIFFICULTY_BITS,
): PowSolution {
  const startedAt = typeof performance !== "undefined" ? performance.now() : Date.now();
  const jobIdBytes =
    typeof jobIdHexOrBytes === "string" ? getBytes(jobIdHexOrBytes) : jobIdHexOrBytes;
  if (jobIdBytes.length !== 32) throw new Error("jobIdBytes must be 32 bytes");

  const payloadHash = sha256(encryptedPayload);
  const notBeforeBe = new Uint8Array(8);
  new DataView(notBeforeBe.buffer).setBigUint64(0, BigInt(notBefore), false);
  const prefixLen = POW_DOMAIN_PREFIX.length + 32 + 8 + 32;
  const enc = new TextEncoder();

  for (let counter = 0; ; counter++) {
    const nonce = counter.toString(16);
    const nonceBytes = enc.encode(nonce);
    const buf = new Uint8Array(prefixLen + nonceBytes.length);
    let off = 0;
    buf.set(POW_DOMAIN_PREFIX, off);
    off += POW_DOMAIN_PREFIX.length;
    buf.set(jobIdBytes, off);
    off += 32;
    buf.set(notBeforeBe, off);
    off += 8;
    buf.set(payloadHash, off);
    off += 32;
    buf.set(nonceBytes, off);

    const digest = sha256(buf);
    if (leadingZeroBits(digest) >= difficultyBits) {
      const now = typeof performance !== "undefined" ? performance.now() : Date.now();
      return { nonce, iterations: counter + 1, elapsedMs: now - startedAt };
    }
  }
}

/**
 * Solves `X-Neat-Pow` in a non-blocking Web Worker when available in browser,
 * falling back seamlessly to `solveHashcashPowSync` in Node/test environments.
 */
export async function solveHashcashPowAsync(
  jobIdHexOrBytes: string | Uint8Array,
  notBefore: number,
  encryptedPayload: Uint8Array,
  difficultyBits = V2_DEFAULT_POW_DIFFICULTY_BITS,
): Promise<PowSolution> {
  const jobIdBytes =
    typeof jobIdHexOrBytes === "string" ? getBytes(jobIdHexOrBytes) : jobIdHexOrBytes;
  if (typeof Worker !== "undefined") {
    try {
      return await new Promise<PowSolution>((resolve, reject) => {
        const w = new Worker(new URL("./pow.worker.ts", import.meta.url), { type: "module" });
        const timer = setTimeout(() => {
          w.terminate();
          reject(new Error("PoW worker timed out"));
        }, 30_000);
        w.onmessage = (ev: MessageEvent<PowSolution>) => {
          clearTimeout(timer);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (err) => {
          clearTimeout(timer);
          w.terminate();
          reject(err instanceof Error ? err : new Error("PoW worker failed"));
        };
        w.postMessage({
          jobIdBytes,
          notBefore,
          encryptedPayload,
          difficultyBits,
        });
      });
    } catch {
      // Fallback to synchronous solver if worker instantiation is restricted in environment.
    }
  }
  return solveHashcashPowSync(jobIdBytes, notBefore, encryptedPayload, difficultyBits);
}
