// Non-blocking Web Worker solving 20-bit SHA-256 Hashcash PoW (`X-Neat-Pow`)
// for `crates/neat-rofl` `POST /v1/jobs` anti-spam protection (~50-150 ms in browser).

import { sha256 } from "@noble/hashes/sha256";

const POW_DOMAIN_PREFIX = new TextEncoder().encode("neat-rofl-pow-v2:");

interface PowWorkerReq {
  jobIdBytes: Uint8Array;
  notBefore: number;
  encryptedPayload: Uint8Array;
  difficultyBits: number;
}

function leadingZeroBits(digest: Uint8Array): number {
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

self.onmessage = (ev: MessageEvent<PowWorkerReq>) => {
  const { jobIdBytes, notBefore, encryptedPayload, difficultyBits } = ev.data;
  const startedAt = performance.now();
  const payloadHash = sha256(encryptedPayload);

  const notBeforeBe = new Uint8Array(8);
  const dv = new DataView(notBeforeBe.buffer);
  dv.setBigUint64(0, BigInt(notBefore), false);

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
      self.postMessage({
        nonce,
        iterations: counter + 1,
        elapsedMs: performance.now() - startedAt,
      });
      return;
    }
  }
};
