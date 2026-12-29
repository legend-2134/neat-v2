// Non-blocking Web Worker solving 20-bit SHA-256 Hashcash PoW (`X-Neat-Pow`)
// for `crates/neat-rofl` `POST /v1/jobs` anti-spam protection (~50-150 ms in browser).

import { sha256 } from "@noble/hashes/sha256";

const POW_DOMAIN_PREFIX = new TextEncoder().encode("neat-rofl-pow-v2:");
const XMR_POW_DOMAIN_PREFIX = new TextEncoder().encode("neat-xmr-rofl-pow-v3:");

interface PowWorkerReq {
  kind?: "v2" | "xmr";
  jobIdBytes: Uint8Array;
  notBefore?: number;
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
  const { kind = "v2", jobIdBytes, notBefore = 0, encryptedPayload, difficultyBits } = ev.data;
  const startedAt = performance.now();
  const payloadHash = sha256(encryptedPayload);

  const prefix =
    kind === "xmr"
      ? (() => {
          const p = new Uint8Array(XMR_POW_DOMAIN_PREFIX.length + 32 + 32);
          p.set(XMR_POW_DOMAIN_PREFIX, 0);
          p.set(jobIdBytes, XMR_POW_DOMAIN_PREFIX.length);
          p.set(payloadHash, XMR_POW_DOMAIN_PREFIX.length + 32);
          return p;
        })()
      : (() => {
          const notBeforeBe = new Uint8Array(8);
          new DataView(notBeforeBe.buffer).setBigUint64(0, BigInt(notBefore), false);
          const p = new Uint8Array(POW_DOMAIN_PREFIX.length + 32 + 8 + 32);
          let off = 0;
          p.set(POW_DOMAIN_PREFIX, off);
          off += POW_DOMAIN_PREFIX.length;
          p.set(jobIdBytes, off);
          off += 32;
          p.set(notBeforeBe, off);
          off += 8;
          p.set(payloadHash, off);
          return p;
        })();

  const baseHasher = sha256.create().update(prefix);
  const enc = new TextEncoder();

  for (let counter = 0; ; counter++) {
    const nonce = counter.toString(16);
    const digest = baseHasher.clone().update(enc.encode(nonce)).digest();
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
