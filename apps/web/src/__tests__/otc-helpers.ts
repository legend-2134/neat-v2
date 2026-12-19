/// <reference types="node" />
// Test helpers: node WebCrypto Ed25519 identities (stand-ins for a Wallet Standard
// signMessage) and a synchronous init of the real xmr-wasm module.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { base58Decode, base58Encode } from "../base58";
import type { MsgSigner, VerifyFn } from "../otc";
import { initSync } from "../wasm/xmr_wasm.js";

let wasmReady = false;
export function initWasm(): void {
  if (wasmReady) return;
  const bytes = readFileSync(fileURLToPath(new URL("../wasm/xmr_wasm_bg.wasm", import.meta.url)));
  initSync({ module: bytes });
  wasmReady = true;
}

export interface TestIdentity extends MsgSigner {
  sign(message: Uint8Array): Promise<Uint8Array>;
  publicKey: Uint8Array;
}

const PKCS8_ED25519_PREFIX = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

function b64urlToBytes(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

/** Deterministic identity from a 32-byte seed (same keys as ed25519-dalek `SigningKey::from_bytes`). */
export async function identityFromSeed(seed: Uint8Array): Promise<TestIdentity> {
  const pkcs8 = new Uint8Array(48);
  pkcs8.set(PKCS8_ED25519_PREFIX);
  pkcs8.set(seed, 16);
  const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", priv);
  const publicKey = b64urlToBytes(jwk.x!);
  const sign = async (m: Uint8Array) => new Uint8Array(await crypto.subtle.sign("Ed25519", priv, m as BufferSource));
  return { address: base58Encode(publicKey), publicKey, sign, signMessage: sign };
}

export async function randomIdentity(): Promise<TestIdentity> {
  return identityFromSeed(crypto.getRandomValues(new Uint8Array(32)));
}

/** WebCrypto Ed25519 verify (independent of the wasm verifier). */
export const webcryptoVerify: VerifyFn = async (pubkeyB58, message, signatureB58) => {
  try {
    const key = await crypto.subtle.importKey("raw", base58Decode(pubkeyB58) as BufferSource, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, base58Decode(signatureB58) as BufferSource, message as BufferSource);
  } catch {
    return false;
  }
};
