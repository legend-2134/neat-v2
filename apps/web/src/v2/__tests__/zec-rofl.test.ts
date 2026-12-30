import { describe, expect, it } from "vitest";
import { ed25519 } from "@noble/curves/ed25519.js";
import { generateHybridPqKeypair } from "../pq-seal";

function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}
import {
  computeZecPqCommitment,
  validateShieldedIronwoodU1Format,
  verifyZecIngressAttestation,
} from "../zec-rofl";

const REAL_IRONWOOD_U1 =
  "u1hufxnqzxsk5zm3rmwtzv86djnaruknxvgpkrv6qfe0u9ycya0mls0qfrjhzq9mvxcjfe3mc87w9v48g0ckezzl4qm4d3nwn9hswhn57z";
const REAL_SOL_ADDR = "95AJgLVTrJEWRTW8XeuRTj4v6EyCy4F3NEfWoeBH4QQ5";

describe("zec-rofl client crypto & validation", () => {
  it("validates NU8 Ironwood u1 format and rejects Sapling/transparent", () => {
    expect(validateShieldedIronwoodU1Format(REAL_IRONWOOD_U1)).toBe(true);
    expect(validateShieldedIronwoodU1Format("t1QrEjVtSdZHncmcEwP2JXxHr4o8WXb7VaJ")).toBe(false);
    expect(validateShieldedIronwoodU1Format("zs1z7rejlpsa98s2rrrfkwmaxu53e4ue0ulcrw0h4x5g8jl04tak0d3mm47vdtahatqrlkngh9sly")).toBe(false);
  });

  it("verifies Ed25519 neat-zec-ingress-attest-v1 signature & PQ commitment", () => {
    const pqKp = generateHybridPqKeypair();
    const sk = new Uint8Array(32).fill(0x2a);
    const pk = ed25519.getPublicKey(sk);
    const comm = computeZecPqCommitment(pqKp.publicKey, pk);
    expect(comm).toMatch(/^0x[0-9a-f]{64}$/);

    const jobId = new Uint8Array(32).fill(0x11);
    const domain = new TextEncoder().encode("neat-zec-ingress-attest-v1");
    // Decode REAL_SOL_ADDR bytes via base58
    const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let n = 0n;
    for (const ch of REAL_SOL_ADDR) n = n * 58n + BigInt(B58.indexOf(ch));
    const solBytes: number[] = [];
    while (n > 0n) { solBytes.push(Number(n & 0xffn)); n >>= 8n; }
    solBytes.reverse();
    const solPk = Uint8Array.from(solBytes);

    const msg = new Uint8Array(domain.length + 32 + 32);
    msg.set(domain, 0);
    msg.set(jobId, domain.length);
    msg.set(solPk, domain.length + 32);
    const sig = ed25519.sign(msg, sk);

    expect(
      verifyZecIngressAttestation({
        attestEd25519PubkeyHex: `0x${bytesToHex(pk)}`,
        jobIdHex: `0x${bytesToHex(jobId)}`,
        jobSolIngressAddr: REAL_SOL_ADDR,
        attestationSigHex: `0x${bytesToHex(sig)}`,
      }),
    ).toBe(true);

    // Tampered jobId must fail verification
    expect(
      verifyZecIngressAttestation({
        attestEd25519PubkeyHex: `0x${bytesToHex(pk)}`,
        jobIdHex: `0x${"22".repeat(32)}`,
        jobSolIngressAddr: REAL_SOL_ADDR,
        attestationSigHex: `0x${bytesToHex(sig)}`,
      }),
    ).toBe(false);
  });
});
