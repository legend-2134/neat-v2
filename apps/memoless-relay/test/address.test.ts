import { describe, expect, it } from "vitest";
import { base58xmr } from "@scure/base";
import { keccak_256, sha3_256 } from "@noble/hashes/sha3.js";
import {
  decodeXmrAddress,
  moneroBase58Decode,
  moneroBase58Encode,
  validateSolAddress,
  validateXmrRefundAddress,
  XMR_NET,
  encodeXmrAddress,
  isMainnetXmrVaultAddress,
} from "../src/address.ts";
import { RelayError } from "../src/errors.ts";
import { point, SOL_DEST, XMR_GENERAL_FUND, xmrAddr } from "./helpers.ts";

function code(f: () => unknown): string {
  try {
    f();
  } catch (e) {
    if (e instanceof RelayError) return e.code;
    throw e;
  }
  return "ok";
}

describe("Monero base58", () => {
  it("matches @scure/base base58xmr for every partial block size", () => {
    for (let len = 0; len < 80; len++) {
      const data = Uint8Array.from({ length: len }, (_, i) => (i * 37 + 255 + len) & 0xff);
      const ours = moneroBase58Encode(data);
      expect(ours).toBe(base58xmr.encode(data));
      expect(moneroBase58Decode(ours)).toEqual(data);
    }
    expect(moneroBase58Decode(moneroBase58Encode(new Uint8Array(8).fill(0xff)))).toEqual(new Uint8Array(8).fill(0xff));
    expect(() => moneroBase58Decode("zz")).toThrow(/overflow/); // 57*58+57 > 255
    expect(() => moneroBase58Decode("0OIl")).toThrow();
    expect(() => moneroBase58Decode("1")).toThrow(/length/);
  });
});

describe("XMR refund address policy (mainnet standard only)", () => {
  it("accepts the Monero General Fund address and re-encodes it byte-exactly", () => {
    const d = validateXmrRefundAddress(XMR_GENERAL_FUND);
    expect(d.networkByte).toBe(18);
    expect(d.kind).toBe("standard");
    expect(encodeXmrAddress(18, d.spendPub, d.viewPub)).toBe(XMR_GENERAL_FUND);
  });

  it("uses Keccak-256 (original padding), not NIST SHA3-256, for the checksum", () => {
    const raw = moneroBase58Decode(XMR_GENERAL_FUND);
    const body = raw.subarray(0, 65);
    const ck = raw.subarray(65);
    expect(Array.from(keccak_256(body).subarray(0, 4))).toEqual(Array.from(ck));
    expect(Array.from(sha3_256(body).subarray(0, 4))).not.toEqual(Array.from(ck));
    // an address checksummed with SHA3-256 must be rejected
    const fake = new Uint8Array(69);
    fake.set(body);
    fake.set(sha3_256(body).subarray(0, 4), 65);
    expect(code(() => validateXmrRefundAddress(moneroBase58Encode(fake)))).toBe("xmr_address_checksum");
  });

  it("rejects each address class with a distinct error", () => {
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.mainnet.standard)))).toBe("ok");
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.mainnet.subaddress)))).toBe("xmr_address_subaddress");
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.mainnet.integrated, 7n, new Uint8Array(8).fill(1))))).toBe("xmr_address_integrated");
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.testnet.standard)))).toBe("xmr_address_testnet");
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.testnet.subaddress)))).toBe("xmr_address_testnet");
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.stagenet.standard)))).toBe("xmr_address_stagenet");
    expect(code(() => validateXmrRefundAddress(xmrAddr(XMR_NET.stagenet.integrated, 7n, new Uint8Array(8))))).toBe("xmr_address_stagenet");
  });

  it("address shapes: integrated is 106 chars, standard/subaddress 95, prefixes 4/8/5/9", () => {
    expect(xmrAddr(XMR_NET.mainnet.standard)).toMatch(/^4.{94}$/);
    expect(xmrAddr(XMR_NET.mainnet.subaddress)).toMatch(/^8.{94}$/);
    expect(xmrAddr(XMR_NET.mainnet.integrated, 7n, new Uint8Array(8))).toHaveLength(106);
    expect(xmrAddr(XMR_NET.stagenet.standard)).toMatch(/^5/);
    expect(xmrAddr(XMR_NET.testnet.standard)).toMatch(/^9/);
  });

  it("rejects bad checksum, bad characters, bad length, unknown network, bad key points", () => {
    const flipped = XMR_GENERAL_FUND.slice(0, 10) + (XMR_GENERAL_FUND[10] === "a" ? "b" : "a") + XMR_GENERAL_FUND.slice(11);
    expect(code(() => validateXmrRefundAddress(flipped))).toBe("xmr_address_checksum");
    expect(code(() => validateXmrRefundAddress(XMR_GENERAL_FUND.slice(0, 94)))).toBe("xmr_address_invalid");
    expect(code(() => validateXmrRefundAddress(XMR_GENERAL_FUND.replace("A", "0")))).toBe("xmr_address_invalid");
    expect(code(() => validateXmrRefundAddress(""))).toBe("xmr_address_invalid");
    expect(code(() => validateXmrRefundAddress(xmrAddr(0x11)))).toBe("xmr_address_network");
    // a y-coordinate that is not on the curve
    const bad = new Uint8Array(32).fill(0xff);
    bad[31] = 0x7f;
    const notPoint = encodeXmrAddress(18, bad, point(3n));
    expect(code(() => decodeXmrAddress(notPoint))).toBe("ok");
    expect(code(() => validateXmrRefundAddress(notPoint))).toBe("xmr_address_keys");
    // identity point (small order)
    const ident = new Uint8Array(32);
    ident[0] = 1;
    expect(code(() => validateXmrRefundAddress(encodeXmrAddress(18, ident, point(3n))))).toBe("xmr_address_keys");
  });

  it("vault sanity check accepts mainnet standard/subaddress only", () => {
    expect(isMainnetXmrVaultAddress(XMR_GENERAL_FUND)).toBe(true);
    expect(isMainnetXmrVaultAddress(xmrAddr(XMR_NET.mainnet.subaddress))).toBe(true);
    expect(isMainnetXmrVaultAddress(xmrAddr(XMR_NET.stagenet.standard))).toBe(false);
    expect(isMainnetXmrVaultAddress(SOL_DEST)).toBe(false);
  });
});

describe("SOL destination", () => {
  it("accepts 32-byte base58 keys, rejects everything else", () => {
    expect(validateSolAddress(SOL_DEST)).toHaveLength(32);
    expect(code(() => validateSolAddress("abc"))).toBe("sol_address_invalid");
    expect(code(() => validateSolAddress("0OIl0OIl0OIl0OIl0OIl0OIl0OIl0OIl0OIl"))).toBe("sol_address_invalid");
    expect(code(() => validateSolAddress(XMR_GENERAL_FUND))).toBe("sol_address_invalid");
    expect(code(() => validateSolAddress("11111111111111111111111111111111"))).toBe("sol_address_invalid");
    // 33 bytes
    expect(code(() => validateSolAddress("2" + SOL_DEST))).toBe("sol_address_invalid");
  });
});
