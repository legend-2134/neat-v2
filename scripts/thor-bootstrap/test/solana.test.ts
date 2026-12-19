import { describe, expect, it } from "vitest";
import { PublicKey, SystemProgram, Transaction, TransactionInstruction, Keypair } from "@solana/web3.js";
import { base58 } from "@scure/base";
import { ed25519 } from "@noble/curves/ed25519.js";
import { mkdtempSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildTransferMemoMessage,
  decodeTransferMemoMessage,
  readKeypair,
  readKeypairPublicKey,
  signAndSerialize,
} from "../src/solana.ts";
import { SPL_MEMO_PROGRAM_ID } from "../src/constants.ts";

const VAULT = "DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA";
const BLOCKHASH = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

function web3Message(from: string, to: string, lamports: bigint, memo: string, blockhash: string): Uint8Array {
  const tx = new Transaction({ feePayer: new PublicKey(from), recentBlockhash: blockhash as never });
  tx.add(SystemProgram.transfer({ fromPubkey: new PublicKey(from), toPubkey: new PublicKey(to), lamports }));
  tx.add(new TransactionInstruction({ programId: new PublicKey(SPL_MEMO_PROGRAM_ID), keys: [], data: Buffer.from(memo, "utf8") }));
  return Uint8Array.from(tx.serializeMessage());
}

describe("hand-rolled SOL transfer + memo message", () => {
  const seed = new Uint8Array(32).fill(7);
  const from = base58.encode(ed25519.getPublicKey(seed));

  for (const [lamports, memo] of [
    [400_000_000n, "=:r:thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve:3801500703"],
    [1n, "x"],
    [123_456_789n, "=:THOR.RUNE:thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve:0/1/0:" + "a".repeat(140)], // >127-byte memo -> 2-byte compact-u16
    [18_446_744_073_709_551_615n, "m"],
  ] as const) {
    it(`is byte-identical to @solana/web3.js for ${lamports} lamports / ${memo.length}-byte memo`, () => {
      const ours = buildTransferMemoMessage({ from, to: VAULT, lamports, memo, recentBlockhash: BLOCKHASH });
      expect(Buffer.from(ours).toString("hex")).toBe(Buffer.from(web3Message(from, VAULT, lamports, memo, BLOCKHASH)).toString("hex"));
      const d = decodeTransferMemoMessage(ours);
      expect(d).toEqual({ from, to: VAULT, lamports, memo, recentBlockhash: BLOCKHASH });
    });
  }

  it("signature verifies and matches web3.js signing", async () => {
    const msg = buildTransferMemoMessage({ from, to: VAULT, lamports: 5n, memo: "m", recentBlockhash: BLOCKHASH });
    const tx = signAndSerialize(msg, seed);
    expect(tx[0]).toBe(1);
    const sig = tx.slice(1, 65);
    expect(ed25519.verify(sig, msg, base58.decode(from))).toBe(true);
    const kp = await Keypair.fromSeed(seed);
    const w = new Transaction({ feePayer: kp.publicKey, recentBlockhash: BLOCKHASH as never });
    w.add(SystemProgram.transfer({ fromPubkey: kp.publicKey, toPubkey: new PublicKey(VAULT), lamports: 5n }));
    w.add(new TransactionInstruction({ programId: new PublicKey(SPL_MEMO_PROGRAM_ID), keys: [], data: Buffer.from("m") }));
    await w.sign(kp);
    expect(Buffer.from(tx).toString("hex")).toBe(Buffer.from(await w.serialize()).toString("hex"));
  });

  it("rejects bad inputs", () => {
    const base = { from, to: VAULT, lamports: 1n, memo: "m", recentBlockhash: BLOCKHASH };
    expect(() => buildTransferMemoMessage({ ...base, to: from })).toThrow();
    expect(() => buildTransferMemoMessage({ ...base, lamports: 0n })).toThrow();
    expect(() => buildTransferMemoMessage({ ...base, memo: "a".repeat(251) })).toThrow();
    expect(() => buildTransferMemoMessage({ ...base, memo: "a\nb" })).toThrow();
    expect(() => buildTransferMemoMessage({ ...base, to: "not-base58!" })).toThrow();
  });

  it("keypair files: pubkey-only read, full read checks perms and consistency", async () => {
    const dir = mkdtempSync(join(tmpdir(), "thor-bootstrap-kp-"));
    const kp = await Keypair.fromSeed(seed);
    const p = join(dir, "id.json");
    writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)), { mode: 0o600 });
    expect(readKeypairPublicKey(p)).toBe(kp.publicKey.toBase58());
    const full = readKeypair(p);
    expect(full.publicKey).toBe(kp.publicKey.toBase58());
    chmodSync(p, 0o644);
    expect(() => readKeypair(p)).toThrow(/group\/world/);
    const bad = Array.from(kp.secretKey);
    bad[63] = (bad[63]! + 1) % 256;
    const p2 = join(dir, "bad.json");
    writeFileSync(p2, JSON.stringify(bad), { mode: 0o600 });
    expect(() => readKeypair(p2)).toThrow(/does not match/);
  });
});
