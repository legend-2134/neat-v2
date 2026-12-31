import { describe, expect, it } from "vitest";
import { ComputeBudgetProgram, PublicKey } from "@solana/web3.js";
import {
  BN254_SCALAR_ORDER,
  HELIUS_IX_TAG_DEPOSIT,
  HELIUS_SOL_INTERFACE,
  HELIUS_SPR_PROGRAM_ID,
  HELIUS_STATE_TREE,
  HELIUS_USER_REGISTRY_PROGRAM_ID,
  buildAtomicNeatHeliusShieldTx,
  buildHeliusSolDepositInstruction,
  bytesToHex,
  computeHeliusOwnerHash,
  computeHeliusShieldSplit,
  deriveHeliusUserRecordPdaWithBump,
  heliusHashBytes,
  heliusSolanaOwnerIdentity,
  lookupHeliusUserRecord,
  parseHeliusUserRecord,
} from "../v2/helius-ring";
import { NEAT_SBF_FEE_ROUTER_PROGRAM } from "../v2/config";

describe("Helius Solana Privacy Rings (Zolana SPP) protocol math, 2-RPC quorum & tx builder", () => {
  it("matches official Helius Zolana & Rust light-poseidon golden vector bit-for-bit", () => {
    expect(heliusHashBytes(new Uint8Array(0))).toBe(0n);

    const ownerPk = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const id = heliusSolanaOwnerIdentity(ownerPk.toBytes());
    expect(id.toString(16).padStart(64, "0")).toBe(
      "23b2e9509db64073224a388a897f8d061b1ddd553bbeba69ef04e6b1abedf754",
    );

    const nullifier = new Uint8Array(32);
    nullifier[31] = 0x2a;
    const ownerHash = computeHeliusOwnerHash(ownerPk.toBytes(), nullifier);
    // Pinned exact digest cross-verified against Rust light-poseidon 0.4.1 & Helius poseidon-parity-v1.json!
    expect(bytesToHex(ownerHash)).toBe(
      "18493586cc5013b41b063368a8cb635cad0865d671ccc5d1749c3c7bd9fe015e",
    );
    expect(BigInt(`0x${bytesToHex(ownerHash)}`)).toBeLessThan(BN254_SCALAR_ORDER);

    // Zero nullifier MUST be rejected fail-closed!
    expect(() => computeHeliusOwnerHash(ownerPk.toBytes(), new Uint8Array(32))).toThrow();
  });

  it("derives canonical PDA+bump and enforces bump, non-zero nullifier, and merge scheme", () => {
    const owner = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const { pda, bump } = deriveHeliusUserRecordPdaWithBump(owner.toBase58());
    const [expected, expBump] = PublicKey.findProgramAddressSync(
      [new TextEncoder().encode("zolana/registry/v0"), owner.toBytes()],
      new PublicKey(HELIUS_USER_REGISTRY_PROGRAM_ID),
    );
    expect(pda.toBase58()).toBe(expected.toBase58());
    expect(bump).toBe(expBump);

    const raw = new Uint8Array(100);
    raw[0] = 1;
    raw.set(owner.toBytes(), 1);
    raw[33] = bump;
    raw[65] = 0x2a;
    raw[66] = 0x04;
    raw[99] = 1;

    const parsed = parseHeliusUserRecord(raw, owner.toBase58(), pda.toBase58(), bump);
    expect(parsed.ownerHashHex).toBe("0x18493586cc5013b41b063368a8cb635cad0865d671ccc5d1749c3c7bd9fe015e");

    // Reject wrong bump
    expect(() => parseHeliusUserRecord(raw, owner.toBase58(), pda.toBase58(), (bump + 1) & 0xff)).toThrow();
    // Reject bad mergeEncryption
    const badMerge = new Uint8Array(raw);
    badMerge[99] = 2;
    expect(() => parseHeliusUserRecord(badMerge, owner.toBase58(), pda.toBase58(), bump)).toThrow();
    // Reject zero nullifier
    const zeroNull = new Uint8Array(raw);
    zeroNull[65] = 0;
    expect(() => parseHeliusUserRecord(zeroNull, owner.toBase58(), pda.toBase58(), bump)).toThrow();
  });

  it("enforces 2-RPC byte-identical quorum in lookupHeliusUserRecord and fails closed on spoof", async () => {
    const owner = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const { bump } = deriveHeliusUserRecordPdaWithBump(owner.toBase58());
    const good = new Uint8Array(100);
    good[0] = 1;
    good.set(owner.toBytes(), 1);
    good[33] = bump;
    good[65] = 0x2a;
    good[66] = 0x04;
    good[99] = 1;
    const goodB64 = Buffer.from(good).toString("base64");

    const spoofed = new Uint8Array(good);
    spoofed[65] = 0x99;
    const spoofB64 = Buffer.from(spoofed).toString("base64");

    const okFetch = (async () =>
      new Response(
        JSON.stringify({ result: { value: { owner: HELIUS_USER_REGISTRY_PROGRAM_ID, data: [goodB64, "base64"] } } }),
      )) as unknown as typeof fetch;
    const res = await lookupHeliusUserRecord(owner.toBase58(), {
      rpcUrls: ["https://rpc-a.test", "https://rpc-b.test"],
      fetchImpl: okFetch,
    });
    expect(res.registered).toBe(true);
    if (res.registered) {
      expect(res.record.ownerHashHex).toBe("0x18493586cc5013b41b063368a8cb635cad0865d671ccc5d1749c3c7bd9fe015e");
    }

    // One malicious RPC spoofing nullifierPubkey MUST trigger fail-closed quorum mismatch!
    const spoofFetch = (async (url: string) =>
      new Response(
        JSON.stringify({
          result: {
            value: {
              owner: HELIUS_USER_REGISTRY_PROGRAM_ID,
              data: [url === "https://rpc-a.test" ? goodB64 : spoofB64, "base64"],
            },
          },
        }),
      )) as unknown as typeof fetch;
    await expect(
      lookupHeliusUserRecord(owner.toBase58(), {
        rpcUrls: ["https://rpc-a.test", "https://rpc-b.test"],
        fetchImpl: spoofFetch,
      }),
    ).rejects.toThrow(/quorum/i);
  });

  it("builds exact 78-byte tag-15 Helius deposit instruction with 5 canonical accounts", () => {
    const depositor = new PublicKey("95AJgLVTrJEWRTW8XeuRTj4v6EyCy4F3NEfWoeBH4QQ5");
    const recipient = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const nullifier = new Uint8Array(32);
    nullifier[31] = 0x2a;
    const ownerHash = computeHeliusOwnerHash(recipient.toBytes(), nullifier);

    const ix = buildHeliusSolDepositInstruction({
      depositor,
      recipientPubkey: recipient,
      ownerHash,
      amountLamports: 99_500_000n,
    });
    expect(ix.programId.toBase58()).toBe(HELIUS_SPR_PROGRAM_ID);
    expect(ix.data.length).toBe(78);
    expect(ix.data[0]).toBe(HELIUS_IX_TAG_DEPOSIT);
    expect(ix.data[77]).toBe(0);
    expect(ix.keys.map((k) => k.pubkey.toBase58())).toEqual([
      HELIUS_STATE_TREE,
      depositor.toBase58(),
      HELIUS_SPR_PROGRAM_ID,
      "11111111111111111111111111111111",
      HELIUS_SOL_INTERFACE,
    ]);
  });

  it("builds atomic 4-instruction tx (ComputeBudget + 0.50% Neat SBF Fee Router + 99.50% Helius shield)", () => {
    const payer = new PublicKey("95AJgLVTrJEWRTW8XeuRTj4v6EyCy4F3NEfWoeBH4QQ5");
    const recipient = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const nullifier = new Uint8Array(32);
    nullifier[31] = 0x2a;
    const ownerHash = computeHeliusOwnerHash(recipient.toBytes(), nullifier);

    const { tx, split } = buildAtomicNeatHeliusShieldTx({
      payer,
      recipientPubkey: recipient,
      ownerHash,
      grossLamports: 1_000_000_000n,
      recentBlockhash: "11111111111111111111111111111111",
    });

    expect(split.treasuryFeeLamports).toBe(2_500_000n);
    expect(split.burnFeeLamports).toBe(2_500_000n);
    expect(split.netShieldLamports).toBe(995_000_000n);
    expect(tx.instructions).toHaveLength(4);
    expect(tx.instructions[0]!.programId.toBase58()).toBe(ComputeBudgetProgram.programId.toBase58());
    expect(tx.instructions[1]!.programId.toBase58()).toBe(ComputeBudgetProgram.programId.toBase58());
    expect(tx.instructions[2]!.programId.toBase58()).toBe(NEAT_SBF_FEE_ROUTER_PROGRAM);
    expect(tx.instructions[3]!.programId.toBase58()).toBe(HELIUS_SPR_PROGRAM_ID);
    expect(() => computeHeliusShieldSplit(9_999_999n)).toThrow();
  });
});
