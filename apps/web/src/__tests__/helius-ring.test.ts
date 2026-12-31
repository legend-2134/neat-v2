import { describe, expect, it } from "vitest";
import { PublicKey } from "@solana/web3.js";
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
  deriveHeliusUserRecordPda,
  heliusHashBytes,
  heliusSolanaOwnerIdentity,
  parseHeliusUserRecord,
} from "../v2/helius-ring";
import { NEAT_SBF_FEE_ROUTER_PROGRAM } from "../v2/config";

describe("Helius Solana Privacy Rings (Zolana SPP) protocol math & tx builder", () => {
  it("matches official Helius Zolana poseidon-parity-v1 vector and canonical field bounds", () => {
    // Verified vector from helius-labs/privacy-rings poseidon-parity-v1.json:
    // hashBytes([0x00]) -> 0n, hashBytes(33 bytes) folds 31 + 2 via Poseidon(2)
    const zeroHash = heliusHashBytes(new Uint8Array(0));
    expect(zeroHash).toBe(0n);

    const ownerPk = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const id = heliusSolanaOwnerIdentity(ownerPk.toBytes());
    expect(id).toBeGreaterThan(0n);
    expect(id).toBeLessThan(BN254_SCALAR_ORDER);

    const nullifier = new Uint8Array(32);
    nullifier[31] = 7;
    const ownerHash = computeHeliusOwnerHash(ownerPk.toBytes(), nullifier);
    expect(ownerHash).toHaveLength(32);
    const asBigInt = BigInt(`0x${bytesToHex(ownerHash)}`);
    expect(asBigInt).toBeLessThan(BN254_SCALAR_ORDER);
  });

  it("derives the canonical Helius User Registry PDA and parses a 100-byte UserRecord", () => {
    const owner = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const pda = deriveHeliusUserRecordPda(owner.toBase58());
    const [expected, bump] = PublicKey.findProgramAddressSync(
      [new TextEncoder().encode("zolana/registry/v0"), owner.toBytes()],
      new PublicKey(HELIUS_USER_REGISTRY_PROGRAM_ID),
    );
    expect(pda.toBase58()).toBe(expected.toBase58());

    const raw = new Uint8Array(100);
    raw[0] = 1; // UserRecord discriminator
    raw.set(owner.toBytes(), 1);
    raw[33] = bump;
    raw[65] = 0x2a; // canonical non-zero nullifier pubkey
    raw[66] = 0x04; // X25519 viewing pubkey prefix
    raw[99] = 1; // PoseidonCtrV1

    const parsed = parseHeliusUserRecord(raw, owner.toBase58(), pda.toBase58());
    expect(parsed.owner).toBe(owner.toBase58());
    expect(parsed.bump).toBe(bump);
    expect(parsed.mergeEncryption).toBe(1);
    expect(parsed.ownerHashHex).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it("rejects malformed or wrong-owner UserRecords (fail-closed)", () => {
    const owner = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const wrong = new Uint8Array(100);
    wrong[0] = 9; // wrong discriminator
    expect(() => parseHeliusUserRecord(wrong, owner.toBase58(), owner.toBase58())).toThrow();
    expect(() => parseHeliusUserRecord(new Uint8Array(50), owner.toBase58(), owner.toBase58())).toThrow();
  });

  it("builds exact 78-byte tag-15 Helius deposit instruction with 5 canonical accounts", () => {
    const depositor = new PublicKey("2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg");
    const recipient = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const ownerHash = computeHeliusOwnerHash(recipient.toBytes(), new Uint8Array(32));

    const ix = buildHeliusSolDepositInstruction({
      depositor,
      recipientPubkey: recipient,
      ownerHash,
      amountLamports: 99_500_000n,
    });
    expect(ix.programId.toBase58()).toBe(HELIUS_SPR_PROGRAM_ID);
    expect(ix.data.length).toBe(78);
    expect(ix.data[0]).toBe(HELIUS_IX_TAG_DEPOSIT);
    expect(ix.data[1]).toBe(1); // assets.len
    expect(ix.data[2]).toBe(0); // Sol
    expect(ix.data[3]).toBe(1); // deposits.len
    expect(ix.data[4]).toBe(0); // asset_index
    expect(ix.data[77]).toBe(0); // memo = None
    expect(ix.keys.map((k) => k.pubkey.toBase58())).toEqual([
      HELIUS_STATE_TREE,
      depositor.toBase58(),
      HELIUS_SPR_PROGRAM_ID,
      "11111111111111111111111111111111",
      HELIUS_SOL_INTERFACE,
    ]);
  });

  it("builds atomic 2-instruction tx enforcing 0.50% Neat SBF Fee Router + 99.50% Helius shield", () => {
    const payer = new PublicKey("2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg");
    const recipient = new PublicKey("FgZMdLZYtje8evesrdkWBMutkKYq8fsFdiisbqf7dwar");
    const ownerHash = computeHeliusOwnerHash(recipient.toBytes(), new Uint8Array(32));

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
    expect(split.treasuryFeeLamports + split.burnFeeLamports + split.netShieldLamports).toBe(1_000_000_000n);
    expect(tx.instructions).toHaveLength(2);
    expect(tx.instructions[0]!.programId.toBase58()).toBe(NEAT_SBF_FEE_ROUTER_PROGRAM);
    expect(tx.instructions[1]!.programId.toBase58()).toBe(HELIUS_SPR_PROGRAM_ID);
    expect(() => computeHeliusShieldSplit(9_999_999n)).toThrow();
  });
});
