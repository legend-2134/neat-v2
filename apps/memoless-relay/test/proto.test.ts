// Cross-checks the hand-rolled protobuf + signing against independent implementations:
// protobufjs (from the upstream .proto text), cosmjs-types, and the cosmjs signing stack.

import { describe, expect, it } from "vitest";
import { DirectSecp256k1HdWallet, Registry, makeAuthInfoBytes, makeSignDoc, makeSignBytes, encodePubkey } from "@cosmjs/proto-signing";
import { encodeSecp256k1Pubkey } from "@cosmjs/amino";
import { Secp256k1, Secp256k1Signature, sha256 as cosmSha256, stringToPath } from "@cosmjs/crypto";
import { fromBech32 } from "@cosmjs/encoding";
import { TxRaw, AuthInfo, SignDoc } from "cosmjs-types/cosmos/tx/v1beta1/tx";
import { PubKey } from "cosmjs-types/cosmos/crypto/secp256k1/keys";
import { sha256 } from "@noble/hashes/sha2.js";
import { encodeMsgDeposit, encodeSignDoc, MSG_DEPOSIT_TYPE_URL, RUNE_ASSET, type MsgDeposit } from "../src/proto.ts";
import { buildSignedDeposit, signerFromMnemonic, THOR_HD_PATH } from "../src/wallet.ts";
import { toHex } from "../src/bytes.ts";
import { decodeBroadcast, decodeDeposit, PbMsgDeposit, THROWAWAY_MNEMONIC } from "./helpers.ts";

const MEMO = "REFERENCE:XMR.XMR:=:SOL.SOL:DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA/44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A:123456/1/0:xsol:25";

describe("MsgDeposit encoding", () => {
  it("decodes with protobufjs built from upstream msg_deposit.proto/common.proto (round-trip)", () => {
    const signer = new Uint8Array(20).map((_, i) => i + 1);
    for (const amount of [0n, 1n, 2_000_000n, 123_456_789_012_345n]) {
      const m: MsgDeposit = { coins: [{ asset: RUNE_ASSET, amount, decimals: 0n }], memo: MEMO, signer };
      const d = decodeDeposit(encodeMsgDeposit(m));
      expect(d.memo).toBe(MEMO);
      expect(Array.from(d.signer)).toEqual(Array.from(signer));
      expect(d.coins).toHaveLength(1);
      expect(d.coins[0]!.asset).toEqual({ chain: "THOR", symbol: "RUNE", ticker: "RUNE" });
      expect(d.coins[0]!.amount).toBe(amount.toString());
      expect(d.salt === undefined || d.salt.length === 0).toBe(true);
    }
  });

  it("is byte-identical to protobufjs encoding of the same message", () => {
    const signer = new Uint8Array(20).fill(7);
    const pb = PbMsgDeposit.encode(
      PbMsgDeposit.fromObject({ coins: [{ asset: { chain: "THOR", symbol: "RUNE", ticker: "RUNE" }, amount: "2000000" }], memo: MEMO, signer }),
    ).finish();
    const ours = encodeMsgDeposit({ coins: [{ asset: RUNE_ASSET, amount: 2_000_000n, decimals: 0n }], memo: MEMO, signer });
    expect(toHex(ours)).toBe(toHex(pb));
    // with non-default flags / decimals / salt
    const pb2 = PbMsgDeposit.encode(
      PbMsgDeposit.fromObject({ coins: [{ asset: { chain: "THOR", symbol: "RUNE", ticker: "RUNE", synth: true, trade: true, secured: true }, amount: "0", decimals: 8 }], memo: "x", signer, salt: new Uint8Array([1, 2]) }),
    ).finish();
    const ours2 = encodeMsgDeposit({ coins: [{ asset: { ...RUNE_ASSET, synth: true, trade: true, secured: true }, amount: 0n, decimals: 8n }], memo: "x", signer, salt: new Uint8Array([1, 2]) });
    expect(toHex(ours2)).toBe(toHex(pb2));
  });

  it("known-answer bytes for a minimal message", () => {
    const signer = new Uint8Array(20); // all-zero
    const hex = toHex(encodeMsgDeposit({ coins: [{ asset: RUNE_ASSET, amount: 5n, decimals: 0n }], memo: "m", signer }));
    // 0a 17 | 0a 12 (0a04 THOR 1204 RUNE 1a04 RUNE) 12 01 '5' | 12 01 'm' | 1a 14 00*20
    expect(hex).toBe("0a170a120a0454484f52120452554e451a0452554e451201351201" + "6d" + "1a14" + "00".repeat(20));
  });
});

describe("relay wallet + signed tx", () => {
  it("derives the same thor1 address as cosmjs DirectSecp256k1HdWallet at m/44'/931'/0'/0/0", async () => {
    const ours = signerFromMnemonic(THROWAWAY_MNEMONIC);
    const w = await DirectSecp256k1HdWallet.fromMnemonic(THROWAWAY_MNEMONIC, { hdPaths: [stringToPath(THOR_HD_PATH)], prefix: "thor" });
    const [acct] = await w.getAccounts();
    expect(ours.address).toBe(acct!.address);
    expect(ours.address).toMatch(/^thor1[0-9a-z]{38}$/);
    expect(toHex(ours.pubKey)).toBe(toHex(acct!.pubkey));
    expect(toHex(ours.addressBytes)).toBe(toHex(fromBech32(ours.address, 90).data));
  });

  it("produces byte-identical TxRaw to the cosmjs signing pipeline (Registry + makeAuthInfoBytes + signDirect)", async () => {
    const signer = signerFromMnemonic(THROWAWAY_MNEMONIC);
    const ours = buildSignedDeposit({ signer, amount1e8: 0n, memo: MEMO, chainId: "thorchain-1", accountNumber: 4242n, sequence: 7n, gasLimit: 600_000_000n });

    const wallet = await DirectSecp256k1HdWallet.fromMnemonic(THROWAWAY_MNEMONIC, { hdPaths: [stringToPath(THOR_HD_PATH)], prefix: "thor" });
    const [acct] = await wallet.getAccounts();
    const registry = new Registry();
    registry.register(MSG_DEPOSIT_TYPE_URL, PbMsgDeposit as never);
    const bodyBytes = registry.encodeTxBody({
      messages: [{ typeUrl: MSG_DEPOSIT_TYPE_URL, value: PbMsgDeposit.fromObject({ coins: [{ asset: { chain: "THOR", symbol: "RUNE", ticker: "RUNE" }, amount: "0" }], memo: MEMO, signer: fromBech32(acct!.address, 90).data }) }],
      memo: "",
    });
    const authInfoBytes = makeAuthInfoBytes([{ pubkey: encodePubkey(encodeSecp256k1Pubkey(acct!.pubkey)), sequence: 7n }], [], 600_000_000, undefined, undefined);
    const signDoc = makeSignDoc(bodyBytes, authInfoBytes, "thorchain-1", 4242n);
    const { signature } = await wallet.signDirect(acct!.address, signDoc);
    const theirs = TxRaw.encode(TxRaw.fromPartial({ bodyBytes, authInfoBytes, signatures: [Buffer.from(signature.signature, "base64")] })).finish();

    expect(toHex(ours.txBytes)).toBe(toHex(theirs));
    expect(ours.txHash).toBe(toHex(sha256(theirs)).toUpperCase());
  });

  it("broadcast body decodes to the expected MsgDeposit and carries a valid low-S signature", async () => {
    const signer = signerFromMnemonic(THROWAWAY_MNEMONIC);
    const s = buildSignedDeposit({ signer, amount1e8: 0n, memo: MEMO, chainId: "thorchain-1", accountNumber: 1n, sequence: 0n, gasLimit: 600_000_000n });
    const { raw, msg, typeUrl } = decodeBroadcast(s.txBytes);
    expect(typeUrl).toBe("/types.MsgDeposit");
    expect(msg.memo).toBe(MEMO);
    expect(toHex(msg.signer)).toBe(toHex(signer.addressBytes));
    const auth = AuthInfo.decode(raw.authInfoBytes);
    expect(auth.signerInfos[0]!.publicKey!.typeUrl).toBe("/cosmos.crypto.secp256k1.PubKey");
    expect(toHex(PubKey.decode(auth.signerInfos[0]!.publicKey!.value).key)).toBe(toHex(signer.pubKey));
    expect(auth.signerInfos[0]!.sequence).toBe(0n);
    expect(auth.fee!.gasLimit).toBe(600_000_000n);
    expect(auth.fee!.amount).toEqual([]);
    const signBytes = makeSignBytes(SignDoc.fromPartial({ bodyBytes: raw.bodyBytes, authInfoBytes: raw.authInfoBytes, chainId: "thorchain-1", accountNumber: 1n }));
    expect(toHex(signBytes)).toBe(toHex(encodeSignDoc({ bodyBytes: raw.bodyBytes, authInfoBytes: raw.authInfoBytes, chainId: "thorchain-1", accountNumber: 1n })));
    const sig = Secp256k1Signature.fromFixedLength(raw.signatures[0]!);
    expect(await Secp256k1.verifySignature(sig, cosmSha256(signBytes), signer.pubKey)).toBe(true);
    // low-S
    const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    expect(BigInt("0x" + toHex(raw.signatures[0]!.slice(32))) <= n / 2n).toBe(true);
  });

  it("rejects an invalid mnemonic without echoing it", () => {
    const bad = "abandon ".repeat(23) + "zoo";
    try {
      signerFromMnemonic(bad);
      expect.unreachable();
    } catch (e) {
      expect((e as Error).message).not.toContain("abandon");
    }
  });
});
