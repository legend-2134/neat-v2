import { describe, expect, it } from "vitest";
import protobuf from "protobufjs";
import { fromBech32, toHex } from "@cosmjs/encoding";
import { decodeTxRaw, makeSignBytes } from "@cosmjs/proto-signing";
import { Secp256k1, Secp256k1Signature, sha256 } from "@cosmjs/crypto";
import { AuthInfo, TxRaw } from "cosmjs-types/cosmos/tx/v1beta1/tx";
import {
  decodeMsgDeposit,
  decodeMsgSend,
  encodeMsgDeposit,
  encodeMsgSend,
  MSG_DEPOSIT_TYPE_URL,
  MSG_SEND_TYPE_URL,
  runeDeposit,
  runeSend,
} from "../src/thorproto.ts";
import { signTx } from "../src/thortx.ts";
import { hdWallet } from "../src/wallet.ts";
import { registrationMemo } from "../src/memo.ts";
import { PIG_MNEMONIC } from "./helpers.ts";

const OWNER = "thor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjkc0xve";
const RELAY = "thor1uuds8pd92qnnq0udw0rpg0szpgcslc9prgwvqh";
const SOL = "GmaDrppBC7P5ARKV8g3djiwP89vz1jLK23V2GBjuAEGB";

// Field numbers/types copied verbatim from upstream thornode (develop c9c38916, = v3.22.0 for these
// files): proto/thorchain/v1/common/common.proto, types/msg_deposit.proto, types/msg_send.proto,
// cosmos/base/v1beta1/coin.proto. gogoproto/amino options stripped (they do not affect wire format).
const UPSTREAM_PROTO = `
syntax = "proto3";
package common;
message Asset { string chain = 1; string symbol = 2; string ticker = 3; bool synth = 4; bool trade = 5; bool secured = 6; }
message Coin { Asset asset = 1; string amount = 2; int64 decimals = 3; }
`;
const UPSTREAM_TYPES = `
syntax = "proto3";
package types;
message MsgDeposit { repeated common.Coin coins = 1; string memo = 2; bytes signer = 3; bytes salt = 4; }
message CosmosCoin { string denom = 1; string amount = 2; }
message MsgSend { bytes from_address = 1; bytes to_address = 2; repeated CosmosCoin amount = 3; }
`;

function upstreamRoot(): protobuf.Root {
  const root = new protobuf.Root();
  protobuf.parse(UPSTREAM_PROTO, root, { keepCase: true });
  protobuf.parse(UPSTREAM_TYPES, root, { keepCase: true });
  root.resolveAll();
  return root;
}

describe("MsgDeposit protobuf", () => {
  const memo = registrationMemo("xmr-sol", SOL, OWNER, 50);
  const msg = runeDeposit(1_210_240_000n, memo, OWNER, "thor");

  it("round-trips through our decoder", () => {
    const bytes = encodeMsgDeposit(msg).finish();
    const back = decodeMsgDeposit(bytes);
    expect(back.memo).toBe(memo);
    expect(back.coins).toHaveLength(1);
    expect(back.coins[0]!.asset).toEqual({ chain: "THOR", symbol: "RUNE", ticker: "RUNE", synth: false, trade: false, secured: false });
    expect(back.coins[0]!.amount).toBe("1210240000");
    expect(back.coins[0]!.decimals).toBe(0n);
    expect(toHex(back.signer)).toBe(toHex(fromBech32(OWNER).data));
    expect(back.salt.length).toBe(0);
  });

  it("is byte-identical to an independent protobufjs encoding of the upstream .proto", () => {
    const root = upstreamRoot();
    const T = root.lookupType("types.MsgDeposit");
    const obj = {
      coins: [{ asset: { chain: "THOR", symbol: "RUNE", ticker: "RUNE" }, amount: "1210240000" }],
      memo,
      signer: fromBech32(OWNER).data,
    };
    const ref = T.encode(T.fromObject(obj)).finish();
    expect(toHex(encodeMsgDeposit(msg).finish())).toBe(toHex(ref));
    // and protobufjs decodes our bytes to the same object
    const dec = T.toObject(T.decode(encodeMsgDeposit(msg).finish()), { bytes: Array, longs: String }) as Record<string, unknown>;
    expect(dec.memo).toBe(memo);
  });

  it("zero-amount deposit (THOR alias) still carries the RUNE asset", () => {
    const d = runeDeposit(0n, "~:xmr-sol:THOR:" + OWNER, OWNER, "thor");
    const back = decodeMsgDeposit(encodeMsgDeposit(d).finish());
    expect(back.coins[0]!.amount).toBe("0");
    expect(back.coins[0]!.asset.symbol).toBe("RUNE");
    const T = upstreamRoot().lookupType("types.MsgDeposit");
    const ref = T.encode(T.fromObject({ coins: [{ asset: { chain: "THOR", symbol: "RUNE", ticker: "RUNE" }, amount: "0" }], memo: d.memo, signer: d.signer })).finish();
    expect(toHex(encodeMsgDeposit(d).finish())).toBe(toHex(ref));
  });

  it("rejects wrong prefix / non-account addresses", () => {
    expect(() => runeDeposit(1n, "x", "tthor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjj07k4u", "thor")).toThrow(/prefix/);
  });
});

describe("MsgSend (/types.MsgSend) protobuf", () => {
  it("round-trips and matches protobufjs", () => {
    const m = runeSend(1_500_000_000n, OWNER, RELAY, "thor");
    const bytes = encodeMsgSend(m).finish();
    const back = decodeMsgSend(bytes);
    expect(back.amount).toEqual([{ denom: "rune", amount: "1500000000" }]);
    expect(toHex(back.toAddress)).toBe(toHex(fromBech32(RELAY).data));
    const T = upstreamRoot().lookupType("types.MsgSend");
    const ref = T.encode(T.fromObject({ from_address: m.fromAddress, to_address: m.toAddress, amount: m.amount })).finish();
    expect(toHex(bytes)).toBe(toHex(ref));
  });
});

describe("signed tx envelope (offline, never broadcast)", () => {
  it("signs a MsgDeposit tx that decodes and verifies", async () => {
    const wallet = await hdWallet(PIG_MNEMONIC, "thor");
    const [acct] = await wallet.getAccounts();
    const d = runeDeposit(1_210_240_000n, registrationMemo("xmr-sol", SOL, acct!.address, 50), acct!.address, "thor");
    const value = encodeMsgDeposit(d).finish();
    const { txBytes } = await signTx({
      wallet,
      signerAddress: acct!.address,
      msgs: [{ typeUrl: MSG_DEPOSIT_TYPE_URL, value }],
      chainId: "thorchain-1",
      accountNumber: 12345n,
      sequence: 7n,
    });
    const tx = decodeTxRaw(txBytes);
    expect(tx.body.messages).toHaveLength(1);
    expect(tx.body.messages[0]!.typeUrl).toBe("/types.MsgDeposit");
    expect(toHex(tx.body.messages[0]!.value)).toBe(toHex(value));
    expect(tx.body.memo).toBe("");
    const ai = AuthInfo.decode(Uint8Array.from(require_authinfo(txBytes)));
    expect(ai.fee?.amount).toEqual([]);
    expect(ai.signerInfos[0]!.sequence).toBe(7n);
    // verify signature over the SignDoc
    const signBytes = makeSignBytes({ bodyBytes: tx_body(txBytes), authInfoBytes: require_authinfo(txBytes), chainId: "thorchain-1", accountNumber: 12345n });
    const ok = await Secp256k1.verifySignature(Secp256k1Signature.fromFixedLength(tx.signatures[0]!), sha256(signBytes), acct!.pubkey);
    expect(ok).toBe(true);
    expect(MSG_SEND_TYPE_URL).toBe("/types.MsgSend");
  });
});

// TxRaw: field 1 body_bytes, field 2 auth_info_bytes
function require_authinfo(b: Uint8Array): Uint8Array {
  return TxRaw.decode(b).authInfoBytes;
}
function tx_body(b: Uint8Array): Uint8Array {
  return TxRaw.decode(b).bodyBytes;
}
