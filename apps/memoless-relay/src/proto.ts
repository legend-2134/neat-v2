// Tiny hand-rolled protobuf encoder for exactly the messages the relay signs:
//
//   types.MsgDeposit      proto/thorchain/v1/types/msg_deposit.proto
//     1 repeated common.Coin coins (non-nullable) | 2 string memo | 3 bytes signer | 4 bytes salt
//   common.Coin           proto/thorchain/v1/common/common.proto
//     1 common.Asset asset (non-nullable, always emitted) | 2 string amount (math.Uint) | 3 int64 decimals
//   common.Asset          1 chain | 2 symbol | 3 ticker | 4 synth | 5 trade | 6 secured
//   cosmos.tx.v1beta1     TxBody / AuthInfo / SignerInfo / ModeInfo / Fee / SignDoc / TxRaw
//   cosmos.crypto.secp256k1.PubKey  1 bytes key
//
// proto3 rule: scalar fields equal to their default are omitted (gogoproto Marshal does the
// same), so the bytes match what THORNode / cosmjs produce for the same values.

import { enc, concatBytes } from "./bytes.ts";

export const MSG_DEPOSIT_TYPE_URL = "/types.MsgDeposit";
export const SECP256K1_PUBKEY_TYPE_URL = "/cosmos.crypto.secp256k1.PubKey";
export const SIGN_MODE_DIRECT = 1;

function varint(n: bigint | number): Uint8Array {
  let v = BigInt(n);
  if (v < 0n) v = (1n << 64n) + v; // two's complement for negative int64
  const out: number[] = [];
  while (v > 0x7fn) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
  return Uint8Array.from(out);
}

const tag = (field: number, wire: number): Uint8Array => varint((field << 3) | wire);

export class Writer {
  private parts: Uint8Array[] = [];
  bytes(field: number, b: Uint8Array, emitEmpty = false): this {
    if (b.length === 0 && !emitEmpty) return this;
    this.parts.push(tag(field, 2), varint(b.length), b);
    return this;
  }
  string(field: number, s: string): this {
    return this.bytes(field, enc.encode(s));
  }
  message(field: number, m: Uint8Array): this {
    // embedded messages: emitted even when empty if the caller asks via emitEmpty
    return this.bytes(field, m, true);
  }
  uint(field: number, n: bigint | number): this {
    if (BigInt(n) === 0n) return this;
    this.parts.push(tag(field, 0), varint(n));
    return this;
  }
  bool(field: number, v: boolean): this {
    return v ? this.uint(field, 1) : this;
  }
  finish(): Uint8Array {
    return concatBytes(...this.parts);
  }
}

export interface Asset {
  chain: string;
  symbol: string;
  ticker: string;
  synth: boolean;
  trade: boolean;
  secured: boolean;
}

export const RUNE_ASSET: Asset = { chain: "THOR", symbol: "RUNE", ticker: "RUNE", synth: false, trade: false, secured: false };

export interface CommonCoin {
  asset: Asset;
  amount: bigint;
  decimals: bigint;
}

export interface MsgDeposit {
  coins: CommonCoin[];
  memo: string;
  signer: Uint8Array;
  salt?: Uint8Array;
}

export function encodeAsset(a: Asset): Uint8Array {
  return new Writer()
    .string(1, a.chain)
    .string(2, a.symbol)
    .string(3, a.ticker)
    .bool(4, a.synth)
    .bool(5, a.trade)
    .bool(6, a.secured)
    .finish();
}

export function encodeCommonCoin(c: CommonCoin): Uint8Array {
  if (c.amount < 0n) throw new Error("negative coin amount");
  // math.Uint marshals as its decimal string; "0" is still a non-empty string and is emitted.
  return new Writer().message(1, encodeAsset(c.asset)).string(2, c.amount.toString()).uint(3, c.decimals).finish();
}

export function encodeMsgDeposit(m: MsgDeposit): Uint8Array {
  const w = new Writer();
  for (const c of m.coins) w.message(1, encodeCommonCoin(c));
  w.string(2, m.memo).bytes(3, m.signer);
  if (m.salt) w.bytes(4, m.salt);
  return w.finish();
}

export function encodeAny(typeUrl: string, value: Uint8Array): Uint8Array {
  return new Writer().string(1, typeUrl).bytes(2, value).finish();
}

export function encodeTxBody(messages: Uint8Array[], memo = "", timeoutHeight = 0n): Uint8Array {
  const w = new Writer();
  for (const m of messages) w.message(1, m);
  return w.string(2, memo).uint(3, timeoutHeight).finish();
}

export function encodeAuthInfo(p: { pubKey: Uint8Array; sequence: bigint; gasLimit: bigint }): Uint8Array {
  const pk = encodeAny(SECP256K1_PUBKEY_TYPE_URL, new Writer().bytes(1, p.pubKey).finish());
  const single = new Writer().uint(1, SIGN_MODE_DIRECT).finish();
  const modeInfo = new Writer().message(1, single).finish();
  const signerInfo = new Writer().message(1, pk).message(2, modeInfo).uint(3, p.sequence).finish();
  const fee = new Writer().uint(2, p.gasLimit).finish();
  return new Writer().message(1, signerInfo).message(2, fee).finish();
}

export function encodeSignDoc(p: { bodyBytes: Uint8Array; authInfoBytes: Uint8Array; chainId: string; accountNumber: bigint }): Uint8Array {
  return new Writer().bytes(1, p.bodyBytes).bytes(2, p.authInfoBytes).string(3, p.chainId).uint(4, p.accountNumber).finish();
}

export function encodeTxRaw(p: { bodyBytes: Uint8Array; authInfoBytes: Uint8Array; signatures: Uint8Array[] }): Uint8Array {
  const w = new Writer().bytes(1, p.bodyBytes).bytes(2, p.authInfoBytes);
  for (const s of p.signatures) w.bytes(3, s, true);
  return w.finish();
}
