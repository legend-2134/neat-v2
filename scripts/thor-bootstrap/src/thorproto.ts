// Hand-rolled protobuf codecs for the THORChain messages this tool sends, matching
// thornode proto/thorchain/v1/common/common.proto (Asset, Coin),
// proto/thorchain/v1/types/msg_deposit.proto (MsgDeposit) and msg_send.proto (MsgSend).
// Type URLs are "/types.MsgDeposit" and "/types.MsgSend" (proto package "types").

import { BinaryReader, BinaryWriter } from "cosmjs-types/binary";
import { fromBech32, toBech32, toHex } from "@cosmjs/encoding";

export const MSG_DEPOSIT_TYPE_URL = "/types.MsgDeposit";
export const MSG_SEND_TYPE_URL = "/types.MsgSend";

export interface Asset {
  chain: string;
  symbol: string;
  ticker: string;
  synth: boolean;
  trade: boolean;
  secured: boolean;
}

export interface CommonCoin {
  asset: Asset;
  amount: string; // cosmossdk.io/math.Uint as decimal string
  decimals: bigint;
}

export interface MsgDeposit {
  coins: CommonCoin[];
  memo: string;
  signer: Uint8Array; // 20-byte AccAddress
  salt: Uint8Array;
}

export interface CosmosCoin {
  denom: string;
  amount: string;
}

export interface MsgSend {
  fromAddress: Uint8Array;
  toAddress: Uint8Array;
  amount: CosmosCoin[];
}

export const RUNE_ASSET: Asset = { chain: "THOR", symbol: "RUNE", ticker: "RUNE", synth: false, trade: false, secured: false };

function assertUintString(s: string): void {
  if (!/^\d+$/.test(s)) throw new Error(`amount must be an unsigned integer string: ${s}`);
}

// ---------- Asset ----------
export function encodeAsset(a: Asset, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
  if (a.chain !== "") w.uint32(10).string(a.chain);
  if (a.symbol !== "") w.uint32(18).string(a.symbol);
  if (a.ticker !== "") w.uint32(26).string(a.ticker);
  if (a.synth) w.uint32(32).bool(true);
  if (a.trade) w.uint32(40).bool(true);
  if (a.secured) w.uint32(48).bool(true);
  return w;
}

export function decodeAsset(input: Uint8Array | BinaryReader, length?: number): Asset {
  const r = input instanceof BinaryReader ? input : new BinaryReader(input);
  const end = length === undefined ? r.len : r.pos + length;
  const a: Asset = { chain: "", symbol: "", ticker: "", synth: false, trade: false, secured: false };
  while (r.pos < end) {
    const tag = r.uint32();
    switch (tag >>> 3) {
      case 1: a.chain = r.string(); break;
      case 2: a.symbol = r.string(); break;
      case 3: a.ticker = r.string(); break;
      case 4: a.synth = r.bool(); break;
      case 5: a.trade = r.bool(); break;
      case 6: a.secured = r.bool(); break;
      default: r.skipType(tag & 7);
    }
  }
  return a;
}

// ---------- common.Coin ----------
export function encodeCommonCoin(c: CommonCoin, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
  assertUintString(c.amount);
  // asset is non-nullable in gogoproto: always emitted
  encodeAsset(c.asset, w.uint32(10).fork()).ldelim();
  if (c.amount !== "") w.uint32(18).string(c.amount);
  if (c.decimals !== 0n) w.uint32(24).int64(c.decimals);
  return w;
}

export function decodeCommonCoin(input: Uint8Array | BinaryReader, length?: number): CommonCoin {
  const r = input instanceof BinaryReader ? input : new BinaryReader(input);
  const end = length === undefined ? r.len : r.pos + length;
  const c: CommonCoin = { asset: decodeAsset(new Uint8Array()), amount: "", decimals: 0n };
  while (r.pos < end) {
    const tag = r.uint32();
    switch (tag >>> 3) {
      case 1: c.asset = decodeAsset(r, r.uint32()); break;
      case 2: c.amount = r.string(); break;
      case 3: c.decimals = BigInt(r.int64().toString()); break;
      default: r.skipType(tag & 7);
    }
  }
  return c;
}

// ---------- MsgDeposit ----------
export function encodeMsgDeposit(m: MsgDeposit, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
  for (const c of m.coins) encodeCommonCoin(c, w.uint32(10).fork()).ldelim();
  if (m.memo !== "") w.uint32(18).string(m.memo);
  if (m.signer.length) w.uint32(26).bytes(m.signer);
  if (m.salt.length) w.uint32(34).bytes(m.salt);
  return w;
}

export function decodeMsgDeposit(input: Uint8Array | BinaryReader, length?: number): MsgDeposit {
  const r = input instanceof BinaryReader ? input : new BinaryReader(input);
  const end = length === undefined ? r.len : r.pos + length;
  const m: MsgDeposit = { coins: [], memo: "", signer: new Uint8Array(), salt: new Uint8Array() };
  while (r.pos < end) {
    const tag = r.uint32();
    switch (tag >>> 3) {
      case 1: m.coins.push(decodeCommonCoin(r, r.uint32())); break;
      case 2: m.memo = r.string(); break;
      case 3: m.signer = r.bytes(); break;
      case 4: m.salt = r.bytes(); break;
      default: r.skipType(tag & 7);
    }
  }
  return m;
}

// ---------- cosmos.base.v1beta1.Coin ----------
export function encodeCosmosCoin(c: CosmosCoin, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
  assertUintString(c.amount);
  if (c.denom !== "") w.uint32(10).string(c.denom);
  if (c.amount !== "") w.uint32(18).string(c.amount);
  return w;
}

export function decodeCosmosCoin(input: Uint8Array | BinaryReader, length?: number): CosmosCoin {
  const r = input instanceof BinaryReader ? input : new BinaryReader(input);
  const end = length === undefined ? r.len : r.pos + length;
  const c: CosmosCoin = { denom: "", amount: "" };
  while (r.pos < end) {
    const tag = r.uint32();
    switch (tag >>> 3) {
      case 1: c.denom = r.string(); break;
      case 2: c.amount = r.string(); break;
      default: r.skipType(tag & 7);
    }
  }
  return c;
}

// ---------- types.MsgSend ----------
export function encodeMsgSend(m: MsgSend, w: BinaryWriter = BinaryWriter.create()): BinaryWriter {
  if (m.fromAddress.length) w.uint32(10).bytes(m.fromAddress);
  if (m.toAddress.length) w.uint32(18).bytes(m.toAddress);
  for (const c of m.amount) encodeCosmosCoin(c, w.uint32(26).fork()).ldelim();
  return w;
}

export function decodeMsgSend(input: Uint8Array | BinaryReader, length?: number): MsgSend {
  const r = input instanceof BinaryReader ? input : new BinaryReader(input);
  const end = length === undefined ? r.len : r.pos + length;
  const m: MsgSend = { fromAddress: new Uint8Array(), toAddress: new Uint8Array(), amount: [] };
  while (r.pos < end) {
    const tag = r.uint32();
    switch (tag >>> 3) {
      case 1: m.fromAddress = r.bytes(); break;
      case 2: m.toAddress = r.bytes(); break;
      case 3: m.amount.push(decodeCosmosCoin(r, r.uint32())); break;
      default: r.skipType(tag & 7);
    }
  }
  return m;
}

// ---------- helpers ----------
export function accAddressBytes(bech32: string, expectedPrefix: string): Uint8Array {
  const { prefix, data } = fromBech32(bech32);
  if (prefix !== expectedPrefix) throw new Error(`address ${bech32} has prefix ${prefix}, expected ${expectedPrefix}`);
  if (data.length !== 20) throw new Error(`address ${bech32} is not a 20-byte account address`);
  return data;
}

export function runeDeposit(amountE8: bigint, memo: string, signerBech32: string, prefix: string): MsgDeposit {
  if (amountE8 < 0n) throw new Error("negative deposit amount");
  return {
    coins: [{ asset: RUNE_ASSET, amount: amountE8.toString(), decimals: 0n }],
    memo,
    signer: accAddressBytes(signerBech32, prefix),
    salt: new Uint8Array(),
  };
}

export function runeSend(amountE8: bigint, fromBech32: string, toBech32Addr: string, prefix: string): MsgSend {
  if (amountE8 <= 0n) throw new Error("send amount must be positive");
  return {
    fromAddress: accAddressBytes(fromBech32, prefix),
    toAddress: accAddressBytes(toBech32Addr, prefix),
    amount: [{ denom: "rune", amount: amountE8.toString() }],
  };
}

/** JSON view in the shape THORNode's REST/amino-JSON uses (addresses bech32). */
export function msgDepositJson(m: MsgDeposit, prefix: string): Record<string, unknown> {
  return {
    "@type": MSG_DEPOSIT_TYPE_URL,
    coins: m.coins.map((c) => ({
      asset: { ...c.asset },
      amount: c.amount,
      decimals: c.decimals.toString(),
    })),
    memo: m.memo,
    signer: toBech32(prefix, m.signer),
    ...(m.salt.length ? { salt: toHex(m.salt) } : {}),
  };
}

export function msgSendJson(m: MsgSend, prefix: string): Record<string, unknown> {
  return {
    "@type": MSG_SEND_TYPE_URL,
    from_address: toBech32(prefix, m.fromAddress),
    to_address: toBech32(prefix, m.toAddress),
    amount: m.amount,
  };
}

export const MsgDepositCodec = {
  encode: (m: MsgDeposit) => encodeMsgDeposit(m),
  decode: (b: Uint8Array) => decodeMsgDeposit(b),
};
export const MsgSendCodec = {
  encode: (m: MsgSend) => encodeMsgSend(m),
  decode: (b: Uint8Array) => decodeMsgSend(b),
};
