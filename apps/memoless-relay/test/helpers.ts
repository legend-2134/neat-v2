// Shared test fixtures: throwaway wallet, address vectors, an independent protobufjs decoder
// built from the upstream .proto definitions, and a stateful mock THORNode + Turnstile.

import protobuf from "protobufjs";
import { generateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64 } from "@scure/base";
import { TxRaw, TxBody } from "cosmjs-types/cosmos/tx/v1beta1/tx";
import { encodeXmrAddress, XMR_NET } from "../src/address.ts";
import { loadConfig, type Config, type Env } from "../src/config.ts";
import { createHandler, type Deps } from "../src/handler.ts";
import { memoryLimiter, type LimiterCore } from "../src/limits.ts";
import { signerFromMnemonic, type RelaySigner } from "../src/wallet.ts";
import { toHex } from "../src/bytes.ts";

/** Fresh per test run; never a real wallet. */
export const THROWAWAY_MNEMONIC = generateMnemonic(wordlist, 256);

/** Monero General Fund donation address (mainnet, standard) — a real, well-known vector. */
export const XMR_GENERAL_FUND = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
export const SOL_DEST = "DrFFyFJt6v2t3HYkejrXGXQjeZZSpUG2wPCogmQonHrA";

export const point = (k: bigint): Uint8Array => ed25519.Point.BASE.multiply(k).toBytes();
export const xmrAddr = (netByte: number, k = 7n, pid?: Uint8Array): string => encodeXmrAddress(netByte, point(k), point(k + 1n), pid);
/** A synthetic mainnet standard address used as the XMR vault (mainnet has no XMR vault today). */
export const XMR_VAULT = xmrAddr(XMR_NET.mainnet.standard, 99n);

// Upstream proto (thornode c9c38916: proto/thorchain/v1/common/common.proto Asset/Coin and
// proto/thorchain/v1/types/msg_deposit.proto), gogoproto/amino options stripped.
export const PROTO_TEXT = `
syntax = "proto3";
package common;
message Asset { string chain = 1; string symbol = 2; string ticker = 3; bool synth = 4; bool trade = 5; bool secured = 6; }
message Coin { Asset asset = 1; string amount = 2; int64 decimals = 3; }
`;
export const PROTO_TEXT_DEPOSIT = `
syntax = "proto3";
package types;
import "common.proto";
message MsgDeposit { repeated common.Coin coins = 1; string memo = 2; bytes signer = 3; bytes salt = 4; }
`;
const root = new protobuf.Root();
protobuf.parse(PROTO_TEXT, root, { keepCase: true });
protobuf.parse(PROTO_TEXT_DEPOSIT.replace('import "common.proto";', ""), root, { keepCase: true });
export const PbMsgDeposit = root.lookupType("types.MsgDeposit");

export interface DecodedDeposit {
  coins: Array<{ asset: { chain: string; symbol: string; ticker: string; synth?: boolean; trade?: boolean; secured?: boolean }; amount: string; decimals?: unknown }>;
  memo: string;
  signer: Uint8Array;
  salt?: Uint8Array;
}

export function decodeDeposit(bytes: Uint8Array): DecodedDeposit {
  return PbMsgDeposit.toObject(PbMsgDeposit.decode(bytes), { defaults: false }) as unknown as DecodedDeposit;
}

export function decodeBroadcast(txBytes: Uint8Array): { raw: TxRaw; body: TxBody; msg: DecodedDeposit; typeUrl: string } {
  const raw = TxRaw.decode(txBytes);
  const body = TxBody.decode(raw.bodyBytes);
  const any = body.messages[0]!;
  return { raw, body, msg: decodeDeposit(any.value), typeUrl: any.typeUrl };
}

export const BASE_ENV: Env = {
  RELAY_MODE: "production",
  RELAY_MNEMONIC: THROWAWAY_MNEMONIC,
  TURNSTILE_SECRET: "turnstile-test-secret",
  AFFILIATE_THORNAME: "xsol",
  AFFILIATE_BPS: "25",
  CORS_ALLOWED_ORIGINS: "https://swap.example",
  THORNODE_API_BASES: "https://thornode.test",
  POLL_INTERVAL_MS: "0",
};

export const makeConfig = (overrides: Env = {}): Config => loadConfig({ ...BASE_ENV, ...overrides });

const jsonRes = (status: number, body: unknown): Response =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

export interface Registration {
  asset: string;
  memo: string;
  reference: string;
  height: bigint;
  registration_hash: string;
  registered_by: string;
}

/** Stateful THORNode double. Every GET/POST is recorded in `calls`. */
export class MockThorNode {
  xmrLive = true;
  height = 29_159_035n;
  /** Reference the next registration is assigned. */
  nextReference = "04242";
  /** 404s returned by /thorchain/memo/{hash} before the registration shows up. */
  indexAfterPolls = 2;
  broadcastMode: "ok" | "http500" | "code" | "network" = "ok";
  accountExists = true;
  mimirOverrides: Record<string, number> = {};
  nativeFee = "2000000";
  calls: string[] = [];
  broadcasts: Uint8Array[] = [];
  registrations = new Map<string, Registration>();
  private pollsByHash = new Map<string, number>();

  constructor(readonly relayAddress: string) {}

  mimir(): Record<string, number> {
    return {
      HALTCHAINGLOBAL: 0,
      HALTMEMOLESS: 0,
      HALTSOLCHAIN: 0,
      HALTTRADING: 0,
      HALTXMRCHAIN: this.xmrLive ? 0 : 1,
      HALTSCANNERXMR: this.xmrLive ? 0 : 1,
      MEMOLESSTXNCOST: 2_000_000,
      MEMOLESSTXNCOSTSLOPEBPS: 10_000,
      ...this.mimirOverrides,
    };
  }

  fetch = async (input: string, init?: RequestInit): Promise<Response> => {
    const url = new URL(input);
    const path = url.pathname.replace(/^\/+/, "/");
    const method = init?.method ?? "GET";
    this.calls.push(`${method} ${path}`);
    if (method === "POST" && path === "/cosmos/tx/v1beta1/txs") return this.broadcast(String(init?.body));
    if (method !== "GET") return jsonRes(405, { message: "method" });

    if (path === "/thorchain/mimir") return jsonRes(200, this.mimir());
    if (path === "/thorchain/constants") {
      return jsonRes(200, {
        int_64_values: { MemolessTxnCost: 0, MemolessTxnCostSlopeBPS: 0, MemolessTxnMaxUse: 1, MemolessTxnRefCount: 99999, MemolessTxnTTL: 3600 },
        block_time_ms: 6000,
      });
    }
    if (path === "/thorchain/network") return jsonRes(200, { native_tx_fee_rune: this.nativeFee });
    if (path === "/thorchain/inbound_addresses") {
      const sol = { chain: "SOL", address: "553UZzgSqHLA9eTqhvefLFtmBqiGAAPo3yXRqmxgcMnj", halted: false, global_trading_paused: false, chain_trading_paused: false, chain_lp_actions_paused: false, dust_threshold: "100000" };
      const xmr = { chain: "XMR", address: XMR_VAULT, halted: false, global_trading_paused: false, chain_trading_paused: false, chain_lp_actions_paused: false, dust_threshold: "10000" };
      return jsonRes(200, this.xmrLive ? [sol, xmr] : [sol]);
    }
    if (path === "/thorchain/pool/XMR.XMR") {
      return this.xmrLive ? jsonRes(200, { asset: "XMR.XMR", status: "Available" }) : jsonRes(404, { code: 5, message: "pool does not exist" });
    }
    if (path === "/thorchain/lastblock") {
      const h = this.height;
      this.height += 1n;
      return jsonRes(200, [{ chain: "SOL", last_observed_in: 1, last_signed_out: 1, thorchain: Number(h) }]);
    }
    let m = path.match(/^\/cosmos\/auth\/v1beta1\/accounts\/([^/]+)$/);
    if (m) {
      if (!this.accountExists || m[1] !== this.relayAddress) return jsonRes(404, { code: 5, message: `account ${m[1]} not found` });
      return jsonRes(200, { account: { "@type": "/cosmos.auth.v1beta1.BaseAccount", address: m[1], pub_key: null, account_number: "4242", sequence: "7" } });
    }
    m = path.match(/^\/thorchain\/memo\/check\/XMR\.XMR\/(\d+)$/);
    if (m) {
      const amt = BigInt(m[1]!);
      const ref = (amt % 100_000n).toString().padStart(5, "0");
      const reg = [...this.registrations.values()].find((r) => r.reference === ref);
      if (!reg) return jsonRes(200, { reference: ref, available: true, can_register: true, expires_at: "0", usage_count: "0", max_use: "1", memo: "" });
      return jsonRes(200, { reference: ref, available: false, can_register: false, expires_at: String(reg.height + 3600n), usage_count: "0", max_use: "1", memo: reg.memo });
    }
    m = path.match(/^\/thorchain\/memo\/XMR\.XMR\/(\d+)$/);
    if (m) {
      const reg = [...this.registrations.values()].find((r) => r.reference === m![1]);
      return reg ? jsonRes(200, this.regJson(reg)) : jsonRes(404, { code: 2, message: "reference memo not found" });
    }
    m = path.match(/^\/thorchain\/memo\/([0-9A-Fa-f]{64})$/);
    if (m) {
      const h = m[1]!.toUpperCase();
      const n = (this.pollsByHash.get(h) ?? 0) + 1;
      this.pollsByHash.set(h, n);
      const reg = this.registrations.get(h);
      if (!reg || n <= this.indexAfterPolls) return jsonRes(404, { code: 2, message: `reference memo not found for hash: ${h}` });
      return jsonRes(200, this.regJson(reg));
    }
    this.calls.push(`UNEXPECTED ${path}`);
    return jsonRes(404, { message: "not found" });
  };

  private regJson(r: Registration) {
    return { asset: r.asset, memo: r.memo, reference: r.reference, height: r.height.toString(), registration_hash: r.registration_hash, registered_by: r.registered_by, used_by_txs: [] };
  }

  private broadcast(bodyText: string): Response {
    if (this.broadcastMode === "network") throw new TypeError("fetch failed");
    const body = JSON.parse(bodyText) as { tx_bytes: string; mode: string };
    const txBytes = base64.decode(body.tx_bytes);
    this.broadcasts.push(txBytes);
    if (this.broadcastMode === "http500") return jsonRes(500, { code: 13, message: "internal" });
    const hash = toHex(sha256(txBytes)).toUpperCase();
    if (this.broadcastMode === "code") return jsonRes(200, { tx_response: { txhash: hash, code: 5, raw_log: "insufficient funds" } });
    const { msg } = decodeBroadcast(txBytes);
    const prefix = "REFERENCE:XMR.XMR:";
    if (msg.memo.startsWith(prefix)) {
      this.registrations.set(hash, {
        asset: "XMR.XMR",
        memo: msg.memo.slice(prefix.length),
        reference: this.nextReference,
        height: this.height,
        registration_hash: hash,
        registered_by: this.relayAddress,
      });
    }
    return jsonRes(200, { tx_response: { txhash: hash, code: 0, raw_log: "" } });
  }
}

export interface TurnstileMock {
  fetch: (input: string, init?: RequestInit) => Promise<Response>;
  calls: Array<{ secret: string; response: string; remoteip: string | null }>;
}

export function turnstileMock(goodToken = "good-token"): TurnstileMock {
  const calls: TurnstileMock["calls"] = [];
  return {
    calls,
    fetch: async (input, init) => {
      if (input !== "https://challenges.cloudflare.com/turnstile/v0/siteverify") return jsonRes(404, {});
      const f = init?.body as FormData;
      const c = { secret: String(f.get("secret")), response: String(f.get("response")), remoteip: f.get("remoteip") as string | null };
      calls.push(c);
      const ok = c.secret === BASE_ENV.TURNSTILE_SECRET && c.response === goodToken;
      return jsonRes(200, ok ? { success: true, hostname: "swap.example", action: "memoless_register" } : { success: false, "error-codes": ["invalid-input-response"] });
    },
  };
}

export interface Harness {
  handle: (req: Request) => Promise<Response>;
  thor: MockThorNode;
  turnstile: TurnstileMock;
  limits: LimiterCore;
  signer: RelaySigner;
  config: Config;
  clock: { now: number };
  logs: Array<{ event: string; fields?: Record<string, unknown> }>;
}

export function harness(envOverrides: Env = {}, deps: Partial<Deps> = {}): Harness {
  const config = makeConfig(envOverrides);
  const signer = signerFromMnemonic(config.mnemonic);
  const thor = new MockThorNode(signer.address);
  const turnstile = turnstileMock();
  const limits = memoryLimiter();
  const clock = { now: Date.UTC(2026, 11, 19, 12, 0, 0) };
  const logs: Harness["logs"] = [];
  let n = 0;
  const handle = createHandler({
    config,
    fetch: thor.fetch,
    turnstileFetch: turnstile.fetch,
    limits,
    signer,
    now: () => clock.now,
    sleep: async () => undefined,
    randomId: () => `res-${++n}`,
    log: (event, fields) => logs.push({ event, fields }),
    ...deps,
  });
  return { handle, thor, turnstile, limits, signer, config, clock, logs };
}

export const VALID_BODY = {
  sol_destination: SOL_DEST,
  xmr_refund_address: XMR_GENERAL_FUND,
  amount_piconeros: "1500000000000",
  limit_1e8: "123456",
  streaming_interval: 1,
  streaming_quantity: 0,
  turnstile_token: "good-token",
};

export function req(body: unknown, opts: { ip?: string | null; origin?: string | null; method?: string; headers?: Record<string, string>; raw?: string } = {}): Request {
  const headers: Record<string, string> = { "content-type": "application/json", ...(opts.headers ?? {}) };
  if (opts.ip !== null) headers["cf-connecting-ip"] = opts.ip ?? "203.0.113.7";
  if (opts.origin !== null) headers.origin = opts.origin ?? "https://swap.example";
  const method = opts.method ?? "POST";
  return new Request("https://relay.example/api/memoless/register", {
    method,
    headers,
    body: method === "POST" ? (opts.raw ?? JSON.stringify(body)) : undefined,
  });
}
