// THORNode REST client with base-URL fallback. GET is used for every read; POST only for
// /cosmos/tx/v1beta1/txs in --execute mode.

import { DEFAULT_THORNODE_BASES } from "./constants.ts";
import { parseUintString } from "./amounts.ts";

export class HttpError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly body: string,
    readonly url: string,
  ) {
    super(message);
  }
}

export interface ThornodeOptions {
  bases?: string[];
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  log?: (msg: string) => void;
}

/** Transport-level failure (DNS NXDOMAIN, refused, reset, timeout) or 5xx -> try next base. */
function isRetryableTransportError(e: unknown): boolean {
  if (e instanceof HttpError) return e.status >= 500 || e.status === 429;
  return true; // fetch() rejects only for network-level failures (incl. ENOTFOUND) and aborts
}

function describe(e: unknown): string {
  if (e instanceof HttpError) return `HTTP ${e.status}`;
  if (e instanceof Error) {
    const cause = (e as Error & { cause?: { code?: string; message?: string } }).cause;
    return cause?.code ? `${e.message} (${cause.code})` : cause?.message ? `${e.message}: ${cause.message}` : e.message;
  }
  return String(e);
}

export function parseBases(input?: string | string[]): string[] {
  const env = process.env.THORNODE_API;
  const raw = input ?? env;
  const list = raw === undefined ? DEFAULT_THORNODE_BASES : Array.isArray(raw) ? raw : raw.split(",");
  const out = list.map((s) => s.trim().replace(/\/+$/, "")).filter(Boolean);
  for (const b of out) {
    const u = new URL(b);
    if (u.protocol !== "https:" && u.hostname !== "localhost" && u.hostname !== "127.0.0.1") {
      throw new Error(`THORNode base must be https: ${b}`);
    }
  }
  if (out.length === 0) throw new Error("no THORNode base URLs configured");
  return out;
}

export class Thornode {
  readonly bases: string[];
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly log: (msg: string) => void;
  /** Base that last answered; tried first next time. */
  private preferred = 0;
  /** Bases that failed at transport level this session; tried last. */
  private readonly failed = new Set<number>();

  constructor(opts: ThornodeOptions = {}) {
    this.bases = opts.bases && opts.bases.length ? opts.bases : DEFAULT_THORNODE_BASES;
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.log = opts.log ?? ((m) => process.stderr.write(m + "\n"));
  }

  get activeBase(): string {
    return this.bases[this.preferred]!;
  }

  private order(): number[] {
    const idx = this.bases.map((_, i) => i);
    const ordered = [this.preferred, ...idx.filter((i) => i !== this.preferred)];
    return [...ordered.filter((i) => !this.failed.has(i)), ...ordered.filter((i) => this.failed.has(i))];
  }

  private async once(base: string, path: string, init?: RequestInit): Promise<{ status: number; text: string; url: string }> {
    const url = base + path;
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(url, { ...init, signal: ac.signal, headers: { accept: "application/json", ...(init?.headers ?? {}) } });
      const text = await res.text();
      if (res.status >= 500 || res.status === 429) throw new HttpError(`HTTP ${res.status} from ${url}`, res.status, text, url);
      return { status: res.status, text, url };
    } finally {
      clearTimeout(t);
    }
  }

  /** Raw request with fallback. 4xx responses are returned (they are answers, not outages). */
  async request(path: string, init?: RequestInit): Promise<{ status: number; text: string; url: string }> {
    const errors: string[] = [];
    for (const i of this.order()) {
      const base = this.bases[i]!;
      try {
        const r = await this.once(base, path, init);
        this.preferred = i;
        this.failed.delete(i);
        return r;
      } catch (e) {
        errors.push(`${base}: ${describe(e)}`);
        if (!isRetryableTransportError(e)) throw e;
        this.failed.add(i);
        this.log(`[thornode] ${base} failed (${describe(e)}); trying next base`);
      }
    }
    throw new Error(`all THORNode bases failed for ${path}:\n  ${errors.join("\n  ")}`);
  }

  async getJson<T = unknown>(path: string): Promise<T> {
    const r = await this.request(path);
    if (r.status < 200 || r.status >= 300) throw new HttpError(`HTTP ${r.status} from ${r.url}: ${r.text.slice(0, 300)}`, r.status, r.text, r.url);
    return JSON.parse(r.text) as T;
  }

  // ---- typed endpoints ----

  async inboundAddresses(): Promise<InboundAddress[]> {
    return this.getJson<InboundAddress[]>("/thorchain/inbound_addresses");
  }

  async network(): Promise<NetworkInfo> {
    return this.getJson<NetworkInfo>("/thorchain/network");
  }

  async constants(): Promise<{ int_64_values: Record<string, number> }> {
    return this.getJson("/thorchain/constants");
  }

  async mimir(): Promise<Record<string, number>> {
    return this.getJson("/thorchain/mimir");
  }

  async pool(asset: string): Promise<{ asset: string; status: string }> {
    return this.getJson(`/thorchain/pool/${encodeURIComponent(asset)}`);
  }

  async thorchainHeight(): Promise<bigint> {
    const lb = await this.getJson<Array<{ chain: string; thorchain: number | string }>>("/thorchain/lastblock");
    const first = lb[0];
    if (!first) throw new Error("empty /thorchain/lastblock");
    return parseUintString(first.thorchain, "lastblock.thorchain");
  }

  /** null when the name does not exist (THORNode answers 4xx "THORName doesn't exist"). */
  async thorname(name: string): Promise<ThornameResponse | null> {
    const r = await this.request(`/thorchain/thorname/${encodeURIComponent(name)}`);
    if (r.status === 200) return JSON.parse(r.text) as ThornameResponse;
    if ((r.status === 400 || r.status === 404) && /doesn't exist|not found/i.test(r.text)) return null;
    throw new HttpError(`unexpected thorname response HTTP ${r.status}: ${r.text.slice(0, 300)}`, r.status, r.text, r.url);
  }

  async quoteSwap(params: Record<string, string>): Promise<QuoteSwap> {
    const qs = new URLSearchParams(params).toString();
    const r = await this.request(`/thorchain/quote/swap?${qs}`);
    const body = JSON.parse(r.text) as QuoteSwap & { error?: string; message?: string };
    if (r.status !== 200 || body.error || (body as { code?: number }).code) {
      throw new Error(`quote failed (HTTP ${r.status}): ${body.error ?? body.message ?? r.text.slice(0, 300)}`);
    }
    return body;
  }

  /** RUNE balance in 1e8 units (0 if the account has never been funded). */
  async runeBalance(address: string): Promise<bigint> {
    const r = await this.request(`/cosmos/bank/v1beta1/balances/${encodeURIComponent(address)}`);
    if (r.status === 404) return 0n;
    if (r.status !== 200) throw new HttpError(`balances HTTP ${r.status}: ${r.text.slice(0, 300)}`, r.status, r.text, r.url);
    const body = JSON.parse(r.text) as { balances: Array<{ denom: string; amount: string }> };
    const rune = body.balances.find((b) => b.denom === "rune");
    return rune ? parseUintString(rune.amount, "balance.amount") : 0n;
  }

  /** account_number/sequence; null when the account does not exist on chain yet. */
  async account(address: string): Promise<{ accountNumber: bigint; sequence: bigint } | null> {
    const r = await this.request(`/cosmos/auth/v1beta1/accounts/${encodeURIComponent(address)}`);
    if (r.status === 404 || (r.status >= 400 && /not found/i.test(r.text))) return null;
    if (r.status !== 200) throw new HttpError(`account HTTP ${r.status}: ${r.text.slice(0, 300)}`, r.status, r.text, r.url);
    const body = JSON.parse(r.text) as { account: Record<string, unknown> };
    const acct = (body.account.base_account as Record<string, unknown> | undefined) ?? body.account;
    if (acct.address !== address) throw new Error(`account endpoint returned ${String(acct.address)} for ${address}`);
    return {
      accountNumber: parseUintString(acct.account_number ?? "0", "account_number"),
      sequence: parseUintString(acct.sequence ?? "0", "sequence"),
    };
  }

  async broadcastTx(txBytesB64: string): Promise<{ txhash: string; code: number; raw_log: string }> {
    const r = await this.request("/cosmos/tx/v1beta1/txs", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tx_bytes: txBytesB64, mode: "BROADCAST_MODE_SYNC" }),
    });
    const body = JSON.parse(r.text) as { tx_response?: { txhash: string; code: number; raw_log: string } };
    if (r.status !== 200 || !body.tx_response) throw new Error(`broadcast failed HTTP ${r.status}: ${r.text.slice(0, 500)}`);
    return body.tx_response;
  }

  async getTx(hash: string): Promise<{ code: number; height: string; raw_log: string } | null> {
    const r = await this.request(`/cosmos/tx/v1beta1/txs/${encodeURIComponent(hash)}`);
    if (r.status === 404 || (r.status >= 400 && /not found/i.test(r.text))) return null;
    if (r.status !== 200) throw new HttpError(`tx HTTP ${r.status}: ${r.text.slice(0, 300)}`, r.status, r.text, r.url);
    const body = JSON.parse(r.text) as { tx_response: { code: number; height: string; raw_log: string } };
    return body.tx_response;
  }
}

export interface InboundAddress {
  chain: string;
  pub_key: string;
  address: string;
  router?: string;
  halted: boolean;
  global_trading_paused: boolean;
  chain_trading_paused: boolean;
  chain_lp_actions_paused: boolean;
  gas_rate: string;
  gas_rate_units: string;
  outbound_fee: string;
  dust_threshold: string;
}

export interface NetworkInfo {
  native_tx_fee_rune: string;
  tns_register_fee_rune: string;
  tns_fee_per_block_rune: string;
  block_time_ms?: string;
  [k: string]: unknown;
}

export interface QuoteSwap {
  inbound_address: string;
  router?: string;
  expected_amount_out: string;
  memo: string;
  expiry: number;
  dust_threshold?: string;
  recommended_min_amount_in?: string;
  fees: {
    asset: string;
    affiliate?: string;
    outbound?: string;
    liquidity?: string;
    total?: string;
    slippage_bps?: number;
    total_bps?: number;
  };
  warning?: string;
  notes?: string;
  [k: string]: unknown;
}

export interface ThornameResponse {
  name: string;
  expire_block_height: number;
  owner: string;
  preferred_asset: string;
  preferred_asset_swap_threshold_rune?: string;
  preferred_asset_outbound_fee_multiplier?: number;
  affiliate_collector_rune?: string;
  aliases: Array<{ chain: string; address: string }>;
}
