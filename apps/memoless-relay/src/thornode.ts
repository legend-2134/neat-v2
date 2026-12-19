// THORNode REST client (fetch injected) with ordered base-URL fallback. Transport errors,
// 429 and 5xx move to the next base; other 4xx are answers and are returned to the caller.
// Paths and schemas: thornode openapi/openapi.yaml @ c9c38916 (see crates/thorchain-router/SOURCES.md).

import { base64 } from "@scure/base";
import { upstream } from "./errors.ts";

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface InboundAddress {
  chain: string;
  address?: string;
  halted?: boolean;
  global_trading_paused?: boolean;
  chain_trading_paused?: boolean;
  new_swaps_paused?: boolean;
  dust_threshold?: string | number;
}

export interface ReferenceMemo {
  asset: string;
  memo: string;
  reference: string;
  height: string | number;
  registration_hash?: string;
  registered_by?: string;
  used_by_txs?: string[];
}

export interface ReferenceMemoPreflight {
  reference: string;
  available: boolean;
  can_register?: boolean;
  expires_at?: string | number;
  memo?: string;
  usage_count?: string | number;
  max_use?: string | number;
}

export interface Account {
  address: string;
  accountNumber: bigint;
  sequence: bigint;
}

export interface BroadcastResult {
  txhash: string;
  code: number;
  raw_log: string;
}

export class HttpStatusError extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
    readonly url: string,
  ) {
    super(`HTTP ${status} from ${url}: ${body.slice(0, 300)}`);
  }
}

/** THORNode returns int64 fields as JSON strings or numbers depending on the endpoint. */
export function toBigInt(v: unknown, field: string): bigint {
  if (typeof v === "bigint") return v;
  if (typeof v === "number" && Number.isSafeInteger(v)) return BigInt(v);
  if (typeof v === "string" && /^-?\d+$/.test(v)) return BigInt(v);
  throw upstream("thornode_bad_response", `THORNode field ${field} is not an integer`);
}

export class ThorNode {
  private preferred = 0;
  constructor(
    readonly bases: string[],
    private readonly fetchFn: FetchFn,
    private readonly timeoutMs = 10_000,
  ) {
    if (bases.length === 0) throw new Error("no THORNode base URLs");
  }

  private order(): number[] {
    const idx = this.bases.map((_, i) => i);
    return [this.preferred, ...idx.filter((i) => i !== this.preferred)];
  }

  async request(path: string, init?: RequestInit): Promise<{ status: number; text: string; url: string }> {
    const errors: string[] = [];
    for (const i of this.order()) {
      const url = this.bases[i] + path;
      const ac = new AbortController();
      const t = setTimeout(() => ac.abort(), this.timeoutMs);
      try {
        const res = await this.fetchFn(url, { ...init, signal: ac.signal, headers: { accept: "application/json", ...(init?.headers ?? {}) } });
        const text = await res.text();
        if (res.status === 429 || res.status >= 500) {
          errors.push(`${this.bases[i]}: HTTP ${res.status}`);
          continue;
        }
        this.preferred = i;
        return { status: res.status, text, url };
      } catch (e) {
        errors.push(`${this.bases[i]}: ${(e as Error).message}`);
      } finally {
        clearTimeout(t);
      }
    }
    throw upstream("thornode_unreachable", `all THORNode endpoints failed for ${path}: ${errors.join("; ")}`);
  }

  async getJson<T>(path: string): Promise<T> {
    const r = await this.request(path);
    if (r.status < 200 || r.status >= 300) throw new HttpStatusError(r.status, r.text, r.url);
    try {
      return JSON.parse(r.text) as T;
    } catch {
      throw upstream("thornode_bad_response", `THORNode returned non-JSON for ${path}`);
    }
  }

  /** null when THORNode answers 4xx (e.g. pool does not exist). */
  async getJsonOrNull<T>(path: string): Promise<T | null> {
    try {
      return await this.getJson<T>(path);
    } catch (e) {
      if (e instanceof HttpStatusError && e.status >= 400 && e.status < 500) return null;
      throw e;
    }
  }

  inboundAddresses(): Promise<InboundAddress[]> {
    return this.getJson("/thorchain/inbound_addresses");
  }
  pool(asset: string): Promise<{ asset: string; status: string } | null> {
    return this.getJsonOrNull(`/thorchain/pool/${encodeURIComponent(asset)}`);
  }
  mimir(): Promise<Record<string, number | string>> {
    return this.getJson("/thorchain/mimir");
  }
  constants(): Promise<{ int_64_values: Record<string, number | string>; block_time_ms?: number | string }> {
    return this.getJson("/thorchain/constants");
  }
  network(): Promise<{ native_tx_fee_rune?: string | number }> {
    return this.getJson("/thorchain/network");
  }

  async thorchainHeight(): Promise<bigint> {
    const lb = await this.getJson<Array<{ thorchain: string | number }>>("/thorchain/lastblock");
    if (!Array.isArray(lb) || lb.length === 0) throw upstream("thornode_bad_response", "empty /thorchain/lastblock");
    return lb.map((b) => toBigInt(b.thorchain, "lastblock.thorchain")).reduce((a, b) => (b > a ? b : a));
  }

  referenceByHash(hash: string): Promise<ReferenceMemo | null> {
    return this.getJsonOrNull(`/thorchain/memo/${encodeURIComponent(hash)}`);
  }
  referenceByRef(asset: string, reference: string): Promise<ReferenceMemo | null> {
    return this.getJsonOrNull(`/thorchain/memo/${encodeURIComponent(asset)}/${encodeURIComponent(reference)}`);
  }
  referenceCheck(asset: string, amount1e8: bigint): Promise<ReferenceMemoPreflight> {
    return this.getJson(`/thorchain/memo/check/${encodeURIComponent(asset)}/${amount1e8}`);
  }

  /** null when the account has never been funded. */
  async account(address: string): Promise<Account | null> {
    const r = await this.request(`/cosmos/auth/v1beta1/accounts/${encodeURIComponent(address)}`);
    if (r.status === 404 || (r.status >= 400 && r.status < 500 && /not found/i.test(r.text))) return null;
    if (r.status !== 200) throw new HttpStatusError(r.status, r.text, r.url);
    const body = JSON.parse(r.text) as { account?: Record<string, unknown> };
    const raw = body.account ?? {};
    const acct = (raw.base_account as Record<string, unknown> | undefined) ?? raw;
    if (acct.address !== address) throw upstream("thornode_bad_response", "account endpoint returned a different address");
    return {
      address,
      accountNumber: toBigInt(acct.account_number ?? "0", "account_number"),
      sequence: toBigInt(acct.sequence ?? "0", "sequence"),
    };
  }

  async broadcast(txBytes: Uint8Array): Promise<BroadcastResult> {
    const r = await this.request("/cosmos/tx/v1beta1/txs", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ tx_bytes: base64.encode(txBytes), mode: "BROADCAST_MODE_SYNC" }),
    });
    let body: { tx_response?: { txhash?: string; code?: number; raw_log?: string } };
    try {
      body = JSON.parse(r.text);
    } catch {
      throw new HttpStatusError(r.status, r.text, r.url);
    }
    if (r.status !== 200 || !body.tx_response || typeof body.tx_response.txhash !== "string") {
      throw new HttpStatusError(r.status, r.text, r.url);
    }
    return { txhash: body.tx_response.txhash, code: body.tx_response.code ?? 0, raw_log: body.tx_response.raw_log ?? "" };
  }
}
