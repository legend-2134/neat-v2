// Per-IP sliding-window rate limiting and the daily RUNE spend cap.
//
// Both sit behind small interfaces with two implementations sharing one core:
//   * in-memory (tests / `wrangler dev` without DO), and
//   * a Durable Object (`RelayLimiter`) for production. A DO instance processes one event at a
//     time and its storage ops do not open the input gate, so read-modify-write sequences in
//     the core are atomic; an explicit promise-chain lock is added anyway so the same core is
//     safe over the in-memory store.

export interface RateResult {
  allowed: boolean;
  remaining: number;
  retryAfterMs: number;
}

export interface RateLimiter {
  hit(key: string, limit: number, windowMs: number, nowMs: number): Promise<RateResult>;
}

export interface ReserveResult {
  ok: boolean;
  /** Total reserved/spent for the UTC day after this call (unchanged when !ok). */
  spent: bigint;
  cap: bigint;
}

export interface SpendLedger {
  /** Atomically: if spent(day) + amount <= cap then spent += amount and remember `id`. */
  reserve(id: string, amount: bigint, cap: bigint, nowMs: number): Promise<ReserveResult>;
  /** Give a reservation back (broadcast failed). Idempotent; unknown ids are ignored. */
  refund(id: string): Promise<void>;
  /** The RUNE was spent: keep it counted, drop the reservation record. */
  commit(id: string): Promise<void>;
}

/** Minimal async KV the core needs (subset of DurableObjectStorage). */
export interface KV {
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
}

export const utcDay = (nowMs: number): string => new Date(nowMs).toISOString().slice(0, 10);

class Lock {
  private tail: Promise<unknown> = Promise.resolve();
  run<T>(f: () => Promise<T>): Promise<T> {
    const p = this.tail.then(f, f);
    this.tail = p.catch(() => undefined);
    return p;
  }
}

export class LimiterCore implements RateLimiter, SpendLedger {
  private lock = new Lock();
  constructor(private readonly kv: KV) {}

  hit(key: string, limit: number, windowMs: number, nowMs: number): Promise<RateResult> {
    return this.lock.run(async () => {
      const k = `rl:${key}`;
      const hits = ((await this.kv.get<number[]>(k)) ?? []).filter((t) => t > nowMs - windowMs);
      if (hits.length >= limit) {
        await this.kv.put(k, hits);
        const oldest = hits[0] ?? nowMs;
        return { allowed: false, remaining: 0, retryAfterMs: Math.max(1, oldest + windowMs - nowMs) };
      }
      hits.push(nowMs);
      await this.kv.put(k, hits);
      return { allowed: true, remaining: limit - hits.length, retryAfterMs: 0 };
    });
  }

  reserve(id: string, amount: bigint, cap: bigint, nowMs: number): Promise<ReserveResult> {
    return this.lock.run(async () => {
      if (amount <= 0n) throw new Error("reservation amount must be positive");
      const day = utcDay(nowMs);
      const dk = `spend:${day}`;
      const spent = BigInt((await this.kv.get<string>(dk)) ?? "0");
      if ((await this.kv.get(`res:${id}`)) !== undefined) throw new Error("duplicate reservation id");
      if (spent + amount > cap) return { ok: false, spent, cap };
      await this.kv.put(dk, (spent + amount).toString());
      await this.kv.put(`res:${id}`, { day, amount: amount.toString() });
      return { ok: true, spent: spent + amount, cap };
    });
  }

  refund(id: string): Promise<void> {
    return this.lock.run(async () => {
      const r = await this.kv.get<{ day: string; amount: string }>(`res:${id}`);
      if (!r) return;
      const dk = `spend:${r.day}`;
      const spent = BigInt((await this.kv.get<string>(dk)) ?? "0");
      const next = spent - BigInt(r.amount);
      await this.kv.put(dk, (next < 0n ? 0n : next).toString());
      await this.kv.delete(`res:${id}`);
    });
  }

  commit(id: string): Promise<void> {
    return this.lock.run(async () => {
      await this.kv.delete(`res:${id}`);
    });
  }

  /** Test/ops helper. */
  async spentOn(day: string): Promise<bigint> {
    return BigInt((await this.kv.get<string>(`spend:${day}`)) ?? "0");
  }
}

export class MemoryKV implements KV {
  readonly map = new Map<string, unknown>();
  async get<T>(key: string): Promise<T | undefined> {
    const v = this.map.get(key);
    return v === undefined ? undefined : (structuredClone(v) as T);
  }
  async put<T>(key: string, value: T): Promise<void> {
    this.map.set(key, structuredClone(value));
  }
  async delete(key: string): Promise<boolean> {
    return this.map.delete(key);
  }
}

export const memoryLimiter = (): LimiterCore => new LimiterCore(new MemoryKV());

// ---------------------------------------------------------------------------------------
// Durable Object
// ---------------------------------------------------------------------------------------

/** Structural subset of the Workers runtime types we use (avoids a global types dependency). */
export interface DurableObjectStorageLike extends KV {
  setAlarm?(scheduledTime: number): Promise<void>;
  list?<T>(options: { prefix: string }): Promise<Map<string, T>>;
}
export interface DurableObjectStateLike {
  storage: DurableObjectStorageLike;
}
export interface DurableObjectStubLike {
  fetch(input: string, init?: RequestInit): Promise<Response>;
}
export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

type DoRequest =
  | { op: "hit"; key: string; limit: number; windowMs: number; nowMs: number }
  | { op: "reserve"; id: string; amount: string; cap: string; nowMs: number }
  | { op: "refund"; id: string }
  | { op: "commit"; id: string };

/** The Durable Object class bound as LIMITER in wrangler.toml. */
export class RelayLimiter {
  private core: LimiterCore;
  constructor(private readonly state: DurableObjectStateLike, _env?: unknown) {
    this.core = new LimiterCore(state.storage);
  }

  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST") return new Response("method not allowed", { status: 405 });
    let req: DoRequest;
    try {
      req = (await request.json()) as DoRequest;
    } catch {
      return new Response("bad request", { status: 400 });
    }
    try {
      switch (req.op) {
        case "hit": {
          const r = await this.core.hit(req.key, req.limit, req.windowMs, req.nowMs);
          // Clear idle per-IP state once its window has fully elapsed.
          await this.state.storage.setAlarm?.(req.nowMs + req.windowMs + 1_000);
          return Response.json(r);
        }
        case "reserve": {
          const r = await this.core.reserve(req.id, BigInt(req.amount), BigInt(req.cap), req.nowMs);
          return Response.json({ ok: r.ok, spent: r.spent.toString(), cap: r.cap.toString() });
        }
        case "refund":
          await this.core.refund(req.id);
          return Response.json({ ok: true });
        case "commit":
          await this.core.commit(req.id);
          return Response.json({ ok: true });
        default:
          return new Response("unknown op", { status: 400 });
      }
    } catch (e) {
      return new Response((e as Error).message, { status: 500 });
    }
  }

  async alarm(): Promise<void> {
    const all = (await this.state.storage.list?.<number[]>({ prefix: "rl:" })) ?? new Map<string, number[]>();
    const now = Date.now();
    for (const [k, hits] of all) {
      // windows are <= 24h by config; anything older than that is dead
      if (!Array.isArray(hits) || hits.every((t) => t < now - 86_400_000)) await this.state.storage.delete(k);
    }
  }
}

async function doCall<T>(stub: DurableObjectStubLike, body: DoRequest): Promise<T> {
  const res = await stub.fetch("https://limiter.internal/", { method: "POST", body: JSON.stringify(body) });
  if (!res.ok) throw new Error(`limiter DO error ${res.status}`);
  return (await res.json()) as T;
}

/** Per-IP rate limits shard one DO per key; the spend ledger is one global DO. */
export class DurableObjectLimits implements RateLimiter, SpendLedger {
  constructor(private readonly ns: DurableObjectNamespaceLike) {}
  private ledger(): DurableObjectStubLike {
    return this.ns.get(this.ns.idFromName("spend-ledger"));
  }
  hit(key: string, limit: number, windowMs: number, nowMs: number): Promise<RateResult> {
    return doCall(this.ns.get(this.ns.idFromName(`rl:${key}`)), { op: "hit", key, limit, windowMs, nowMs });
  }
  async reserve(id: string, amount: bigint, cap: bigint, nowMs: number): Promise<ReserveResult> {
    const r = await doCall<{ ok: boolean; spent: string; cap: string }>(this.ledger(), { op: "reserve", id, amount: amount.toString(), cap: cap.toString(), nowMs });
    return { ok: r.ok, spent: BigInt(r.spent), cap: BigInt(r.cap) };
  }
  async refund(id: string): Promise<void> {
    await doCall(this.ledger(), { op: "refund", id });
  }
  async commit(id: string): Promise<void> {
    await doCall(this.ledger(), { op: "commit", id });
  }
}
