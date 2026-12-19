import { describe, expect, it } from "vitest";
import { DurableObjectLimits, MemoryKV, memoryLimiter, RelayLimiter, utcDay, type DurableObjectNamespaceLike } from "../src/limits.ts";

const T0 = Date.UTC(2026, 11, 19, 12, 0, 0);
const WINDOW = 600_000;

describe("sliding-window rate limit", () => {
  it("allows 5 per 10 minutes, rejects the 6th, recovers as the window slides", async () => {
    const l = memoryLimiter();
    for (let i = 0; i < 5; i++) expect((await l.hit("1.2.3.4", 5, WINDOW, T0 + i * 1000)).allowed).toBe(true);
    const sixth = await l.hit("1.2.3.4", 5, WINDOW, T0 + 5000);
    expect(sixth.allowed).toBe(false);
    expect(sixth.retryAfterMs).toBe(WINDOW - 5000);
    expect((await l.hit("5.6.7.8", 5, WINDOW, T0 + 5000)).allowed).toBe(true); // per-IP
    // first hit (T0) leaves the window at T0 + WINDOW
    expect((await l.hit("1.2.3.4", 5, WINDOW, T0 + WINDOW - 1)).allowed).toBe(false);
    expect((await l.hit("1.2.3.4", 5, WINDOW, T0 + WINDOW + 1)).allowed).toBe(true);
    expect((await l.hit("1.2.3.4", 5, WINDOW, T0 + WINDOW + 2)).allowed).toBe(false);
  });
});

describe("daily spend ledger", () => {
  it("atomically reserves under concurrency and never exceeds the cap", async () => {
    const l = memoryLimiter();
    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => l.reserve(`r${i}`, 30_000_000n, 200_000_000n, T0)));
    expect(results.filter((r) => r.ok)).toHaveLength(6); // 6 * 0.3 = 1.8 <= 2.0 < 2.1
    expect(await l.spentOn(utcDay(T0))).toBe(180_000_000n);
  });

  it("refund gives the reservation back exactly once; commit keeps it counted", async () => {
    const l = memoryLimiter();
    expect((await l.reserve("a", 150_000_000n, 200_000_000n, T0)).ok).toBe(true);
    expect((await l.reserve("b", 100_000_000n, 200_000_000n, T0)).ok).toBe(false);
    await l.refund("a");
    await l.refund("a");
    expect(await l.spentOn(utcDay(T0))).toBe(0n);
    expect((await l.reserve("b", 100_000_000n, 200_000_000n, T0)).ok).toBe(true);
    await l.commit("b");
    await l.refund("b"); // no-op after commit
    expect(await l.spentOn(utcDay(T0))).toBe(100_000_000n);
    await expect(l.reserve("c", 0n, 200_000_000n, T0)).rejects.toThrow();
  });

  it("resets at UTC midnight", async () => {
    const l = memoryLimiter();
    expect((await l.reserve("a", 200_000_000n, 200_000_000n, T0)).ok).toBe(true);
    expect((await l.reserve("b", 1n, 200_000_000n, T0)).ok).toBe(false);
    expect((await l.reserve("c", 1n, 200_000_000n, Date.UTC(2026, 11, 20, 0, 0, 1))).ok).toBe(true);
  });
});

describe("Durable Object implementation", () => {
  class FakeStorage extends MemoryKV {
    alarm: number | null = null;
    async setAlarm(t: number) {
      this.alarm = t;
    }
    async list<T>({ prefix }: { prefix: string }) {
      return new Map([...this.map].filter(([k]) => k.startsWith(prefix)) as Array<[string, T]>);
    }
  }
  function fakeNamespace() {
    const objects = new Map<string, { obj: RelayLimiter; storage: FakeStorage }>();
    const ns: DurableObjectNamespaceLike = {
      idFromName: (name) => name,
      get: (id) => {
        const name = id as string;
        if (!objects.has(name)) {
          const storage = new FakeStorage();
          objects.set(name, { obj: new RelayLimiter({ storage }), storage });
        }
        const { obj } = objects.get(name)!;
        return { fetch: (input: string, init?: RequestInit) => obj.fetch(new Request(input, init)) };
      },
    };
    return { ns, objects };
  }

  it("rate limits and reserves through the DO fetch protocol", async () => {
    const { ns, objects } = fakeNamespace();
    const d = new DurableObjectLimits(ns);
    for (let i = 0; i < 5; i++) expect((await d.hit("9.9.9.9", 5, WINDOW, T0 + i)).allowed).toBe(true);
    expect((await d.hit("9.9.9.9", 5, WINDOW, T0 + 10)).allowed).toBe(false);
    expect(objects.get("rl:9.9.9.9")!.storage.alarm).toBe(T0 + 10 + WINDOW + 1000);
    expect((await d.reserve("x", 150_000_000n, 200_000_000n, T0)).ok).toBe(true);
    const no = await d.reserve("y", 60_000_000n, 200_000_000n, T0);
    expect(no).toEqual({ ok: false, spent: 150_000_000n, cap: 200_000_000n });
    await d.refund("x");
    expect((await d.reserve("y", 60_000_000n, 200_000_000n, T0)).ok).toBe(true);
    await d.commit("y");
    expect(objects.has("spend-ledger")).toBe(true);
  });

  it("alarm drops idle per-IP state", async () => {
    const storage = new FakeStorage();
    const obj = new RelayLimiter({ storage });
    await storage.put("rl:old", [Date.now() - 2 * 86_400_000]);
    await storage.put("rl:new", [Date.now()]);
    await obj.alarm();
    expect(storage.map.has("rl:old")).toBe(false);
    expect(storage.map.has("rl:new")).toBe(true);
  });
});
