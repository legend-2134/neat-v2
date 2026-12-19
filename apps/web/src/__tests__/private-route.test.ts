import { describe, expect, it, vi } from "vitest";
import * as wasm from "../wasm/xmr_wasm.js";
import { initWasm } from "./otc-helpers";
import { ASSETS, nativeToThor1e8, thor1e8ToNative, validateAssetAddress } from "../thor-assets";
import {
  acquireLegExecutionLock,
  activeRoutes,
  computeRecipientSplits,
  csprngHexId,
  executeDeferredLeg2,
  loadRoutes,
  MIN_LEG_XMR_PICONEROS,
  MIN_STAGGER_SPACING_SECS,
  MONERO_FEE_BUFFER_PICONEROS,
  PRIVATE_ROUTE_AFFILIATE_BPS_PER_LEG,
  PRIVATE_ROUTE_FEE_LABEL,
  PRIVATE_ROUTE_TOTAL_AFFILIATE_BPS,
  PRIVATE_ROUTE_WAITING_MESSAGE,
  REQUIRED_XMR_CONFIRMATIONS,
  routeVisualStep,
  sampleDelaySchedule,
  selectPrivateRail,
  upsertRoute,
  validatePerLegMinimums,
  validateRouteDraft,
  type LockManagerLike,
  type RouteRecord,
  type StorageLike,
} from "../private-route";
import {
  DUAL_THORNODE_MAINNET,
  verifyMemolessRegistrationZeroTrust,
  type RelayRegistrationResponse,
} from "../relay-guard";

const VALID_XMR_INBOUND =
  "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm";
const ATTACKER_XMR_INBOUND =
  "44Kbx4sJ7JDRDV5aAhLJzQCjDz2ViLRduE3ijDZu3osWKBjMGkV1XPk4pfDUMqt1Aiezvephdqm6YD19GKFD9ZcXVUTp6BW";
const USER_XMR_REFUND =
  "44Kbx4sJ7JDRDV5aAhLJzQCjDz2ViLRduE3ijDZu3osWKBjMGkV1XPk4pfDUMqt1Aiezvephdqm6YD19GKFD9ZcXVUTp6BW";
const USER_SOL_DEST = "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G";
const ATTACKER_SOL_DEST = "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM";

function makeMemStorage(): StorageLike & { dump(): string } {
  const mem = new Map<string, string>();
  return {
    getItem: (k: string) => mem.get(k) ?? null,
    setItem: (k: string, v: string) => { mem.set(k, v); },
    removeItem: (k: string) => { mem.delete(k); },
    dump: () => JSON.stringify(Object.fromEntries(mem.entries())),
  };
}

function makeDualThorFetch(overrides: {
  nodeAInbound?: string;
  nodeBInbound?: string;
  nodeAHalted?: boolean;
  nodeBHalted?: boolean;
  memoOnChain?: string;
  reference?: string;
  available?: boolean;
  expiresAt?: number;
  registrationHash?: string;
  dustThreshold?: string;
} = {}): typeof fetch {
  const ref = overrides.reference ?? "04242";
  const memo =
    overrides.memoOnChain ?? `=:SOL.SOL:${USER_SOL_DEST}/${USER_XMR_REFUND}:0/0/0:neat:20`;
  const regHash = overrides.registrationHash ?? "AABBCC112233";
  const dust = overrides.dustThreshold ?? "100000";

  return (async (input: RequestInfo | URL) => {
    const url = String(input);
    const isA = url.startsWith(DUAL_THORNODE_MAINNET[0]);
    const isB = url.startsWith(DUAL_THORNODE_MAINNET[1]);
    if (!isA && !isB) {
      return new Response(JSON.stringify({ error: "unexpected host" }), { status: 404 });
    }
    if (url.endsWith("/thorchain/inbound_addresses")) {
      const addr = isA ? (overrides.nodeAInbound ?? VALID_XMR_INBOUND) : (overrides.nodeBInbound ?? VALID_XMR_INBOUND);
      const halted = isA ? (overrides.nodeAHalted ?? false) : (overrides.nodeBHalted ?? false);
      return new Response(
        JSON.stringify([{ chain: "XMR", address: addr, halted, dust_threshold: dust }]),
        { status: 200 },
      );
    }
    if (url.includes(`/thorchain/memo/XMR.XMR/${ref}`)) {
      return new Response(
        JSON.stringify({
          asset: "XMR.XMR",
          memo,
          reference: ref,
          height: "20000000",
          registration_hash: regHash,
        }),
        { status: 200 },
      );
    }
    if (url.includes("/thorchain/memo/check/XMR.XMR/")) {
      return new Response(
        JSON.stringify({
          reference: ref,
          available: overrides.available ?? false,
          can_register: false,
          expires_at: overrides.expiresAt ?? 20001000,
          memo,
          usage_count: 0,
          max_use: 1,
        }),
        { status: 200 },
      );
    }
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
}

function makeValidRelayResp(overrides: Partial<RelayRegistrationResponse> = {}): RelayRegistrationResponse {
  // Intended = 1.0 XMR = 1_000_000_000_000 piconeros = 100_000_000 (1e8)
  // With ref "04242" (mod 100_000), encoded_1e8 = 99_904_242, exact_piconeros = 999_042_420_000
  return {
    registration_hash: "AABBCC112233",
    reference: "04242",
    amount_1e8: "99904242",
    exact_piconeros: "999042420000",
    inbound_address: VALID_XMR_INBOUND,
    ...overrides,
  };
}

function makeBaseRoute(overrides: Partial<RouteRecord> = {}): RouteRecord {
  return {
    id: "route-test-1",
    createdAtUnix: 1797700000,
    source: "SOL",
    target: "SOL",
    amountDisplay: "10.0",
    amountNative: "10000000000",
    rail: "thorchain_xmr",
    railLabel: "THORChain Native (XMR.XMR)",
    affiliate: "neat",
    affiliateBpsPerLeg: 20,
    holdMinutes: 30,
    holdUntilUnix: 1797701800,
    delayPreset: "short",
    releasePolicy: "auto",
    stagger: false,
    backupVerified: true,
    stage: "holding",
    vaultXmrAddress: USER_XMR_REFUND,
    recipients: [
      {
        legId: "route-test-1-leg-0",
        address: USER_SOL_DEST,
        percent: 100,
        amountUnits: "10000000000",
        amountXmrPiconeros: "1000000000000",
        releaseAtUnix: 1797701800,
        manual: false,
        status: "pending",
      },
    ],
    ...overrides,
  };
}

describe("thor-assets", () => {
  it("converts all 7 assets between native units and THORChain 1e8 without floats", () => {
    expect(nativeToThor1e8("SOL", 1_000_000_009n)).toBe(100_000_000n); // floors
    expect(nativeToThor1e8("USDC", 1_500_000n)).toBe(150_000_000n);
    expect(nativeToThor1e8("BTC", 50_000_000n)).toBe(50_000_000n);
    expect(nativeToThor1e8("ZEC", 25_000_000n)).toBe(25_000_000n);
    expect(nativeToThor1e8("LTC", 10_000_000n)).toBe(10_000_000n);
    expect(nativeToThor1e8("ETH", 1_000_000_000_000_000_000n)).toBe(100_000_000n);
    expect(nativeToThor1e8("XMR", 1_000_000_000_000n)).toBe(100_000_000n);
    expect(thor1e8ToNative("SOL", 100_000_000n)).toBe(1_000_000_000n);
    expect(ASSETS.USDC.thorAsset).toBe("ETH.USDC-0XA0B86991C6218B36C1D19D4A2E9EB0CE3606EB48");
  });

  it("validates destination addresses across chains", () => {
    expect(validateAssetAddress("SOL", USER_SOL_DEST)).toBeNull();
    expect(validateAssetAddress("SOL", "0x1234")).toMatch(/Invalid Solana/);
    expect(validateAssetAddress("BTC", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")).toBeNull();
    expect(validateAssetAddress("BTC", "not-btc")).toMatch(/Invalid Bitcoin/);
    expect(validateAssetAddress("ETH", "0xa4865fb7ab578168acdb99f9e047caa684edcc96")).toBeNull();
    expect(validateAssetAddress("USDC", "0xa4865fb7ab578168acdb99f9e047caa684edcc96")).toBeNull();
    expect(validateAssetAddress("ZEC", "t1X123456789ABCDEFGHJKLMNPQRSTUVWXY")).toBeNull();
    expect(validateAssetAddress("LTC", "ltc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh")).toBeNull();
    expect(validateAssetAddress("XMR", "bad-xmr")).toMatch(/Invalid Monero/);
  });
});

describe("zero-trust dual-THORNode relay guard", () => {
  it("passes when Liquify and Cosmos Directory agree on inbound, halted=false, memo, and amount bounds", async () => {
    const res = await verifyMemolessRegistrationZeroTrust({
      relay: makeValidRelayResp(),
      expectedToAsset: "SOL.SOL",
      expectedDestination: USER_SOL_DEST,
      expectedRefundAddress: USER_XMR_REFUND,
      intendedPiconeros: 1_000_000_000_000n,
      expectedAffiliate: "neat",
      expectedAffiliateBps: 20,
      fetchImpl: makeDualThorFetch(),
    });
    expect(res.inboundAddress).toBe(VALID_XMR_INBOUND);
    expect(res.exactPiconeros).toBe(999_042_420_000n);
    expect(res.amount1e8).toBe(99_904_242n);
  });

  it("hard-aborts with ZERO WASM signing calls when malicious relay swaps inbound_address", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());
    const signAndBroadcastXmr = vi.fn();

    await expect(
      executeDeferredLeg2({
        routeId: "route-test-1",
        legIndex: 0,
        storage,
        refundAddress: USER_XMR_REFUND,
        nowUnix: () => 1797702000,
        locks: null,
        getVaultConfirmations: async () => 12,
        getTxConfirmations: async () => 12,
        fetchLiveLeg2Quote: async () => ({ slippageBps: 30, expectedOut1e8: 500_000_000n }),
        registerMemoless: async () => makeValidRelayResp({ inbound_address: ATTACKER_XMR_INBOUND }),
        fetchImpl: makeDualThorFetch(),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/relay inbound_address does not match consensus/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("hard-aborts with ZERO WASM signing calls when Liquify and Cosmos Directory disagree on inbound_address", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());
    const signAndBroadcastXmr = vi.fn();

    await expect(
      executeDeferredLeg2({
        routeId: "route-test-1",
        legIndex: 0,
        storage,
        refundAddress: USER_XMR_REFUND,
        nowUnix: () => 1797702000,
        locks: null,
        getVaultConfirmations: async () => 12,
        getTxConfirmations: async () => 12,
        fetchLiveLeg2Quote: async () => ({ slippageBps: 30, expectedOut1e8: 500_000_000n }),
        registerMemoless: async () => makeValidRelayResp(),
        fetchImpl: makeDualThorFetch({ nodeBInbound: ATTACKER_XMR_INBOUND }),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/disagree on XMR inbound_address/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("hard-aborts with ZERO WASM signing calls when either THORNode reports XMR halted", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());
    const signAndBroadcastXmr = vi.fn();

    await expect(
      executeDeferredLeg2({
        routeId: "route-test-1",
        legIndex: 0,
        storage,
        refundAddress: USER_XMR_REFUND,
        nowUnix: () => 1797702000,
        locks: null,
        getVaultConfirmations: async () => 12,
        getTxConfirmations: async () => 12,
        fetchLiveLeg2Quote: async () => ({ slippageBps: 30, expectedOut1e8: 500_000_000n }),
        registerMemoless: async () => makeValidRelayResp(),
        fetchImpl: makeDualThorFetch({ nodeBHalted: true }),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/XMR chain is halted/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("hard-aborts with ZERO WASM signing calls when malicious relay registers altered sol_destination on-chain", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());
    const signAndBroadcastXmr = vi.fn();

    await expect(
      executeDeferredLeg2({
        routeId: "route-test-1",
        legIndex: 0,
        storage,
        refundAddress: USER_XMR_REFUND,
        nowUnix: () => 1797702000,
        locks: null,
        getVaultConfirmations: async () => 12,
        getTxConfirmations: async () => 12,
        fetchLiveLeg2Quote: async () => ({ slippageBps: 30, expectedOut1e8: 500_000_000n }),
        registerMemoless: async () => makeValidRelayResp(),
        fetchImpl: makeDualThorFetch({
          memoOnChain: `=:SOL.SOL:${ATTACKER_SOL_DEST}/${USER_XMR_REFUND}:0/0/0:neat:20`,
        }),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/destination\/refund does not match/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("hard-aborts with ZERO WASM signing calls when malicious relay inflates exact_piconeros above intended send amount", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());
    const signAndBroadcastXmr = vi.fn();

    await expect(
      executeDeferredLeg2({
        routeId: "route-test-1",
        legIndex: 0,
        storage,
        refundAddress: USER_XMR_REFUND,
        nowUnix: () => 1797702000,
        locks: null,
        getVaultConfirmations: async () => 12,
        getTxConfirmations: async () => 12,
        fetchLiveLeg2Quote: async () => ({ slippageBps: 30, expectedOut1e8: 500_000_000n }),
        // Inflated from 1.0 XMR to 1.00004242 XMR
        registerMemoless: async () =>
          makeValidRelayResp({
            amount_1e8: "100004242",
            exact_piconeros: "1000042420000",
          }),
        fetchImpl: makeDualThorFetch(),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/inflated exact_piconeros/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });
});

describe("private-route safety, delay & stagger engine", () => {
  it("computes exact 1-4 recipient integer splits summing to 100% with zero dust loss", () => {
    const splits = computeRecipientSplits(100n, [
      { address: "a", percent: 34 },
      { address: "b", percent: 33 },
      { address: "c", percent: 33 },
    ]);
    expect(splits).toEqual([34n, 33n, 33n]);

    const odd = computeRecipientSplits(101n, [
      { address: "a", percent: 33 },
      { address: "b", percent: 33 },
      { address: "c", percent: 34 },
    ]);
    expect(odd.reduce((a, b) => a + b, 0n)).toBe(101n);
    expect(() => computeRecipientSplits(100n, [{ address: "a", percent: 99 }])).toThrow(/100%/);
  });

  it("enforces strictly XMR-only rail priority (never transparent fallbacks) and 20 bps/leg pricing", () => {
    expect(PRIVATE_ROUTE_AFFILIATE_BPS_PER_LEG).toBe(20);
    expect(PRIVATE_ROUTE_TOTAL_AFFILIATE_BPS).toBe(40);
    expect(PRIVATE_ROUTE_FEE_LABEL).toBe("20 bps/leg (0.40% total)");

    const p1 = selectPrivateRail({ xmrPoolStatus: "LIVE", haltXmrChain: 0, liveOtcOfferCount: 0 });
    expect(p1.rail).toBe("thorchain_xmr");
    expect(p1.label).not.toMatch(/zec/i);

    const p2 = selectPrivateRail({ xmrPoolStatus: "PENDING_LAUNCH", haltXmrChain: 1, liveOtcOfferCount: 2 });
    expect(p2.rail).toBe("otc_ptlc");

    const p3 = selectPrivateRail({ xmrPoolStatus: "PENDING_LAUNCH", haltXmrChain: 1, liveOtcOfferCount: 0 });
    expect(p3.rail).toBe("unavailable");
    expect(p3.note).toBe(PRIVATE_ROUTE_WAITING_MESSAGE);
    expect(p3.note).not.toMatch(/zec/i);
  });

  it("rejects any split leg below 0.05 XMR + Monero fee buffer + THORChain outbound dust", () => {
    // 0.12 XMR split 70% / 30% -> 0.084 XMR (ok) and 0.036 XMR (below 0.05 XMR!)
    const bad = validatePerLegMinimums(120_000_000_000n, [
      { address: USER_SOL_DEST, percent: 70 },
      { address: ATTACKER_SOL_DEST, percent: 30 },
    ]);
    expect(bad.ok).toBe(false);
    expect(bad.below).toEqual([false, true]);
    expect(bad.error).toMatch(/Recipient 2 below minimum/);

    // Exactly 0.05 XMR fails because fee buffer + outbound dust also have to fit!
    const exactDust = validatePerLegMinimums(MIN_LEG_XMR_PICONEROS, [{ address: USER_SOL_DEST, percent: 100 }]);
    expect(exactDust.ok).toBe(false);
    expect(exactDust.below).toEqual([true]);

    // 0.12 XMR split 50% / 50% -> 0.06 XMR each > 0.0511 XMR required -> passes!
    const good = validatePerLegMinimums(
      120_000_000_000n,
      [
        { address: USER_SOL_DEST, percent: 50 },
        { address: ATTACKER_SOL_DEST, percent: 50 },
      ],
      { feeBufferPiconeros: MONERO_FEE_BUFFER_PICONEROS, outboundDustPiconeros: 500_000_000n },
    );
    expect(good.ok).toBe(true);
    expect(good.below).toEqual([false, false]);
    expect(good.error).toBeNull();
  });

  it("verifies 25-word Monero Electrum seed backup inside WASM (2 distinct words, rejects wrong/duplicate)", async () => {
    await initWasm();
    const v = wasm.Vault.create("483920", new Uint8Array());
    const words = v.exportMnemonic().split(" ");
    expect(words).toHaveLength(25);
    expect(v.verifySeedWords(Uint32Array.from([3, 19]), [words[2], words[18]])).toBe(true);
    expect(v.verifySeedWords(Uint32Array.from([3, 19]), [words[2].toUpperCase(), ` ${words[18]} `])).toBe(true);
    expect(v.verifySeedWords(Uint32Array.from([3, 19]), [words[2], "wrongword"])).toBe(false);
    expect(v.verifySeedWords(Uint32Array.from([3, 3]), [words[2], words[2]])).toBe(false);
    expect(v.verifySeedWords(Uint32Array.from([0, 2]), [words[0], words[1]])).toBe(false);
    v.free();
  });

  it("enforces seed-backup gate before allowing deferred Leg 2 execution", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute({ backupVerified: false }));
    const fetchLiveLeg2Quote = vi.fn();
    const registerMemoless = vi.fn();
    const signAndBroadcastXmr = vi.fn();

    const outcome = await executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797705000,
      locks: null,
      getVaultConfirmations: async () => 20,
      getTxConfirmations: async () => 20,
      fetchLiveLeg2Quote,
      registerMemoless,
      signAndBroadcastXmr,
    });
    expect(outcome).toEqual({ status: "blocked_unverified_backup" });
    expect(fetchLiveLeg2Quote).not.toHaveBeenCalled();
    expect(registerMemoless).not.toHaveBeenCalled();
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("samples strictly ascending CSPRNG staggered schedules with >= 1500s spacing and manual park nulls", () => {
    const base = 1797700000;
    // Extreme CSPRNG outputs (all max, then all zero) must still obey >= 1500s spacing!
    let calls = 0;
    const biasedHigh = (arr: Uint32Array<ArrayBuffer>) => {
      arr[0] = calls++ % 2 === 0 ? 0x7fff_ffff : 0;
      return arr;
    };
    const sched = sampleDelaySchedule(
      {
        preset: "medium",
        stagger: true,
        windows: [
          { earliest: 120, latest: 295 },
          { earliest: 320, latest: 495 },
          { earliest: 520, latest: 720 },
        ],
      },
      base,
      biasedHigh,
    );
    expect(sched.manual).toBe(false);
    expect(sched.releaseAtUnix).toHaveLength(3);
    for (let i = 1; i < sched.releaseAtUnix.length; i++) {
      expect(sched.releaseAtUnix[i]! - sched.releaseAtUnix[i - 1]!).toBeGreaterThanOrEqual(MIN_STAGGER_SPACING_SECS);
    }

    // Even with overlapping tight windows when stagger=true, floor >= 1500s is strictly enforced.
    const tight = sampleDelaySchedule(
      {
        preset: "custom",
        stagger: true,
        windows: [
          { earliest: 30, latest: 60 },
          { earliest: 30, latest: 60 },
          { earliest: 30, latest: 60 },
        ],
      },
      base,
      biasedHigh,
    );
    expect(tight.releaseAtUnix[1]! - tight.releaseAtUnix[0]!).toBeGreaterThanOrEqual(1500);
    expect(tight.releaseAtUnix[2]! - tight.releaseAtUnix[1]!).toBeGreaterThanOrEqual(1500);

    // Manual park returns null timestamps and manual: true
    const park = sampleDelaySchedule({ preset: "park", stagger: false, windows: [{ earliest: 0, latest: 0 }] }, base);
    expect(park).toEqual({ manual: true, releaseAtUnix: [null] });

    // CSPRNG hex ID helper produces valid non-empty hex without Math.random
    expect(csprngHexId(8)).toMatch(/^[0-9a-f]{16}$/);
  });

  it("makes ZERO quote, relay, or WASM calls before releaseAtUnix and >= 10 XMR confirmations (incl. prior change)", async () => {
    const storage = makeMemStorage();
    const multiRoute = makeBaseRoute({
      stagger: true,
      recipients: [
        {
          legId: "r-leg-0",
          address: USER_SOL_DEST,
          percent: 50,
          amountUnits: "5000000000",
          amountXmrPiconeros: "1000000000000",
          releaseAtUnix: 1797701800,
          manual: false,
          status: "pending",
        },
        {
          legId: "r-leg-1",
          address: ATTACKER_SOL_DEST,
          percent: 50,
          amountUnits: "5000000000",
          amountXmrPiconeros: "1000000000000",
          releaseAtUnix: 1797703300,
          manual: false,
          status: "pending",
        },
      ],
    });
    upsertRoute(storage, multiRoute);

    const fetchLiveLeg2Quote = vi.fn(async () => ({ slippageBps: 25, expectedOut1e8: 500_000_000n }));
    const registerMemoless = vi.fn(async () => makeValidRelayResp());
    const signAndBroadcastXmr = vi.fn(async () => ({ tx_hash: "a".repeat(64) }));

    // 1. Before timer expires -> ZERO quote/relay/WASM calls
    const early = await executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797701799,
      locks: null,
      getVaultConfirmations: async () => 20,
      getTxConfirmations: async () => 20,
      fetchLiveLeg2Quote,
      registerMemoless,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });
    expect(early.status).toBe("waiting_timer");
    expect(fetchLiveLeg2Quote).not.toHaveBeenCalled();
    expect(registerMemoless).not.toHaveBeenCalled();
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();

    // 2. Timer elapsed, but only 9 vault confirmations -> ZERO quote/relay/WASM calls
    const unconfirmed = await executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797701800,
      locks: null,
      getVaultConfirmations: async () => REQUIRED_XMR_CONFIRMATIONS - 1,
      getTxConfirmations: async () => 0,
      fetchLiveLeg2Quote,
      registerMemoless,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });
    expect(unconfirmed).toEqual({ status: "waiting_confirmations", confirmations: 9 });
    expect(fetchLiveLeg2Quote).not.toHaveBeenCalled();
    expect(registerMemoless).not.toHaveBeenCalled();
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();

    // 3. Leg 0 reaches 10 confs + timer -> broadcasts cleanly
    const leg0 = await executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797701800,
      locks: null,
      getVaultConfirmations: async () => 10,
      getTxConfirmations: async () => 0,
      fetchLiveLeg2Quote,
      registerMemoless,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });
    expect(leg0.status).toBe("broadcast");
    expect(signAndBroadcastXmr).toHaveBeenCalledTimes(1);

    // 4. Leg 1 timer elapsed & vault has 20 confs, BUT Leg 0's change output only has 9 confs -> ZERO calls!
    const leg1WaitChange = await executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 1,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797703400,
      locks: null,
      getVaultConfirmations: async () => 20,
      getTxConfirmations: async () => 9,
      fetchLiveLeg2Quote,
      registerMemoless,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });
    expect(leg1WaitChange).toEqual({
      status: "waiting_confirmations",
      confirmations: 20,
      priorChangeConfirmations: 9,
    });
    expect(signAndBroadcastXmr).toHaveBeenCalledTimes(1);

    // 5. Confirm-by-default policy NEVER auto-fires without manualOverride
    upsertRoute(storage, makeBaseRoute({ id: "route-confirm", releasePolicy: "confirm" }));
    const confirmOnly = await executeDeferredLeg2({
      routeId: "route-confirm",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797705000,
      locks: null,
      getVaultConfirmations: async () => 20,
      getTxConfirmations: async () => 20,
      fetchLiveLeg2Quote,
      registerMemoless,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });
    expect(confirmOnly).toEqual({ status: "awaiting_confirm" });
    expect(signAndBroadcastXmr).toHaveBeenCalledTimes(1);
  });

  it("cross-tab lock (Web Locks + storage lease fallback) prevents double-firing the same leg", async () => {
    // 1. Web Locks API race test
    const held = new Set<string>();
    const mockLocks: LockManagerLike = {
      async request(name, opts, cb) {
        if (opts.ifAvailable && held.has(name)) return cb(null);
        held.add(name);
        try {
          return await cb({ name });
        } finally {
          held.delete(name);
        }
      },
    };
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());

    let releaseSign!: () => void;
    const signGate = new Promise<void>((r) => { releaseSign = r; });
    const signAndBroadcastXmr = vi.fn(async () => {
      await signGate;
      return { tx_hash: "b".repeat(64) };
    });

    const p1 = executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797702000,
      locks: mockLocks,
      getVaultConfirmations: async () => 12,
      getTxConfirmations: async () => 12,
      fetchLiveLeg2Quote: async () => ({ slippageBps: 20, expectedOut1e8: 500_000_000n }),
      registerMemoless: async () => makeValidRelayResp(),
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });

    // Wait a tick so p1 enters the lock, then race p2 from another tab
    await new Promise((r) => setTimeout(r, 10));
    const p2 = executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797702000,
      locks: mockLocks,
      getVaultConfirmations: async () => 12,
      getTxConfirmations: async () => 12,
      fetchLiveLeg2Quote: async () => ({ slippageBps: 20, expectedOut1e8: 500_000_000n }),
      registerMemoless: async () => makeValidRelayResp(),
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });

    const r2 = await p2;
    expect(r2).toEqual({ status: "locked_by_other_tab" });
    releaseSign();
    const r1 = await p1;
    expect(r1.status).toBe("broadcast");
    expect(signAndBroadcastXmr).toHaveBeenCalledTimes(1);

    // 2. Storage lease fallback when navigator.locks is unavailable
    const leaseStorage = makeMemStorage();
    leaseStorage.setItem(
      "neat-leg2-lease:leg-busy",
      JSON.stringify({ owner: "other-tab", expiresAt: Date.now() + 60_000 }),
    );
    const fallback = await acquireLegExecutionLock(
      "leg-busy",
      async () => "should-not-run",
      { locks: null, storage: leaseStorage },
    );
    expect(fallback).toEqual({ acquired: false });
  });

  it("halts auto-release and marks Paused: Review Quote when live slippage or rate deviation exceeds ceiling", async () => {
    const storage = makeMemStorage();
    upsertRoute(
      storage,
      makeBaseRoute({
        recipients: [
          {
            legId: "route-test-1-leg-0",
            address: USER_SOL_DEST,
            percent: 100,
            amountUnits: "10000000000",
            amountXmrPiconeros: "1000000000000",
            releaseAtUnix: 1797701800,
            referenceExpectedOut1e8: "1000000000",
            manual: false,
            status: "pending",
          },
        ],
      }),
    );

    const registerMemoless = vi.fn();
    const signAndBroadcastXmr = vi.fn();

    const paused = await executeDeferredLeg2({
      routeId: "route-test-1",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797702000,
      locks: null,
      maxAutoSlippageBps: 150,
      getVaultConfirmations: async () => 15,
      getTxConfirmations: async () => 15,
      fetchLiveLeg2Quote: async () => ({ slippageBps: 275, expectedOut1e8: 950_000_000n }),
      registerMemoless,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr,
    });

    expect(paused.status).toBe("paused_review_quote");
    expect(registerMemoless).not.toHaveBeenCalled();
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();

    const persisted = loadRoutes(storage)[0];
    expect(persisted.recipients[0].paused).toBe(true);
    expect(persisted.recipients[0].status).toBe("paused");
    expect(persisted.recipients[0].note).toMatch(/Paused: Review Quote/);
  });

  it("persists and recovers delayed routes across tab close/reload with ZERO secrets in storage", () => {
    const storage = makeMemStorage();
    const rec = makeBaseRoute({
      releasePolicy: "confirm",
      delayPreset: "long",
      stagger: true,
      recipients: [
        {
          legId: "route-test-1-leg-0",
          address: USER_SOL_DEST,
          percent: 50,
          amountUnits: "5000000000",
          amountXmrPiconeros: "500000000000",
          releaseAtUnix: 1797743200,
          manual: false,
          status: "pending",
        },
        {
          legId: "route-test-1-leg-1",
          address: ATTACKER_SOL_DEST,
          percent: 50,
          amountUnits: "5000000000",
          amountXmrPiconeros: "500000000000",
          releaseAtUnix: 1797750000,
          manual: false,
          status: "pending",
        },
      ],
    });
    upsertRoute(storage, rec);
    // Simulate reload: read fresh from storage
    const loaded = loadRoutes(storage);
    expect(loaded).toHaveLength(1);
    expect(activeRoutes(loaded)).toHaveLength(1);
    expect(routeVisualStep(loaded[0].stage)).toBe(2);
    expect(loaded[0].recipients[0].releaseAtUnix).toBe(1797743200);
    expect(loaded[0].recipients[1].releaseAtUnix).toBe(1797750000);
    expect(loaded[0].releasePolicy).toBe("confirm");

    // Verify ZERO sensitive fields (PIN, spend keys, mnemonic) exist in storage dump
    const dump = storage.dump().toLowerCase();
    expect(dump).not.toContain("pin");
    expect(dump).not.toContain("mnemonic");
    expect(dump).not.toContain("spend");

    // Validate draft error propagation
    expect(
      validateRouteDraft({
        source: "SOL",
        target: "BTC",
        amount: "1.5",
        delay: "Instant",
        holdMinutes: 0,
        recipients: [{ address: "not-btc", percent: 100 }],
      }),
    ).toMatch(/Recipient 1: Invalid Bitcoin/);
  });
});
