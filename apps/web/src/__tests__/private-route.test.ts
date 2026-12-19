import { describe, expect, it } from "vitest";
import { ASSETS, nativeToThor1e8, thor1e8ToNative, validateAssetAddress } from "../thor-assets";
import {
  activeRoutes,
  computeRecipientSplits,
  loadRoutes,
  PRIVATE_ROUTE_AFFILIATE_BPS_PER_LEG,
  PRIVATE_ROUTE_FEE_LABEL,
  PRIVATE_ROUTE_TOTAL_AFFILIATE_BPS,
  PRIVATE_ROUTE_WAITING_MESSAGE,
  routeVisualStep,
  selectPrivateRail,
  upsertRoute,
  validateRouteDraft,
  type RouteRecord,
} from "../private-route";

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
    expect(validateAssetAddress("SOL", "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G")).toBeNull();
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

describe("private-route", () => {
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
    expect(() =>
      computeRecipientSplits(100n, [
        { address: "a", percent: 20 },
        { address: "b", percent: 20 },
        { address: "c", percent: 20 },
        { address: "d", percent: 20 },
        { address: "e", percent: 20 },
      ]),
    ).toThrow(/1–4/);
  });

  it("validates route drafts and selects live rails honestly", () => {
    expect(
      validateRouteDraft({
        source: "SOL",
        target: "SOL",
        amount: "1.5",
        delay: "15m",
        holdMinutes: 15,
        recipients: [
          { address: "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G", percent: 50 },
          { address: "9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM", percent: 50 },
        ],
      }),
    ).toBeNull();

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

  it("enforces strictly XMR-only rail priority (never transparent fallbacks) and 20 bps/leg pricing", () => {
    expect(PRIVATE_ROUTE_AFFILIATE_BPS_PER_LEG).toBe(20);
    expect(PRIVATE_ROUTE_TOTAL_AFFILIATE_BPS).toBe(40);
    expect(PRIVATE_ROUTE_FEE_LABEL).toBe("20 bps/leg (0.40% total)");

    // Priority 1: THORChain Native XMR.XMR when HALTXMRCHAIN == 0 and pool is LIVE
    const p1 = selectPrivateRail({ xmrPoolStatus: "LIVE", haltXmrChain: 0, liveOtcOfferCount: 0 });
    expect(p1.rail).toBe("thorchain_xmr");
    expect(p1.availableNow).toBe(true);
    expect(p1.label).not.toMatch(/zec/i);

    // Priority 2: P2P OTC (xmr-ptlc) while HALTXMRCHAIN == 1 and live signed offers exist
    const p2 = selectPrivateRail({ xmrPoolStatus: "PENDING_LAUNCH", haltXmrChain: 1, liveOtcOfferCount: 2 });
    expect(p2.rail).toBe("otc_ptlc");
    expect(p2.availableNow).toBe(true);
    expect(p2.label).not.toMatch(/zec/i);

    // Priority 3: Honest waiting state when HALTXMRCHAIN == 1 and 0 live OTC makers (never ZEC!)
    const p3 = selectPrivateRail({ xmrPoolStatus: "PENDING_LAUNCH", haltXmrChain: 1, liveOtcOfferCount: 0 });
    expect(p3.rail).toBe("unavailable");
    expect(p3.availableNow).toBe(false);
    expect(p3.note).toBe(PRIVATE_ROUTE_WAITING_MESSAGE);
    expect(p3.note).not.toMatch(/zec/i);
    expect(p3.label).not.toMatch(/zec/i);
  });

  it("persists and resumes mid-route checkpoints across reloads without secrets", () => {
    const mem = new Map<string, string>();
    const storage = {
      getItem: (k: string) => mem.get(k) ?? null,
      setItem: (k: string, v: string) => { mem.set(k, v); },
    };
    const rec: RouteRecord = {
      id: "route-1",
      createdAtUnix: 1797700000,
      source: "SOL",
      target: "SOL",
      amountDisplay: "1.0",
      amountNative: "1000000000",
      rail: "thorchain_xmr",
      railLabel: "THORChain Native (XMR.XMR)",
      affiliate: "neat",
      affiliateBpsPerLeg: 20,
      holdMinutes: 15,
      holdUntilUnix: 1797700900,
      stage: "holding",
      recipients: [{ address: "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G", percent: 100, amountUnits: "1000000000", status: "pending" }],
    };
    upsertRoute(storage, rec);
    const loaded = loadRoutes(storage);
    expect(loaded).toHaveLength(1);
    expect(activeRoutes(loaded)).toHaveLength(1);
    expect(routeVisualStep(loaded[0].stage)).toBe(2);

    upsertRoute(storage, { ...rec, stage: "settled" });
    expect(activeRoutes(loadRoutes(storage))).toHaveLength(0);
    expect(routeVisualStep("settled")).toBe(0);
  });
});
