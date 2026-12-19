import { describe, expect, it, vi } from "vitest";
import * as wasm from "../wasm/xmr_wasm.js";
import { initWasm } from "./otc-helpers";
import { ASSETS, nativeToThor1e8, thor1e8ToNative, validateAssetAddress } from "../thor-assets";
import {
  acquireLegExecutionLock,
  activeRoutes,
  applyRoundSolDenomination,
  CHURN_TX_FEE_BUFFER_PICONEROS,
  computeRecipientSplits,
  computeResidualHold,
  computeUnevenSplitBps,
  csprngHexId,
  executeDeferredLeg2,
  executeLocalChurn,
  loadRoutes,
  MIN_LEG_XMR_PICONEROS,
  MIN_STAGGER_SPACING_SECS,
  MONERO_FEE_BUFFER_PICONEROS,
  PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS,
  PRIVATE_ROUTE_EXIT_AFFILIATE_BPS,
  PRIVATE_ROUTE_FEE_LABEL,
  PRIVATE_ROUTE_WAITING_MESSAGE,
  REQUIRED_XMR_CONFIRMATIONS,
  routeVisualStep,
  sampleDelaySchedule,
  sampleRandomHoldPercent,
  selectPrivateRail,
  STREAMING_SWAP_INTERVAL,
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
import { resolveAsymmetricExitPlan } from "../exit-rail";
import type { OfferView } from "../otc";
import { sendChurnXmr, type MoneroIo, type SignerPort } from "../xmr-send";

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
  // Default on-chain memo for Leg 2 untagged streaming exit (0/1/0, NO affiliate, NO bps)
  const memo =
    overrides.memoOnChain ?? `=:SOL.SOL:${USER_SOL_DEST}/${USER_XMR_REFUND}:0/1/0`;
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
    affiliateBpsEntry: 30,
    affiliateBpsExit: 0,
    affiliateBpsPerLeg: 30,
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
        exitRail: "thor",
        exitRailKind: "thorchain-untagged",
        releaseAtUnix: 1797701800,
        manual: false,
        status: "pending",
      },
    ],
    ...overrides,
  };
}

function makeSolverOffer(overrides: Partial<OfferView> = {}): OfferView {
  return {
    offer_id: "offer-maker-a",
    maker_sol_pubkey: "MakerA1111111111111111111111111111111111111",
    side: "XMR_TO_SOL",
    min_sol_lamports: 100_000_000, // 0.1 SOL
    max_sol_lamports: 50_000_000_000, // 50 SOL
    rate_piconeros_per_sol: 500_000_000_000, // 0.5 XMR per SOL
    required_xmr_confs: 10,
    t1_window_slots: 2000,
    t2_window_slots: 20000,
    expires_at_unix: 1798000000,
    created_at_unix: 1797700000,
    signature: "sig",
    ...overrides,
  };
}

describe("thor-assets", () => {
  it("converts all 7 assets between native units and THORChain 1e8 without floats", () => {
    expect(nativeToThor1e8("SOL", 1_000_000_009n)).toBe(100_000_000n);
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

describe("zero-trust dual-THORNode relay guard (untagged & streaming)", () => {
  it("passes untagged streaming exit when Liquify and Cosmos Directory agree on inbound, halted=false, 0/1/0 memo with NO affiliate tag, and bounds", async () => {
    const res = await verifyMemolessRegistrationZeroTrust({
      relay: makeValidRelayResp(),
      expectedToAsset: "SOL.SOL",
      expectedDestination: USER_SOL_DEST,
      expectedRefundAddress: USER_XMR_REFUND,
      intendedPiconeros: 1_000_000_000_000n,
      requireUntagged: true,
      expectedStreamingInterval: STREAMING_SWAP_INTERVAL,
      fetchImpl: makeDualThorFetch(),
    });
    expect(res.inboundAddress).toBe(VALID_XMR_INBOUND);
    expect(res.exactPiconeros).toBe(999_042_420_000n);
    expect(res.amount1e8).toBe(99_904_242n);
  });

  it("hard-aborts with ZERO WASM signing calls if a malicious relay injects :neat:30 onto an untagged Leg 2 exit", async () => {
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
          memoOnChain: `=:SOL.SOL:${USER_SOL_DEST}/${USER_XMR_REFUND}:0/1/0:neat:30`,
        }),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/untagged exit must contain NO affiliate or bps tag/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("hard-aborts with ZERO WASM signing calls if a malicious relay strips streaming swap interval", async () => {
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
          memoOnChain: `=:SOL.SOL:${USER_SOL_DEST}/${USER_XMR_REFUND}:0/0/0`,
        }),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/streaming interval mismatch/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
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
          memoOnChain: `=:SOL.SOL:${ATTACKER_SOL_DEST}/${USER_XMR_REFUND}:0/1/0`,
        }),
        signAndBroadcastXmr,
      }),
    ).rejects.toThrow(/destination\/refund does not match/i);
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();
  });

  it("hard-aborts with ZERO WASM signing calls when malicious relay inflates exact_piconeros", async () => {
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

describe("amount-breaking engine, 1-hop churn & asymmetric ExitRail", () => {
  it("computes residual hold, CSPRNG uneven split jitter, round SOL denominations, and per-leg minimums with hold + churn fee", () => {
    // Residual hold
    const hold10 = computeResidualHold(1_000_000_000_000n, 10);
    expect(hold10).toEqual({ exitableXmr: 900_000_000_000n, residualXmr: 100_000_000_000n });
    const rnd = sampleRandomHoldPercent();
    expect(rnd).toBeGreaterThanOrEqual(5);
    expect(rnd).toBeLessThanOrEqual(15);

    // CSPRNG uneven split jitter breaks round 50/50 while summing to 10,000 bps
    const jittered = computeUnevenSplitBps([50, 50]);
    expect(jittered.reduce((a, b) => a + b, 0)).toBe(10_000);
    expect(jittered[0]).not.toBe(5000);
    expect(jittered[0]).toBeGreaterThanOrEqual(100);
    expect(jittered[1]).toBeGreaterThanOrEqual(100);

    // Round SOL denominations floor to 5 SOL chunks and retain exact leftover XMR in vault
    // Rate: 2 SOL per 1 XMR -> 2_000_000_000 lamports per 1_000_000_000_000 piconeros
    const rounded = applyRoundSolDenomination(
      [3_200_000_000_000n, 6_400_000_000_000n], // 6.4 SOL & 12.8 SOL est.
      2_000_000_000n,
      1_000_000_000_000n,
      5,
    );
    expect(rounded.roundedLegLamports).toEqual([5_000_000_000n, 10_000_000_000n]);
    expect(rounded.roundedLegXmr).toEqual([2_500_000_000_000n, 5_000_000_000_000n]);
    expect(rounded.leftoverXmrPiconeros).toBe(2_100_000_000_000n);

    // Per-leg minimums account for residual hold + optional 1-hop churn fee!
    // 0.11 XMR with 0% hold and no churn -> 0.055 XMR/leg > 0.0511 XMR -> OK
    const withoutHold = validatePerLegMinimums(110_000_000_000n, [
      { address: USER_SOL_DEST, percent: 50 },
      { address: ATTACKER_SOL_DEST, percent: 50 },
    ]);
    expect(withoutHold.ok).toBe(true);
    expect(withoutHold.churnFeePiconeros).toBe(0n);

    // Same 0.11 XMR with 10% hold + 1-hop churn -> (0.099 - 0.0001)/2 = 0.04945 XMR/leg < 0.0511 XMR -> REJECTED!
    const withHoldAndChurn = validatePerLegMinimums(
      110_000_000_000n,
      [
        { address: USER_SOL_DEST, percent: 50 },
        { address: ATTACKER_SOL_DEST, percent: 50 },
      ],
      { holdPercent: 10, churnEnabled: true },
    );
    expect(withHoldAndChurn.ok).toBe(false);
    expect(withHoldAndChurn.below).toEqual([true, true]);
    expect(withHoldAndChurn.churnFeePiconeros).toBe(CHURN_TX_FEE_BUFFER_PICONEROS);
    expect(withHoldAndChurn.residualXmrPiconeros).toBe(11_000_000_000n);
  });

  it("derives fresh deterministic account-0 Monero subaddresses in WASM and gates Leg 2 on 1-hop churn maturity (>= 10 confs)", async () => {
    await initWasm();
    const v = wasm.Vault.create("483920", new Uint8Array());
    const idx1 = v.nextSubaddressIndex();
    expect(idx1).toBe(1);
    const sub1 = v.subaddress("mainnet", 0, 1);
    const sub2 = v.subaddress("mainnet", 0, 2);
    expect(sub1.startsWith("8")).toBe(true);
    expect(sub2.startsWith("8")).toBe(true);
    expect(sub1).not.toBe(sub2);
    expect(sub1).not.toBe(v.address("mainnet"));

    // Journal a churn at index 1 and confirm nextSubaddressIndex increments to 2
    v.journalRecord(JSON.stringify({
      kind: "churn",
      route_id: "route-churn-1",
      subaddress_major: 0,
      subaddress_minor: 1,
      subaddress: sub1,
      churn_tx_hash: "c".repeat(64),
      key_image: "d".repeat(64),
      amount_piconeros: 500_000_000_000,
      status: "Broadcast",
    }));
    expect(v.nextSubaddressIndex()).toBe(2);
    v.free();

    // 1-Hop Local Churn state machine:
    const storage = makeMemStorage();
    upsertRoute(
      storage,
      makeBaseRoute({
        id: "route-churn-sm",
        churnEnabled: true,
        churnConfirmed: false,
        churnConfs: 0,
        stage: "vault_confirmed",
      }),
    );
    const signChurn = vi.fn(async () => ({ tx_hash: "e".repeat(64), key_images: ["f".repeat(64)] }));
    const leg2Quote = vi.fn();
    const leg2Relay = vi.fn();
    const leg2Sign = vi.fn();

    // 1. Before Leg 1 reaches 10 confs -> churn does NOT broadcast
    const waitLeg1 = await executeLocalChurn({
      routeId: "route-churn-sm",
      storage,
      locks: null,
      getVaultConfirmations: async () => 9,
      getTxConfirmations: async () => 0,
      allocateSubaddress: () => ({ index: 1, address: sub1 }),
      signAndBroadcastChurn: signChurn,
    });
    expect(waitLeg1).toEqual({ status: "waiting_leg1_confirmations", confirmations: 9 });
    expect(signChurn).not.toHaveBeenCalled();

    // 2. Leg 1 hits 10 confs -> broadcasts 1-hop churn to (0, 1)
    const sent = await executeLocalChurn({
      routeId: "route-churn-sm",
      storage,
      locks: null,
      getVaultConfirmations: async () => 10,
      getTxConfirmations: async () => 0,
      allocateSubaddress: () => ({ index: 1, address: sub1 }),
      signAndBroadcastChurn: signChurn,
    });
    expect(sent.status).toBe("churn_broadcast");
    expect(signChurn).toHaveBeenCalledTimes(1);

    // 3. While churn tx has 9 confs -> Leg 2 hard-gates with ZERO quote/relay/WASM calls!
    const blockedLeg2 = await executeDeferredLeg2({
      routeId: "route-churn-sm",
      legIndex: 0,
      storage,
      refundAddress: USER_XMR_REFUND,
      nowUnix: () => 1797705000,
      locks: null,
      getVaultConfirmations: async () => 20,
      getTxConfirmations: async () => 9,
      fetchLiveLeg2Quote: leg2Quote,
      registerMemoless: leg2Relay,
      fetchImpl: makeDualThorFetch(),
      signAndBroadcastXmr: leg2Sign,
    });
    expect(blockedLeg2).toEqual({ status: "waiting_churn", churnConfirmations: 9 });
    expect(leg2Quote).not.toHaveBeenCalled();
    expect(leg2Relay).not.toHaveBeenCalled();
    expect(leg2Sign).not.toHaveBeenCalled();

    // 4. Churn hits 10 confs -> executeLocalChurn marks confirmed and Leg 2 unblocks!
    const confirmed = await executeLocalChurn({
      routeId: "route-churn-sm",
      storage,
      locks: null,
      getVaultConfirmations: async () => 20,
      getTxConfirmations: async () => 10,
      allocateSubaddress: () => ({ index: 1, address: sub1 }),
      signAndBroadcastChurn: signChurn,
    });
    expect(confirmed).toEqual({ status: "churn_confirmed", txHash: "e".repeat(64), confirmations: 10 });
  });

  it("recovers 1-hop local churn crash-after-broadcast via is_key_image_spent (status 1)", async () => {
    const keyImage = "ab".repeat(32);
    const io: MoneroIo = {
      lws: async () =>
        JSON.stringify({
          outputs: [
            {
              amount: "1000000000000",
              public_key: "11".repeat(32),
              index: 0,
              global_index: 12345,
              rct: "22".repeat(40),
              tx_pub_key: "33".repeat(32),
              height: 3000000,
            },
          ],
        }),
      node: async (path) => {
        if (path === "/json_rpc") return JSON.stringify({ result: { status: "OK" } });
        if (path === "/get_outs") return JSON.stringify({ status: "OK", outs: [] });
        if (path === "/send_raw_transaction") {
          return JSON.stringify({ status: "Failed", double_spend: true, reason: "double spend" });
        }
        if (path === "/is_key_image_spent") {
          return JSON.stringify({ status: "OK", untrusted: false, spent_status: [1] });
        }
        throw new Error(`unexpected node path ${path}`);
      },
    };
    const signer: SignerPort = {
      requests: async () => ({ distribution: "{}", fee: "{}" }),
      plan: async () => ({ get_outs_body: "{}", count: 16 }),
      sign: async () =>
        JSON.stringify({
          tx_hex: "deadbeef",
          tx_hash: "cd".repeat(32),
          key_images: [keyImage],
          fee: "10000000",
          weight: 1500,
          change: "0",
        }),
    };
    const res = await sendChurnXmr({
      routeId: "r-crash",
      network: "mainnet",
      subaddress: "8" + "a".repeat(94),
      subaddressIndex: 1,
      amountPiconeros: 500_000_000_000n,
      sealedHex: "00",
      pin: "483920",
      unspentRequest: "{}",
      io,
      signer,
    });
    expect(res.alreadySpentOnChain).toBe(true);
    expect(res.key_images).toEqual([keyImage]);
  });

  it("resolves asymmetric ExitRail plans (THORChain-in -> PTLC-out, PTLC-in -> Untagged THORChain-out, Mixed Venues, never silently downgrades)", () => {
    const makerA = makeSolverOffer({ offer_id: "offer-a", maker_sol_pubkey: "MakerA1111111111111111111111111111111111111" });
    const makerB = makeSolverOffer({ offer_id: "offer-b", maker_sol_pubkey: "MakerB2222222222222222222222222222222222222" });

    // 1. THORChain-in + Auto Asymmetric + live solver -> disjoint PTLC exit
    const r1 = resolveAsymmetricExitPlan({
      entryVenue: "thorchain",
      policy: "auto",
      targetAsset: "SOL",
      legAmountsXmr: [1_000_000_000_000n],
      liveOffers: [makerA],
      xmrPoolLive: true,
      haltXmrChain: 0,
      nowUnix: 1797700100,
    });
    expect(r1.ok).toBe(true);
    expect(r1.disjoint).toBe(true);
    expect(r1.assignments[0].rail).toBe("ptlc-solver");
    expect(r1.assignments[0].solverOfferId).toBe("offer-a");

    // 2. THORChain-in + Auto Asymmetric + NO solver -> REFUSES silent downgrade!
    const rNoDowngrade = resolveAsymmetricExitPlan({
      entryVenue: "thorchain",
      policy: "auto",
      targetAsset: "SOL",
      legAmountsXmr: [1_000_000_000_000n],
      liveOffers: [],
      xmrPoolLive: true,
      haltXmrChain: 0,
      nowUnix: 1797700100,
    });
    expect(rNoDowngrade.ok).toBe(false);
    expect(rNoDowngrade.disjoint).toBe(false);
    expect(rNoDowngrade.downgradeRequired?.waitOption).toMatch(/Wait for PTLC Solver/);
    expect(rNoDowngrade.downgradeRequired?.allowSameVenueOption).toMatch(/same-venue untagged streaming/i);

    // 2b. Only after explicit opt-in (`allowSameVenueFallback: true`) does it allow untagged THORChain streaming
    const rExplicit = resolveAsymmetricExitPlan({
      entryVenue: "thorchain",
      policy: "auto",
      targetAsset: "SOL",
      legAmountsXmr: [1_000_000_000_000n],
      liveOffers: [],
      xmrPoolLive: true,
      haltXmrChain: 0,
      allowSameVenueFallback: true,
      nowUnix: 1797700100,
    });
    expect(rExplicit.ok).toBe(true);
    expect(rExplicit.disjoint).toBe(false);
    expect(rExplicit.assignments[0].rail).toBe("thorchain-untagged");

    // 3. PTLC-in + Auto Asymmetric + live THORChain XMR -> disjoint untagged THORChain Streaming exit
    const rPtlcIn = resolveAsymmetricExitPlan({
      entryVenue: "ptlc-solver",
      policy: "auto",
      targetAsset: "SOL",
      legAmountsXmr: [1_000_000_000_000n],
      liveOffers: [makerA],
      xmrPoolLive: true,
      haltXmrChain: 0,
      nowUnix: 1797700100,
    });
    expect(rPtlcIn.ok).toBe(true);
    expect(rPtlcIn.disjoint).toBe(true);
    expect(rPtlcIn.assignments[0].rail).toBe("thorchain-untagged");

    // 4. Mixed Venues across 3 recipients assigns disjoint venues AND distinct makers (Solver A, THORChain, Solver B)
    const rMixed = resolveAsymmetricExitPlan({
      entryVenue: "thorchain",
      policy: "mixed",
      targetAsset: "SOL",
      legAmountsXmr: [1_000_000_000_000n, 1_000_000_000_000n, 1_000_000_000_000n],
      liveOffers: [makerA, makerB],
      xmrPoolLive: true,
      haltXmrChain: 0,
      nowUnix: 1797700100,
    });
    expect(rMixed.ok).toBe(true);
    expect(rMixed.assignments.map((a) => a.rail)).toEqual([
      "ptlc-solver",
      "thorchain-untagged",
      "ptlc-solver",
    ]);
    expect(rMixed.assignments[0].solverMakerPubkey).not.toBe(rMixed.assignments[2].solverMakerPubkey);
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
    expect(() => computeRecipientSplits(100n, [{ address: "a", percent: 99 }])).toThrow(/100%/);
  });

  it("enforces strictly XMR-only rail priority and 0.30% Entry / 0% Untagged Exit fee schedule", () => {
    expect(PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS).toBe(30);
    expect(PRIVATE_ROUTE_EXIT_AFFILIATE_BPS).toBe(0);
    expect(PRIVATE_ROUTE_FEE_LABEL).toBe("0.30% Entry · 0% Untagged Exit");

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
    const bad = validatePerLegMinimums(120_000_000_000n, [
      { address: USER_SOL_DEST, percent: 70 },
      { address: ATTACKER_SOL_DEST, percent: 30 },
    ]);
    expect(bad.ok).toBe(false);
    expect(bad.below).toEqual([false, true]);

    const exactDust = validatePerLegMinimums(MIN_LEG_XMR_PICONEROS, [{ address: USER_SOL_DEST, percent: 100 }]);
    expect(exactDust.ok).toBe(false);

    const good = validatePerLegMinimums(
      120_000_000_000n,
      [
        { address: USER_SOL_DEST, percent: 50 },
        { address: ATTACKER_SOL_DEST, percent: 50 },
      ],
      { feeBufferPiconeros: MONERO_FEE_BUFFER_PICONEROS, outboundDustPiconeros: 500_000_000n },
    );
    expect(good.ok).toBe(true);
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
    for (let i = 1; i < sched.releaseAtUnix.length; i++) {
      expect(sched.releaseAtUnix[i]! - sched.releaseAtUnix[i - 1]!).toBeGreaterThanOrEqual(MIN_STAGGER_SPACING_SECS);
    }
    const park = sampleDelaySchedule({ preset: "park", stagger: false, windows: [{ earliest: 0, latest: 0 }] }, base);
    expect(park).toEqual({ manual: true, releaseAtUnix: [null] });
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
          exitRail: "thor",
          exitRailKind: "thorchain-untagged",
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
          exitRail: "thor",
          exitRailKind: "thorchain-untagged",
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
    expect(signAndBroadcastXmr).not.toHaveBeenCalled();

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
  });

  it("cross-tab lock (Web Locks + storage lease fallback) prevents double-firing the same leg", async () => {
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

    expect(await p2).toEqual({ status: "locked_by_other_tab" });
    releaseSign();
    expect((await p1).status).toBe("broadcast");
    expect(signAndBroadcastXmr).toHaveBeenCalledTimes(1);

    const leaseStorage = makeMemStorage();
    leaseStorage.setItem(
      "neat-leg2-lease:leg-busy",
      JSON.stringify({ owner: "other-tab", expiresAt: Date.now() + 60_000 }),
    );
    expect(await acquireLegExecutionLock("leg-busy", async () => "nope", { locks: null, storage: leaseStorage })).toEqual({
      acquired: false,
    });
  });

  it("halts auto-release and marks Paused: Review Quote when live slippage exceeds ceiling", async () => {
    const storage = makeMemStorage();
    upsertRoute(storage, makeBaseRoute());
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
    expect(loadRoutes(storage)[0].recipients[0].paused).toBe(true);
  });

  it("persists and recovers delayed routes across tab close/reload with ZERO secrets in storage", () => {
    const storage = makeMemStorage();
    const rec = makeBaseRoute({
      releasePolicy: "confirm",
      delayPreset: "long",
      stagger: true,
    });
    upsertRoute(storage, rec);
    const loaded = loadRoutes(storage);
    expect(loaded).toHaveLength(1);
    expect(activeRoutes(loaded)).toHaveLength(1);
    expect(routeVisualStep(loaded[0].stage)).toBe(2);

    const dump = storage.dump().toLowerCase();
    expect(dump).not.toContain("pin");
    expect(dump).not.toContain("mnemonic");
    expect(dump).not.toContain("spend");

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
