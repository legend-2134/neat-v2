// Trustless Native Monero (XMR) Atomic Swap Quote & Route Planner powered by BasicSwap DEX
// (`xmr_swap_1` adaptor signatures for LTC/BTC and `evm_xmr_swap_1` SwapCreator DLEAG for ETH).
// Zero wrapped tokens (never wXMR), zero CEX APIs, zero server custody of XMR keys.

export type XmrBridgeCoin = "LTC" | "ETH" | "BTC";
export type XmrSwapDirection = "sol_to_xmr" | "xmr_to_sol" | "sol_xmr_sol";

/** Minimum concurrent anonymity-set gate for Mode B (`SOL -> XMR -> SOL`, Claude C4 / Gemini CRITICAL-3). */
export const XMR_MODE_B_MIN_ANONYMITY_SET = 8;
/** Default Neat interface fee (`30 bps` = `0.30%`, split 50/50 treasury + automated `$Neat` SPL burn). */
export const XMR_DEFAULT_APP_FEE_BPS = 30;
/** Optional Quantum-Shielded Railgun ZK barrier fee (`55 bps` = `0.55%`, 20-year HNDL immunity). */
export const XMR_QUANTUM_SHIELD_FEE_BPS = 55;

export interface BasicSwapOfferSummary {
  offerId: string;
  coinFrom: string;
  coinTo: string;
  amountFrom: number;
  amountTo: number;
  minBidFrom: number;
  /** Maker rate = amountTo / amountFrom (for both directions, lower rate = better for taker). */
  rate: number;
  amountNegotiable: boolean;
  protocol: "xmr_swap_1" | "evm_xmr_swap_1";
  networks: string[];
}

export interface BasicSwapOrderbookSnapshot {
  source: string;
  updatedAt: string;
  pairs: Record<string, BasicSwapOfferSummary[]>;
}

export interface XmrVaultBridgePrices {
  solUsd: number;
  ltcUsd: number;
  ethUsd: number;
  btcUsd: number;
}

export interface XmrAtomicSwapQuote {
  direction: XmrSwapDirection;
  bridgeCoin: XmrBridgeCoin;
  /** Optional disjoint exit bridge coin for Mode B (`SOL -> XMR -> SOL`). */
  exitBridgeCoin?: XmrBridgeCoin;
  protocol: "xmr_swap_1" | "evm_xmr_swap_1";
  inputAmount: number;
  inputSymbol: "SOL" | "XMR";
  outputAmount: number;
  outputSymbol: "XMR" | "SOL";
  inputUsd: number;
  outputUsd: number;
  effectiveXmrUsd: number;
  /** Intermediate native XMR routed through Monero (for Mode B privacy route). */
  intermediateXmr?: number;
  /** Neat protocol fee in bps (`30 bps` = `0.30%`, 50% automated `$Neat` SPL buy & burn). */
  neatAppFeeBps: number;
  /** Whether opt-in Quantum-Shielded Railgun ZK barrier (`+0.55%`, 20-year HNDL) is enabled. */
  quantumShielded: boolean;
  /** Railgun ZK barrier fee in bps (`55` when `quantumShielded`, else `0`). */
  quantumShieldFeeBps: number;
  leg1SpreadBps: number;
  atomicSwapProtocolFeeBps: 0;
  offersMatched: number;
  totalPairDepthUsd: number;
  totalOrderbookDepthUsd: number;
  routeLabel: string;
  estimatedMinutes: number;
}

/** Conservative NEAR Intents 1Click bridge spread estimates for SOL <-> {LTC, ETH, BTC} (bps). */
const NEAR_INTENTS_BRIDGE_SPREAD_BPS: Record<XmrBridgeCoin, number> = {
  LTC: 26,
  ETH: 20,
  BTC: 28,
};

const BRIDGE_SETTLE_MINS: Record<XmrBridgeCoin, number> = {
  LTC: 25,
  ETH: 20,
  BTC: 40,
};

function coinPriceUsd(coin: XmrBridgeCoin, prices: XmrVaultBridgePrices): number {
  if (coin === "LTC") return prices.ltcUsd;
  if (coin === "ETH") return prices.ethUsd;
  return prices.btcUsd;
}

const BRIDGE_MINER_FEE_RESERVE: Record<XmrBridgeCoin, number> = {
  LTC: 0.001, // matches `bridge_miner_fee_reserve_atomic("LTC") = 100_000`
  ETH: 0.002,
  BTC: 0.00025, // matches `bridge_miner_fee_reserve_atomic("BTC") = 25_000`
};

/**
 * Single-offer exact match matching `drivers.rs::find_safe_basicswap_offer` (fixes P1-7 quote/execution mismatch):
 * selects the single best-rate auto-accepting offer that covers the entire `takerPayAmount` (after miner fee reserve)
 * without splitting across multiple offers or allowing ±5% non-negotiable drift.
 */
export function simulateSingleOfferBasicSwapFill(
  offers: readonly BasicSwapOfferSummary[],
  takerPayAmount: number,
  minerFeeReserve = 0,
): { receivedFrom: number; matchedOffers: number; totalDepthTo: number } | null {
  if (!Number.isFinite(takerPayAmount) || takerPayAmount <= minerFeeReserve * 4 || !offers.length) {
    return null;
  }
  const usablePay = takerPayAmount - minerFeeReserve;
  const sorted = [...offers].sort((a, b) => a.rate - b.rate);
  const totalDepthTo = sorted.reduce((acc, o) => acc + o.amountTo, 0);

  for (const o of sorted) {
    if (
      !Number.isFinite(o.rate) ||
      !Number.isFinite(o.amountFrom) ||
      !Number.isFinite(o.amountTo) ||
      !Number.isFinite(o.minBidFrom) ||
      o.rate <= 0 ||
      o.amountFrom <= 0 ||
      o.amountTo <= 0 ||
      o.minBidFrom < 0 ||
      o.minBidFrom > o.amountFrom
    ) {
      continue;
    }
    const derivedRate = o.amountTo / o.amountFrom;
    if (Math.abs(o.rate - derivedRate) / derivedRate > 1e-3) {
      continue;
    }
    const expectedXmr = usablePay / derivedRate;
    if (expectedXmr < o.minBidFrom || expectedXmr > o.amountFrom) {
      continue;
    }
    if (!o.amountNegotiable && Math.abs(expectedXmr - o.amountFrom) / o.amountFrom > 1e-6) {
      continue;
    }
    return { receivedFrom: expectedXmr, matchedOffers: 1, totalDepthTo };
  }
  return null;
}

/**
 * Walks sorted auto-accepting maker offers for `coinFrom -> coinTo` where taker provides `takerPayAmount`
 * of `coinTo` and receives `coinFrom` (since on BasicSwap, maker's `coinFrom` is what maker sells and
 * maker's `coinTo` is what taker pays).
 * Returns `{ receivedFrom, matchedOffers, totalDepthTo }` or `null` if insufficient depth / below min bid.
 */
export function simulateBasicSwapBookFill(
  offers: readonly BasicSwapOfferSummary[],
  takerPayAmount: number,
): { receivedFrom: number; matchedOffers: number; totalDepthTo: number } | null {
  if (!Number.isFinite(takerPayAmount) || takerPayAmount <= 0 || !offers.length) {
    return null;
  }
  const sorted = [...offers].sort((a, b) => a.rate - b.rate);
  const totalDepthTo = sorted.reduce((acc, o) => acc + o.amountTo, 0);

  let remainingPay = takerPayAmount;
  let totalReceived = 0;
  let matched = 0;

  for (const o of sorted) {
    if (remainingPay <= 1e-12) break;
    if (
      !Number.isFinite(o.rate) ||
      !Number.isFinite(o.amountFrom) ||
      !Number.isFinite(o.amountTo) ||
      !Number.isFinite(o.minBidFrom) ||
      o.rate <= 0 ||
      o.amountFrom <= 0 ||
      o.amountTo <= 0 ||
      o.minBidFrom < 0 ||
      o.minBidFrom > o.amountFrom
    ) {
      continue;
    }
    // Anti-poisoning guard (Neon H8 / Claude M8): recompute rate from amountTo/amountFrom
    const derivedRate = o.amountTo / o.amountFrom;
    if (Math.abs(o.rate - derivedRate) / derivedRate > 1e-3) {
      continue;
    }

    // Maker sells `amountFrom` and expects `amountTo` (`derivedRate = amountTo / amountFrom`)
    const maxPayThisOffer = o.amountTo;
    const minPayThisOffer = o.amountNegotiable ? o.minBidFrom * derivedRate : o.amountTo;
    if (remainingPay + 1e-12 < minPayThisOffer) continue;

    const payHere = o.amountNegotiable ? Math.min(remainingPay, maxPayThisOffer) : maxPayThisOffer;
    if (!o.amountNegotiable && Math.abs(remainingPay - maxPayThisOffer) / maxPayThisOffer > 0.05) {
      continue;
    }

    const recvHere = payHere / derivedRate;
    totalReceived += recvHere;
    remainingPay -= payHere;
    matched += 1;
  }

  if (matched === 0 || remainingPay > takerPayAmount * 0.005) {
    return null;
  }
  return { receivedFrom: totalReceived, matchedOffers: matched, totalDepthTo };
}

/**
 * Computes the best live trustless atomic-swap route across `{LTC, ETH, BTC}` for either:
 * - `sol_to_xmr`: `SOL → {LTC|ETH|BTC} (NEAR Intents) → BasicSwap atomic swap → Native XMR`
 * - `xmr_to_sol`: `Native XMR → BasicSwap atomic swap → {LTC|ETH|BTC} → SOL (NEAR Intents)`
 */
export function computeBestXmrAtomicSwapQuote(params: {
  direction: XmrSwapDirection;
  amount: number;
  orderbook: BasicSwapOrderbookSnapshot;
  prices: XmrVaultBridgePrices;
  appFeeBps?: number;
  quantumShielded?: boolean;
}): XmrAtomicSwapQuote | null {
  const { direction, amount, orderbook, prices } = params;
  const appFeeBps = params.appFeeBps ?? XMR_DEFAULT_APP_FEE_BPS;
  const quantumShielded = Boolean(params.quantumShielded) && direction !== "xmr_to_sol";
  const quantumShieldFeeBps = quantumShielded ? XMR_QUANTUM_SHIELD_FEE_BPS : 0;
  if (!Number.isFinite(amount) || amount <= 0 || prices.solUsd <= 0) {
    return null;
  }

  // Mode B: Full Monero Privacy Route (`SOL -> Bridge A -> Native XMR [2-3 churn hops + Epoch Dwell] -> Bridge B -> SOL`)
  // Prefers a disjoint exit bridge asset (`Bridge B !== Bridge A`) when depth allows, charges 30 bps once on entry.
  if (direction === "sol_xmr_sol") {
    const entry = computeBestXmrAtomicSwapQuote({
      direction: "sol_to_xmr",
      amount,
      orderbook,
      prices,
      appFeeBps,
      quantumShielded,
    });
    if (!entry || entry.outputAmount <= 0) return null;

    // Align strictly with enclave `MODE_B_XMR_QUANT_STEP_PICONERO = 0.05 XMR` (Neon H7 / Claude M7):
    // subtract conservative 3-hop churn network fee (~0.0003 XMR) and quantize to 0.05 XMR steps;
    // fail closed below 0.05 XMR (NEVER fall back to unquantized!).
    const churnFeeReserveXmr = 0.0003;
    const spendableXmr = entry.outputAmount - churnFeeReserveXmr;
    const steps005 = Math.floor(Math.round(spendableXmr * 1_000_000) / 50_000);
    if (steps005 < 1) return null;
    const xmrForExit = (steps005 * 50_000) / 1_000_000;

    // Prefer disjoint exit bridge asset (`exitCoin !== entry.bridgeCoin`) if available; otherwise best available
    const allBridges: XmrBridgeCoin[] = ["LTC", "ETH", "BTC"];
    let bestExit: XmrAtomicSwapQuote | null = null;
    for (const preferDisjoint of [true, false]) {
      for (const coin of allBridges) {
        if (preferDisjoint && coin === entry.bridgeCoin) continue;
        const subBook: BasicSwapOrderbookSnapshot = {
          ...orderbook,
          pairs: { [`${coin}->XMR`]: orderbook.pairs[`${coin}->XMR`] || [] },
        };
        const ex = computeBestXmrAtomicSwapQuote({
          direction: "xmr_to_sol",
          amount: xmrForExit,
          orderbook: subBook,
          prices,
          appFeeBps: 0, // Neat 30 bps charged ONCE on entry leg
        });
        if (ex && (!bestExit || ex.outputAmount > bestExit.outputAmount)) {
          bestExit = ex;
        }
      }
      if (bestExit) break;
    }
    if (!bestExit) return null;

    return {
      direction: "sol_xmr_sol",
      bridgeCoin: entry.bridgeCoin,
      exitBridgeCoin: bestExit.bridgeCoin,
      protocol: entry.protocol,
      inputAmount: amount,
      inputSymbol: "SOL",
      outputAmount: bestExit.outputAmount,
      outputSymbol: "SOL",
      inputUsd: entry.inputUsd,
      outputUsd: bestExit.outputUsd,
      effectiveXmrUsd: entry.effectiveXmrUsd,
      intermediateXmr: xmrForExit,
      neatAppFeeBps: appFeeBps,
      quantumShielded,
      quantumShieldFeeBps,
      leg1SpreadBps: entry.leg1SpreadBps + bestExit.leg1SpreadBps,
      atomicSwapProtocolFeeBps: 0,
      offersMatched: entry.offersMatched + bestExit.offersMatched,
      totalPairDepthUsd: Math.min(entry.totalPairDepthUsd, bestExit.totalPairDepthUsd),
      totalOrderbookDepthUsd: entry.totalOrderbookDepthUsd,
      routeLabel: quantumShielded
        ? `SOL → Railgun ZK (20-Yr PQ) → ${entry.bridgeCoin} → Native XMR (2–3 churns · k≥${XMR_MODE_B_MIN_ANONYMITY_SET}) → ${bestExit.bridgeCoin} → SOL`
        : `SOL → ${entry.bridgeCoin} → Native XMR (2–3 churns · k≥${XMR_MODE_B_MIN_ANONYMITY_SET}) → ${bestExit.bridgeCoin} → SOL`,
      estimatedMinutes: entry.estimatedMinutes + bestExit.estimatedMinutes + 240 + (quantumShielded ? 15 : 0), // >= 4h anti-EAE dwell
    };
  }

  const bridges: XmrBridgeCoin[] = ["LTC", "ETH", "BTC"];
  let totalOrderbookDepthUsd = 0;
  for (const b of bridges) {
    const bPrice = coinPriceUsd(b, prices);
    const buyOffers = orderbook.pairs[`XMR->${b}`] || [];
    const sellOffers = orderbook.pairs[`${b}->XMR`] || [];
    totalOrderbookDepthUsd += buyOffers.reduce((acc, o) => acc + o.amountTo * bPrice, 0);
    totalOrderbookDepthUsd += sellOffers.reduce((acc, o) => acc + o.amountFrom * bPrice, 0);
  }

  let best: XmrAtomicSwapQuote | null = null;

  for (const coin of bridges) {
    const bUsd = coinPriceUsd(coin, prices);
    if (!Number.isFinite(bUsd) || bUsd <= 0) continue;
    const bridgeSpreadBps = NEAR_INTENTS_BRIDGE_SPREAD_BPS[coin];

    if (direction === "sol_to_xmr") {
      // Mode A uses BasicSwap `xmr_swap_1` direct `destination_address` redeem (LTC/BTC only; zero shared XMR wallet withdraw)
      if (coin === "ETH") continue;
      // Maker offers XMR->BRIDGE; taker pays BRIDGE, receives native XMR
      const offers = orderbook.pairs[`XMR->${coin}`] || [];
      if (!offers.length) continue;
      const inputUsd = amount * prices.solUsd;
      const bridgeAfterLeg1Usd =
        inputUsd * (1 - (bridgeSpreadBps + appFeeBps + quantumShieldFeeBps) / 10_000);
      const bridgeAmt = bridgeAfterLeg1Usd / bUsd;
      // Match enclave `drivers.rs` single-offer exact policy + Chain-A miner fee reserve (fixes P1-7!)
      const fill = simulateSingleOfferBasicSwapFill(offers, bridgeAmt, BRIDGE_MINER_FEE_RESERVE[coin]);
      if (!fill || fill.receivedFrom <= 0) continue;

      const xmrOut = fill.receivedFrom;
      const effectiveXmrUsd = bridgeAfterLeg1Usd / xmrOut;
      const protocol = offers[0]?.protocol ?? "xmr_swap_1";
      const candidate: XmrAtomicSwapQuote = {
        direction,
        bridgeCoin: coin,
        protocol,
        inputAmount: amount,
        inputSymbol: "SOL",
        outputAmount: xmrOut,
        outputSymbol: "XMR",
        inputUsd,
        outputUsd: bridgeAfterLeg1Usd,
        effectiveXmrUsd,
        neatAppFeeBps: appFeeBps,
        quantumShielded,
        quantumShieldFeeBps,
        leg1SpreadBps: bridgeSpreadBps + appFeeBps + quantumShieldFeeBps,
        atomicSwapProtocolFeeBps: 0,
        offersMatched: fill.matchedOffers,
        totalPairDepthUsd: fill.totalDepthTo * bUsd,
        totalOrderbookDepthUsd,
        routeLabel: quantumShielded
          ? `SOL → Railgun ZK (20-Yr PQ) → ${coin} → BasicSwap (${protocol}) → Native XMR`
          : `SOL → ${coin} → BasicSwap (${protocol}) → Native XMR`,
        estimatedMinutes: BRIDGE_SETTLE_MINS[coin] + (quantumShielded ? 15 : 0),
      };
      if (!best || candidate.outputAmount > best.outputAmount) {
        best = candidate;
      }
    } else {
      // Maker offers BRIDGE->XMR; taker pays native XMR, receives BRIDGE, then bridges BRIDGE -> SOL
      const offers = orderbook.pairs[`${coin}->XMR`] || [];
      if (!offers.length) continue;
      const fill = simulateBasicSwapBookFill(offers, amount);
      if (!fill || fill.receivedFrom <= 0) continue;

      const bridgeReceived = fill.receivedFrom;
      const bridgeUsd = bridgeReceived * bUsd;
      const effectiveXmrUsd = bridgeUsd / amount;
      const netUsdAfterSolBridge = bridgeUsd * (1 - (bridgeSpreadBps + appFeeBps) / 10_000);
      const solOut = netUsdAfterSolBridge / prices.solUsd;
      const protocol = offers[0]?.protocol ?? "xmr_swap_1";
      const pairDepthUsd = offers.reduce((acc, o) => acc + o.amountFrom * bUsd, 0);
      const candidate: XmrAtomicSwapQuote = {
        direction,
        bridgeCoin: coin,
        protocol,
        inputAmount: amount,
        inputSymbol: "XMR",
        outputAmount: solOut,
        outputSymbol: "SOL",
        inputUsd: bridgeUsd,
        outputUsd: netUsdAfterSolBridge,
        effectiveXmrUsd,
        neatAppFeeBps: appFeeBps,
        quantumShielded: false,
        quantumShieldFeeBps: 0,
        leg1SpreadBps: bridgeSpreadBps + appFeeBps,
        atomicSwapProtocolFeeBps: 0,
        offersMatched: fill.matchedOffers,
        totalPairDepthUsd: pairDepthUsd,
        totalOrderbookDepthUsd,
        routeLabel: `Native XMR → BasicSwap (${protocol}) → ${coin} → SOL`,
        estimatedMinutes: BRIDGE_SETTLE_MINS[coin],
      };
      if (!best || candidate.outputAmount > best.outputAmount) {
        best = candidate;
      }
    }
  }

  return best;
}

/** Fetches live BasicSwap auto-accepting orderbook snapshot via `/api/xmr-orderbook`. */
export async function fetchBasicSwapOrderbook(
  fetchImpl: typeof fetch = fetch,
  endpoint = "/api/xmr-orderbook",
): Promise<BasicSwapOrderbookSnapshot> {
  const res = await fetchImpl(endpoint, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`BasicSwap orderbook unavailable (HTTP ${res.status})`);
  }
  return (await res.json()) as BasicSwapOrderbookSnapshot;
}

/** Fetches live SOL, LTC, ETH, BTC spot prices from NEAR Intents 1Click `/v0/tokens`. */
export async function fetchXmrBridgePrices(
  fetchImpl: typeof fetch = fetch,
): Promise<XmrVaultBridgePrices> {
  const res = await fetchImpl("https://1click.chaindefuser.com/v0/tokens", {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) {
    throw new Error(`Price feed unavailable (HTTP ${res.status})`);
  }
  const tokens = (await res.json()) as Array<{
    symbol?: string;
    blockchain?: string;
    price?: number | string;
  }>;
  const pick = (sym: string, chain?: string): number => {
    const found = tokens.find(
      (t) =>
        String(t.symbol || "").toUpperCase() === sym &&
        (!chain || String(t.blockchain || "").toLowerCase() === chain),
    );
    const p = Number(found?.price ?? 0);
    return Number.isFinite(p) && p > 0 ? p : 0;
  };
  return {
    solUsd: pick("SOL", "sol") || pick("SOL"),
    ltcUsd: pick("LTC", "ltc") || pick("LTC"),
    ethUsd: pick("ETH", "eth") || pick("ETH"),
    btcUsd: pick("BTC", "btc") || pick("BTC"),
  };
}
