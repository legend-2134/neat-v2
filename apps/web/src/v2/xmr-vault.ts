// Trustless Native Monero (XMR) Atomic Swap Quote & Route Planner powered by BasicSwap DEX
// (`xmr_swap_1` adaptor signatures for LTC/BTC and `evm_xmr_swap_1` SwapCreator DLEAG for ETH).
// Zero wrapped tokens (never wXMR), zero CEX APIs, zero server custody of XMR keys.

export type XmrBridgeCoin = "LTC" | "ETH" | "BTC";
export type XmrSwapDirection = "sol_to_xmr" | "xmr_to_sol";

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
  protocol: "xmr_swap_1" | "evm_xmr_swap_1";
  inputAmount: number;
  inputSymbol: "SOL" | "XMR";
  outputAmount: number;
  outputSymbol: "XMR" | "SOL";
  inputUsd: number;
  outputUsd: number;
  effectiveXmrUsd: number;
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
    if (o.rate <= 0 || o.amountFrom <= 0 || o.amountTo <= 0) continue;

    // Maker sells `amountFrom` and expects `amountTo` (`rate = amountTo / amountFrom`)
    const maxPayThisOffer = o.amountTo;
    const minPayThisOffer = o.amountNegotiable ? o.minBidFrom * o.rate : o.amountTo;
    if (remainingPay + 1e-12 < minPayThisOffer) continue;

    const payHere = o.amountNegotiable ? Math.min(remainingPay, maxPayThisOffer) : maxPayThisOffer;
    if (!o.amountNegotiable && Math.abs(remainingPay - maxPayThisOffer) / maxPayThisOffer > 0.05) {
      continue;
    }

    const recvHere = payHere / o.rate;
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
}): XmrAtomicSwapQuote | null {
  const { direction, amount, orderbook, prices } = params;
  const appFeeBps = params.appFeeBps ?? 30;
  if (!Number.isFinite(amount) || amount <= 0 || prices.solUsd <= 0) {
    return null;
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
      // Maker offers XMR->BRIDGE; taker pays BRIDGE, receives native XMR
      const offers = orderbook.pairs[`XMR->${coin}`] || [];
      if (!offers.length) continue;
      const inputUsd = amount * prices.solUsd;
      const bridgeAfterLeg1Usd = inputUsd * (1 - (bridgeSpreadBps + appFeeBps) / 10_000);
      const bridgeAmt = bridgeAfterLeg1Usd / bUsd;
      const fill = simulateBasicSwapBookFill(offers, bridgeAmt);
      if (!fill || fill.receivedFrom <= 0) continue;

      const xmrOut = fill.receivedFrom;
      const effectiveXmrUsd = bridgeAfterLeg1Usd / xmrOut;
      const protocol = offers[0]?.protocol ?? (coin === "ETH" ? "evm_xmr_swap_1" : "xmr_swap_1");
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
        leg1SpreadBps: bridgeSpreadBps + appFeeBps,
        atomicSwapProtocolFeeBps: 0,
        offersMatched: fill.matchedOffers,
        totalPairDepthUsd: fill.totalDepthTo * bUsd,
        totalOrderbookDepthUsd,
        routeLabel: `SOL → ${coin} → BasicSwap (${protocol}) → Native XMR`,
        estimatedMinutes: BRIDGE_SETTLE_MINS[coin],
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
      const protocol = offers[0]?.protocol ?? (coin === "ETH" ? "evm_xmr_swap_1" : "xmr_swap_1");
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
