// Pure client-side Multi-Leg ZK Private Route engine:
//   Leg 1:  deBridge DLN (Solana SOL -> Arbitrum / Ethereum native ETH to fresh entryEOA)
//   Middle: Railgun (0.25% shield -> 1h PPOI standby + jitter -> optional 3-12% residual WETH -> 0.25% unshield)
//   Leg 2:  Mayan Swift (Arbitrum / Ethereum WETH -> Solana SOL via RelayAdapt, refundAddress = exitRecoveryEOA)
//
// 100% browser-side, zero Neat servers, zero custody, CSPRNG jitter only.

import { formatEther } from "ethers";
import type { Quote as MayanQuote } from "@mayanfinance/swap-sdk";
import { base58Encode } from "../base58";
import { signAndSend, type StdAccount, type StdWallet } from "../wallet";
import {
  BPS_DENOM,
  DEBRIDGE_API_BASE,
  DEBRIDGE_SOLANA_CHAIN_ID,
  DEBRIDGE_SOLANA_NATIVE,
  EVM_NATIVE_TOKEN,
  MAYAN_SOLANA_NATIVE,
  PPOI_MIN_STANDBY_SECS,
  RAILGUN_SHIELD_FEE_BPS,
  RAILGUN_TOTAL_FEE_BPS,
  RAILGUN_UNSHIELD_FEE_BPS,
  RELAY_API_BASE,
  RELAY_SOLANA_CHAIN_ID,
  RELAY_SOLANA_NATIVE,
  RESIDUAL_MAX_PCT,
  RESIDUAL_MIN_PCT,
  ZK_CHAINS,
  recommendZkChain,
  type ZkChainKey,
} from "../railgun/constants";
import {
  allocateRouteKeyset,
  getUnlockedZkVault,
  loadZkRoute,
  saveZkRoute,
  type ZkRouteRecord,
} from "../railgun/vault";
import {
  ensureRailgunWallet,
  getEvmNativeBalance,
  shieldEntryEoaEth,
  syncZkBalancesAndPpoi,
} from "../railgun/engine";

import {
  assertNoEntryEoaInLeg2,
  buildAtomicRelayAdaptMayanCalls,
  computeExactPostUnshieldWeth,
  computeZkQuoteClarity,
  executeGaslessRailgunMayanExit,
  fetchMayanExplorerStatus,
  generateUnevenChunkSplitsBps,
  planStaggeredExitChunks,
  pollZkExitMayanDelivery,
  type AtomicRelayAdaptMayanInput,
  type AtomicRelayAdaptMayanPlan,
  type GaslessExitExecutionResult,
  type MayanExplorerStatus,
  type ZkQuoteClarityBreakdown,
} from "../railgun/exit";

export {
  assertNoEntryEoaInLeg2,
  buildAtomicRelayAdaptMayanCalls,
  computeExactPostUnshieldWeth,
  computeZkQuoteClarity,
  executeGaslessRailgunMayanExit,
  fetchMayanExplorerStatus,
  generateUnevenChunkSplitsBps,
  planStaggeredExitChunks,
  pollZkExitMayanDelivery,
  type AtomicRelayAdaptMayanInput,
  type AtomicRelayAdaptMayanPlan,
  type GaslessExitExecutionResult,
  type MayanExplorerStatus,
  type ZkQuoteClarityBreakdown,
};

/** Rejection-sampled CSPRNG integer in [min, max] inclusive (uses crypto.getRandomValues). */
export function csprngIntInclusive(min: number, max: number): number {
  if (!Number.isInteger(min) || !Number.isInteger(max) || max < min) {
    throw new Error(`Invalid CSPRNG bounds [${min}, ${max}]`);
  }
  if (min === max) return min;
  const span = max - min + 1;
  const limit = Math.floor(0x1_0000_0000 / span) * span;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return min + (buf[0] % span);
  }
}

/** CSPRNG randomized residual WETH hold in [3%, 12%] inclusive. */
export function sampleZkResidualPct(): number {
  return csprngIntInclusive(RESIDUAL_MIN_PCT, RESIDUAL_MAX_PCT);
}

/** CSPRNG recommended extra jitter beyond the 1h PPOI minimum standby (15m - 90m). */
export function sampleRecommendedJitterSecs(): number {
  return csprngIntInclusive(15 * 60, 90 * 60);
}

function csprngRouteId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
  return `zk_${Date.now().toString(36)}_${hex}`;
}

export function hexToUint8Array(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex transaction payload from deBridge");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export type Leg1BridgeProvider = "relay" | "debridge";

export interface RelaySolanaInstruction {
  keys: { pubkey: string; isSigner: boolean; isWritable: boolean }[];
  programId: string;
  data: string;
}

export interface RelaySolanaStepData {
  instructions?: RelaySolanaInstruction[];
  addressLookupTableAddresses?: string[];
  serializedTransaction?: string;
}

export interface DebridgeQuoteResult {
  bridge?: Leg1BridgeProvider;
  chain: ZkChainKey;
  srcLamportsIn: bigint;
  srcOperatingExpenseLamports: bigint;
  srcUsdValue: number;
  dstEthOutWei: bigint;
  dstUsdValue: number;
  recommendedSlippageBps: number;
  etaSeconds: number;
  orderId?: string;
  txDataHex?: string;
  relayRequestId?: string;
  relayCheckEndpoint?: string;
  relayStepData?: RelaySolanaStepData;
}

export type Leg1QuoteResult = DebridgeQuoteResult;

export interface RailgunMiddleBreakdown {
  chain: ZkChainKey;
  ethLandedWei: bigint;
  gasReserveKeptWei: bigint;
  shieldableWei: bigint;
  shieldFeeWei: bigint;
  netShieldedWethWei: bigint;
  residualPct: number;
  residualWethWei: bigint;
  unshieldGrossWethWei: bigint;
  unshieldFeeWei: bigint;
  broadcasterGasWei: bigint;
  broadcasterGasSource: "live_waku" | "estimated";
  netExitWethWei: bigint;
  totalProtocolFeeWei: bigint;
  totalProtocolFeeBps: number;
}

export interface MayanExitQuoteSummary {
  quoteType: string;
  inputWethWei: bigint;
  expectedSolOut: number;
  minSolOut: number;
  etaSeconds: number;
  clientEta: string;
  rawQuote: MayanQuote;
}

export interface ZkMultiLegQuote {
  chain: ZkChainKey;
  recommendedChain: ZkChainKey;
  solInputLamports: bigint;
  usdEstimate: number;
  leg1: DebridgeQuoteResult;
  railgun: RailgunMiddleBreakdown;
  leg2: MayanExitQuoteSummary;
  estimatedNetSolOut: number;
  minNetSolOut: number;
  minPpoiStandbySecs: number;
  recommendedJitterSecs: number;
  totalEstimatedSecs: number;
  warning?: string;
}

/**
 * Pure integer math for Railgun's middle leg:
 *   1. Reserve gas in entryEOA (0.0005 ETH Arb / 0.004 ETH Eth) so Unshield-to-Origin always works.
 *   2. 0.25% Railgun shield fee.
 *   3. Optional 3-12% residual WETH hold kept in user's 0zk vault.
 *   4. 0.25% Railgun single-unshield fee (0.50% total protocol fee) + Broadcaster gas estimate.
 */
export function computeRailgunMiddle(
  chain: ZkChainKey,
  ethLandedWei: bigint,
  residualPct: number,
  broadcasterGasOverrideWei?: bigint,
): RailgunMiddleBreakdown {
  if (!Number.isInteger(residualPct) || residualPct < 0 || residualPct > 25) {
    throw new Error(`Invalid residual WETH hold percentage: ${residualPct}%`);
  }
  const cfg = ZK_CHAINS[chain];
  const gasReserveKeptWei = cfg.gasReserveWei;
  if (ethLandedWei <= gasReserveKeptWei) {
    throw new Error(
      `Bridge output (${formatEther(ethLandedWei)} ETH) is too small to cover the ${formatEther(gasReserveKeptWei)} ETH ${cfg.label} recovery gas reserve.`,
    );
  }
  const shieldableWei = ethLandedWei - gasReserveKeptWei;
  const shieldFeeWei = (shieldableWei * RAILGUN_SHIELD_FEE_BPS) / BPS_DENOM;
  const netShieldedWethWei = shieldableWei - shieldFeeWei;
  const residualWethWei = (netShieldedWethWei * BigInt(residualPct)) / 100n;
  const unshieldGrossWethWei = netShieldedWethWei - residualWethWei;
  const unshieldFeeWei = (unshieldGrossWethWei * RAILGUN_UNSHIELD_FEE_BPS) / BPS_DENOM;
  const broadcasterGasWei = broadcasterGasOverrideWei ?? cfg.estimatedBroadcasterGasWei;
  if (unshieldGrossWethWei <= unshieldFeeWei + broadcasterGasWei) {
    throw new Error(
      `Amount after ${residualPct}% residual hold and ${cfg.label} Railgun fees is below the Broadcaster gas floor (${formatEther(broadcasterGasWei)} ETH). Increase input or use Arbitrum.`,
    );
  }
  const netExitWethWei = unshieldGrossWethWei - unshieldFeeWei - broadcasterGasWei;
  return {
    chain,
    ethLandedWei,
    gasReserveKeptWei,
    shieldableWei,
    shieldFeeWei,
    netShieldedWethWei,
    residualPct,
    residualWethWei,
    unshieldGrossWethWei,
    unshieldFeeWei,
    broadcasterGasWei,
    broadcasterGasSource: broadcasterGasOverrideWei !== undefined ? "live_waku" : "estimated",
    netExitWethWei,
    totalProtocolFeeWei: shieldFeeWei + unshieldFeeWei,
    totalProtocolFeeBps: Number(RAILGUN_TOTAL_FEE_BPS),
  };
}

/** Builds the deBridge DLN query URL for either quote preview or live create-tx. */
export function buildDebridgeUrl(params: {
  mode: "quote" | "create-tx";
  chain: ZkChainKey;
  srcLamports: bigint;
  dstRecipient?: string;
  srcOrderAuthority?: string;
  dstOrderAuthority?: string;
}): string {
  const cfg = ZK_CHAINS[params.chain];
  const qs = new URLSearchParams({
    srcChainId: String(DEBRIDGE_SOLANA_CHAIN_ID),
    srcChainTokenIn: DEBRIDGE_SOLANA_NATIVE,
    srcChainTokenInAmount: params.srcLamports.toString(),
    dstChainId: String(cfg.chainId),
    dstChainTokenOut: EVM_NATIVE_TOKEN,
    dstChainTokenOutAmount: "auto",
    prependOperatingExpenses: "true",
  });
  if (params.mode === "create-tx") {
    if (!params.dstRecipient || !params.srcOrderAuthority || !params.dstOrderAuthority) {
      throw new Error("deBridge create-tx requires dstRecipient, srcOrderAuthority, and dstOrderAuthority.");
    }
    qs.set("dstChainTokenOutRecipient", params.dstRecipient);
    qs.set("srcChainOrderAuthorityAddress", params.srcOrderAuthority);
    qs.set("dstChainOrderAuthorityAddress", params.dstOrderAuthority);
  }
  return `${DEBRIDGE_API_BASE}/dln/order/${params.mode}?${qs.toString()}`;
}

interface RawDebridgeResponse {
  estimation?: {
    srcChainTokenIn?: {
      amount?: string;
      approximateOperatingExpense?: string;
      approximateUsdValue?: number;
    };
    dstChainTokenOut?: {
      amount?: string;
      recommendedAmount?: string;
      approximateUsdValue?: number;
    };
    recommendedSlippage?: number;
  };
  order?: {
    approximateFulfillmentDelay?: number;
  };
  orderId?: string;
  tx?: {
    data?: string;
  };
  errorMessage?: string;
  errorId?: string;
}

/** Default non-sensitive preview addresses used strictly for read-only Relay quote estimation before wallet connect. */
const RELAY_PREVIEW_SOL_USER = "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j";
const RELAY_PREVIEW_EVM_RECIPIENT = "0x1111111111111111111111111111111111111111";

interface RawRelayQuoteResponse {
  requestId?: string;
  steps?: {
    id?: string;
    kind?: string;
    requestId?: string;
    items?: {
      status?: string;
      data?: RelaySolanaStepData;
      check?: { endpoint?: string; method?: string };
    }[];
  }[];
  fees?: {
    relayer?: { amount?: string; amountUsd?: string };
    gas?: { amount?: string; amountUsd?: string };
  };
  details?: {
    currencyIn?: { amount?: string; amountUsd?: string };
    currencyOut?: { amount?: string; minimumAmount?: string; amountUsd?: string };
    timeEstimate?: number;
  };
  message?: string;
  errorCode?: string;
}

export interface FetchRelayLeg1Params {
  chain: ZkChainKey;
  srcLamports: bigint;
  userSolAddress?: string;
  recipientEvmAddress?: string;
}

/** Builds the Relay Protocol POST body for Solana SOL -> Arbitrum/Ethereum native ETH. */
export function buildRelayQuoteBody(params: FetchRelayLeg1Params) {
  const cfg = ZK_CHAINS[params.chain];
  return {
    user: params.userSolAddress || RELAY_PREVIEW_SOL_USER,
    recipient: params.recipientEvmAddress || RELAY_PREVIEW_EVM_RECIPIENT,
    originChainId: RELAY_SOLANA_CHAIN_ID,
    destinationChainId: cfg.chainId,
    originCurrency: RELAY_SOLANA_NATIVE,
    destinationCurrency: EVM_NATIVE_TOKEN,
    amount: params.srcLamports.toString(),
    tradeType: "EXACT_INPUT" as const,
  };
}

/**
 * Primary Leg 1 bridge: Relay Protocol (`POST https://api.relay.link/quote/v2`, no API key required).
 * Returns exact native ETH output + Solana deposit instructions + `/intents/status/v3` check endpoint.
 */
export async function fetchRelayLeg1(
  params: FetchRelayLeg1Params,
  fetchImpl: typeof fetch = fetch,
): Promise<Leg1QuoteResult> {
  const body = buildRelayQuoteBody(params);
  const resp = await fetchImpl(`${RELAY_API_BASE}/quote/v2`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await resp.json().catch(() => ({}))) as RawRelayQuoteResponse;
  const outAmt = data.details?.currencyOut?.amount;
  if (!resp.ok || !outAmt) {
    throw new Error(data.message || data.errorCode || `Relay Protocol HTTP ${resp.status}`);
  }
  const depositStep = data.steps?.find((s) => s.kind === "transaction") ?? data.steps?.[0];
  const firstItem = depositStep?.items?.[0];
  const relayRequestId = data.requestId || depositStep?.requestId;
  const relayCheckEndpoint = firstItem?.check?.endpoint || (relayRequestId ? `/intents/status/v3?requestId=${encodeURIComponent(relayRequestId)}` : undefined);

  return {
    bridge: "relay",
    chain: params.chain,
    srcLamportsIn: BigInt(data.details?.currencyIn?.amount ?? params.srcLamports.toString()),
    srcOperatingExpenseLamports: 0n,
    srcUsdValue: Number(data.details?.currencyIn?.amountUsd ?? 0),
    dstEthOutWei: BigInt(outAmt),
    dstUsdValue: Number(data.details?.currencyOut?.amountUsd ?? 0),
    recommendedSlippageBps: 50,
    etaSeconds: Math.max(1, Number(data.details?.timeEstimate ?? 3)),
    relayRequestId,
    relayCheckEndpoint,
    relayStepData: firstItem?.data,
  };
}

/** Polls Relay Protocol intent execution status (`GET https://api.relay.link/intents/status/v3?requestId=...`). */
export async function fetchRelayIntentStatus(
  requestId: string,
  checkEndpoint?: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ status: string; fulfilled: boolean }> {
  const path =
    checkEndpoint && checkEndpoint.startsWith("/")
      ? checkEndpoint
      : `/intents/status/v3?requestId=${encodeURIComponent(requestId)}`;
  const resp = await fetchImpl(`${RELAY_API_BASE}${path}`, { method: "GET" });
  if (!resp.ok) throw new Error(`Relay status HTTP ${resp.status}`);
  const data = (await resp.json()) as { status?: string };
  const status = String(data.status ?? "pending").toLowerCase();
  const fulfilled = status === "success" || status === "completed";
  return { status, fulfilled };
}

/**
 * Selects the optimal Leg 1 quote:
 *   - Primary: Relay Protocol (lowest fees on Arbitrum & small/mid transfers, ~1-4s ETA, zero op surcharge).
 *   - Automatic fallback to deBridge DLN if Relay is unavailable OR if deBridge yields strictly more
 *     net ETH per SOL spent on Ethereum Mainnet transfers.
 */
export async function selectBestLeg1Quote(params: {
  mode: "quote" | "create-tx";
  chain: ZkChainKey;
  srcLamports: bigint;
  userSolAddress?: string;
  recipientEvmAddress?: string;
  fetchRelayImpl?: (p: FetchRelayLeg1Params) => Promise<Leg1QuoteResult>;
  fetchDebridgeImpl?: (p: Parameters<typeof buildDebridgeUrl>[0]) => Promise<Leg1QuoteResult>;
}): Promise<Leg1QuoteResult> {
  const relayFn = params.fetchRelayImpl ?? ((p) => fetchRelayLeg1(p));
  const debridgeFn = params.fetchDebridgeImpl ?? ((p) => fetchDebridgeLeg1(p));

  const callDebridge = () =>
    debridgeFn({
      mode: params.mode,
      chain: params.chain,
      srcLamports: params.srcLamports,
      ...(params.mode === "create-tx"
        ? {
            dstRecipient: params.recipientEvmAddress,
            srcOrderAuthority: params.userSolAddress,
            dstOrderAuthority: params.recipientEvmAddress,
          }
        : {}),
    }).then((q) => ({ ...q, bridge: "debridge" as const }));

  const callRelay = () =>
    relayFn({
      chain: params.chain,
      srcLamports: params.srcLamports,
      userSolAddress: params.userSolAddress,
      recipientEvmAddress: params.recipientEvmAddress,
    }).then((q) => ({ ...q, bridge: "relay" as const }));

  // On Ethereum Mainnet, compare Relay vs deBridge in parallel and auto-pick whichever gives higher net ETH per SOL spent.
  if (params.chain === "ethereum") {
    const [relayRes, debridgeRes] = await Promise.allSettled([callRelay(), callDebridge()]);
    if (relayRes.status === "fulfilled" && debridgeRes.status === "fulfilled") {
      const r = relayRes.value;
      const d = debridgeRes.value;
      // Compare effective ETH output per lamport spent (accounting for deBridge's prepended operating expense)
      const rScore = r.dstEthOutWei * d.srcLamportsIn;
      const dScore = d.dstEthOutWei * r.srcLamportsIn;
      return dScore > rScore ? d : r;
    }
    if (relayRes.status === "fulfilled") return relayRes.value;
    if (debridgeRes.status === "fulfilled") return debridgeRes.value;
    throw relayRes.reason instanceof Error ? relayRes.reason : new Error(String(relayRes.reason));
  }

  // On Arbitrum (default), use Relay Protocol primary and fall back cleanly to deBridge DLN if Relay fails.
  try {
    return await callRelay();
  } catch {
    return await callDebridge();
  }
}

/**
 * Compiles Relay Protocol's returned Solana deposit step (`instructions` + `addressLookupTableAddresses`)
 * into a serialized v0 VersionedTransaction ready for Wallet Standard `signAndSend`.
 */
export async function buildRelaySolanaVersionedTx(
  stepData: RelaySolanaStepData,
  feePayerSolAddress: string,
  solanaRpcUrl: string,
): Promise<Uint8Array> {
  if (stepData.serializedTransaction) {
    return hexToUint8Array(stepData.serializedTransaction);
  }
  if (!stepData.instructions || stepData.instructions.length === 0) {
    throw new Error("Relay Protocol returned no Solana deposit instructions.");
  }

  const web3 = await import("@solana/web3.js");
  const connection = new web3.Connection(solanaRpcUrl, "confirmed");
  const payerKey = new web3.PublicKey(feePayerSolAddress);

  const instructions = stepData.instructions.map(
    (ix) =>
      new web3.TransactionInstruction({
        programId: new web3.PublicKey(ix.programId),
        keys: ix.keys.map((k) => ({
          pubkey: new web3.PublicKey(k.pubkey),
          isSigner: k.isSigner,
          isWritable: k.isWritable,
        })),
        data: Buffer.from(hexToUint8Array(ix.data)),
      }),
  );

  const altAccounts: import("@solana/web3.js").AddressLookupTableAccount[] = [];
  for (const addr of stepData.addressLookupTableAddresses ?? []) {
    const res = await connection.getAddressLookupTable(new web3.PublicKey(addr));
    if (res.value) altAccounts.push(res.value);
  }

  const { blockhash } = await connection.getLatestBlockhash("confirmed");
  const msgV0 = new web3.TransactionMessage({
    payerKey,
    recentBlockhash: blockhash,
    instructions,
  }).compileToV0Message(altAccounts);

  const vtx = new web3.VersionedTransaction(msgV0);
  return vtx.serialize();
}

export async function fetchDebridgeLeg1(
  params: Parameters<typeof buildDebridgeUrl>[0],
  fetchImpl: typeof fetch = fetch,
): Promise<DebridgeQuoteResult> {
  const url = buildDebridgeUrl(params);
  const resp = await fetchImpl(url, { method: "GET" });
  const data = (await resp.json().catch(() => ({}))) as RawDebridgeResponse;
  if (!resp.ok || !data.estimation?.dstChainTokenOut?.amount) {
    throw new Error(
      data.errorMessage || data.errorId || `deBridge DLN HTTP ${resp.status}`,
    );
  }
  const srcIn = data.estimation.srcChainTokenIn;
  const dstOut = data.estimation.dstChainTokenOut;
  const dstWeiStr = dstOut.recommendedAmount || dstOut.amount || "0";
  return {
    bridge: "debridge",
    chain: params.chain,
    srcLamportsIn: BigInt(srcIn?.amount ?? params.srcLamports.toString()),
    srcOperatingExpenseLamports: BigInt(srcIn?.approximateOperatingExpense ?? "0"),
    srcUsdValue: Number(srcIn?.approximateUsdValue ?? 0),
    dstEthOutWei: BigInt(dstWeiStr),
    dstUsdValue: Number(dstOut.approximateUsdValue ?? 0),
    recommendedSlippageBps: Math.round(Number(data.estimation.recommendedSlippage ?? 0.5) * 100),
    etaSeconds: Number(data.order?.approximateFulfillmentDelay ?? 20),
    orderId: data.orderId,
    txDataHex: data.tx?.data,
  };
}

export async function fetchDebridgeOrderStatus(
  orderId: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ status: string; fulfilled: boolean }> {
  const resp = await fetchImpl(`${DEBRIDGE_API_BASE}/dln/order/${encodeURIComponent(orderId)}/status`);
  if (!resp.ok) throw new Error(`deBridge status HTTP ${resp.status}`);
  const data = (await resp.json()) as { status?: string };
  const status = String(data.status ?? "Unknown");
  const fulfilled = status === "Fulfilled" || status === "SentUnlock" || status === "ClaimedUnlock";
  return { status, fulfilled };
}

/** Fetches Leg 2 Mayan Swift quote (Arbitrum/Ethereum WETH or USDC -> Solana SOL). */
export async function fetchMayanLeg2Quote(params: {
  chain: ZkChainKey;
  amountInWei: bigint;
  fromTokenAddress?: string;
  destinationAddress?: string;
  refundAddress?: string;
}): Promise<MayanExitQuoteSummary> {
  const cfg = ZK_CHAINS[params.chain];
  const { fetchQuote } = await import("@mayanfinance/swap-sdk");
  const quotes = await fetchQuote(
    {
      amountIn64: params.amountInWei.toString(),
      fromToken: params.fromTokenAddress ?? cfg.wethAddress,
      fromChain: cfg.mayanChainName,
      toToken: MAYAN_SOLANA_NATIVE,
      toChain: "solana",
      slippageBps: "auto",
      ...(params.destinationAddress ? { destinationAddress: params.destinationAddress } : {}),
      ...(params.refundAddress ? { refundAddress: params.refundAddress } : {}),
      swapperAddress: cfg.relayAdapt,
    },
    {
      swift: true,
      mctp: true,
      gasless: false,
      onlyDirect: false,
      blink: false,
    },
  );
  if (!quotes || quotes.length === 0) {
    throw new Error(`Mayan Swift returned no exit quotes on ${cfg.label}.`);
  }
  const preferred = quotes.find((q) => q.type === "SWIFT") ?? quotes[0];
  return {
    quoteType: preferred.type,
    inputWethWei: params.amountInWei,
    expectedSolOut: Number(preferred.expectedAmountOut),
    minSolOut: Number(preferred.minAmountOut),
    etaSeconds: Number(preferred.etaSeconds ?? preferred.eta ?? 15),
    clientEta: preferred.clientEta || `${Math.round(Number(preferred.etaSeconds ?? 15))}s`,
    rawQuote: preferred,
  };
}

export interface EstimateZkQuoteInput {
  chain: ZkChainKey;
  solLamports: bigint;
  residualPct: number;
  broadcasterGasOverrideWei?: bigint;
  userSolAddress?: string;
  destinationAddress?: string;
  refundAddress?: string;
  fetchRelayImpl?: (p: FetchRelayLeg1Params) => Promise<Leg1QuoteResult>;
  fetchDebridgeImpl?: (p: Parameters<typeof buildDebridgeUrl>[0]) => Promise<DebridgeQuoteResult>;
  fetchMayanImpl?: (p: Parameters<typeof fetchMayanLeg2Quote>[0]) => Promise<MayanExitQuoteSummary>;
}

/**
 * Pure client-side multi-leg quote aggregator:
 *   Relay Protocol (primary) / deBridge DLN (fallback) -> Railgun -> Mayan Swift
 */
export async function estimateZkMultiLegQuote(input: EstimateZkQuoteInput): Promise<ZkMultiLegQuote> {
  if (input.solLamports <= 0n) throw new Error("Enter a positive SOL amount.");
  const mayanFn = input.fetchMayanImpl ?? fetchMayanLeg2Quote;

  // Back-compat: if a test only injects fetchDebridgeImpl without fetchRelayImpl, call deBridge directly.
  const leg1 =
    input.fetchDebridgeImpl && !input.fetchRelayImpl
      ? await input.fetchDebridgeImpl({
          mode: "quote",
          chain: input.chain,
          srcLamports: input.solLamports,
        })
      : await selectBestLeg1Quote({
          mode: "quote",
          chain: input.chain,
          srcLamports: input.solLamports,
          userSolAddress: input.userSolAddress,
          fetchRelayImpl: input.fetchRelayImpl,
          fetchDebridgeImpl: input.fetchDebridgeImpl,
        });

  const usdEstimate = leg1.srcUsdValue || leg1.dstUsdValue || 0;
  const recommendedChain = recommendZkChain(usdEstimate);
  const railgun = computeRailgunMiddle(
    input.chain,
    leg1.dstEthOutWei,
    input.residualPct,
    input.broadcasterGasOverrideWei,
  );
  const leg2 = await mayanFn({
    chain: input.chain,
    amountInWei: railgun.netExitWethWei,
    destinationAddress: input.destinationAddress,
    refundAddress: input.refundAddress,
  });

  const recommendedJitterSecs = sampleRecommendedJitterSecs();
  const warning =
    recommendedChain === "ethereum" && input.chain === "arbitrum"
      ? "Route size >= $5,000: Ethereum mainnet Railgun offers a deeper anonymity set than Arbitrum."
      : undefined;

  return {
    chain: input.chain,
    recommendedChain,
    solInputLamports: input.solLamports,
    usdEstimate,
    leg1,
    railgun,
    leg2,
    estimatedNetSolOut: leg2.expectedSolOut,
    minNetSolOut: leg2.minSolOut,
    minPpoiStandbySecs: PPOI_MIN_STANDBY_SECS,
    recommendedJitterSecs,
    totalEstimatedSecs: leg1.etaSeconds + PPOI_MIN_STANDBY_SECS + recommendedJitterSecs + leg2.etaSeconds,
    warning,
  };
}

export interface ExecuteZkLeg1Params {
  chain: ZkChainKey;
  solLamports: bigint;
  residualPct: number;
  solDestination: string;
  /** Optional 1-3 destination wallets with CSPRNG split weights summing to 10,000 bps. */
  solDestinations?: { address: string; shareBps: number }[];
  solanaRpcUrl?: string;
  wallet: StdWallet;
  account: StdAccount;
  onStatus?: (msg: string, route: ZkRouteRecord) => void;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * End-to-end browser Leg 1 execution:
 *   1. Allocate isolated entryEOA (m/44'/60'/0'/0/i) & exitRecoveryEOA (m/44'/60'/1'/0/i) + Railgun 0zk wallet.
 *   2. Persist crash-safe route in IndexedDB BEFORE signing.
 *   3. Call deBridge create-tx (recipient & authority = entryEOA) -> sign via Phantom/Solflare Wallet Standard.
 *   4. Poll deBridge status + Arbitrum/Ethereum entryEOA ETH balance until funds arrive.
 *   5. Automatically run populateShieldBaseToken (ETH - gasReserve -> 0zk WETH) from entryEOA and track PPOI.
 */
export async function executeZkLeg1(params: ExecuteZkLeg1Params): Promise<ZkRouteRecord> {
  const vault = getUnlockedZkVault();
  if (!vault) throw new Error("Unlock your ZK Vault first before starting a ZK Private Route.");

  const cfg = ZK_CHAINS[params.chain];
  const { railgunWalletId, railgunAddress } = await ensureRailgunWallet(
    vault.railgunEncryptionKey,
    vault.mnemonic,
    vault.railgunWalletId,
  );
  const keyset = await allocateRouteKeyset();
  const now = Math.floor(Date.now() / 1000);

  const route: ZkRouteRecord = {
    id: csprngRouteId(),
    chain: params.chain,
    routeIndex: keyset.routeIndex,
    createdAtUnix: now,
    updatedAtUnix: now,
    phase: "created",
    ppoiStatus: "none",
    solSender: params.account.address,
    solDestination: params.solDestination,
    solDestinations:
      params.solDestinations && params.solDestinations.length > 0
        ? params.solDestinations
        : [{ address: params.solDestination, shareBps: 10_000 }],
    solAmountLamports: params.solLamports.toString(),
    entryEoaAddress: keyset.entryWallet.address,
    exitRecoveryEoaAddress: keyset.exitRecoveryWallet.address,
    railgunAddress,
    residualPct: params.residualPct,
    gasReserveWei: cfg.gasReserveWei.toString(),
  };

  // Crash-safety: persist route BEFORE requesting signature or broadcasting anything.
  await saveZkRoute(route);
  params.onStatus?.("Fetching Relay Protocol / deBridge Leg 1 Solana transaction…", route);

  try {
    const leg1Tx = await selectBestLeg1Quote({
      mode: "create-tx",
      chain: params.chain,
      srcLamports: params.solLamports,
      userSolAddress: params.account.address,
      recipientEvmAddress: keyset.entryWallet.address,
    });
    const bridgeName = leg1Tx.bridge === "debridge" ? "deBridge DLN" : "Relay Protocol";
    route.leg1Bridge = leg1Tx.bridge ?? "relay";
    route.relayRequestId = leg1Tx.relayRequestId;
    route.debridgeOrderId = leg1Tx.orderId;
    route.expectedEthOutWei = leg1Tx.dstEthOutWei.toString();
    await saveZkRoute(route);

    let txBytes: Uint8Array;
    if (route.leg1Bridge === "relay") {
      if (!leg1Tx.relayStepData) {
        throw new Error("Relay Protocol returned no Solana deposit step.");
      }
      const rpcUrl =
        params.solanaRpcUrl ||
        (typeof location !== "undefined" && location.protocol === "https:"
          ? `${location.origin}/api/rpc`
          : "https://api.mainnet-beta.solana.com");
      params.onStatus?.("Building Relay Solana v0 transaction…", route);
      txBytes = await buildRelaySolanaVersionedTx(leg1Tx.relayStepData, params.account.address, rpcUrl);
    } else {
      if (!leg1Tx.txDataHex) {
        throw new Error("deBridge create-tx returned no Solana transaction payload.");
      }
      txBytes = hexToUint8Array(leg1Tx.txDataHex);
    }

    params.onStatus?.(`Approve ${bridgeName} Solana transaction in wallet…`, route);
    const sigBytes = await signAndSend(params.wallet, params.account, txBytes, "solana:mainnet");
    route.solanaTxSig = base58Encode(sigBytes);
    route.phase = "debridge_submitted";
    await saveZkRoute(route);

    params.onStatus?.(`Leg 1 sent via ${bridgeName} (${route.solanaTxSig.slice(0, 8)}…). Waiting for ETH on ${cfg.label}…`, route);

    // Poll Relay/deBridge intent status + entryEOA balance until ETH clears gas reserve.
    const pollMs = params.pollIntervalMs ?? 5_000;
    const maxAttempts = params.maxPollAttempts ?? 120; // up to 10 minutes
    let landed = false;
    for (let i = 0; i < maxAttempts; i++) {
      const bal = await getEvmNativeBalance(params.chain, route.entryEoaAddress).catch(() => 0n);
      if (bal > cfg.gasReserveWei) {
        landed = true;
        break;
      }
      if (route.leg1Bridge === "relay" && route.relayRequestId) {
        const st = await fetchRelayIntentStatus(route.relayRequestId, leg1Tx.relayCheckEndpoint).catch(() => null);
        if (st?.fulfilled) {
          const recheck = await getEvmNativeBalance(params.chain, route.entryEoaAddress).catch(() => 0n);
          if (recheck > cfg.gasReserveWei) {
            landed = true;
            break;
          }
        }
      } else if (route.debridgeOrderId) {
        const st = await fetchDebridgeOrderStatus(route.debridgeOrderId).catch(() => null);
        if (st?.fulfilled) {
          const recheck = await getEvmNativeBalance(params.chain, route.entryEoaAddress).catch(() => 0n);
          if (recheck > cfg.gasReserveWei) {
            landed = true;
            break;
          }
        }
      }
      await sleep(pollMs);
    }

    if (!landed) {
      throw new Error(
        `Timed out waiting for ${bridgeName} ETH on ${cfg.label} entryEOA ${route.entryEoaAddress}. Use Vault → ZK Recovery to resume or sweep once landed.`,
      );
    }

    route.phase = "eth_landed";
    await saveZkRoute(route);
    return await shieldAndTrackZkRoute(route.id, railgunWalletId, params.onStatus);
  } catch (err) {
    route.phase = "failed";
    route.lastError = err instanceof Error ? err.message : String(err);
    await saveZkRoute(route);
    throw err;
  }
}

/**
 * Resumable Step 3 of Leg 1: executes populateShieldBaseToken from entryEOA into 0zk WETH
 * (always retaining GAS_RESERVE_WEI in entryEOA) and begins tracking PPOI standby.
 */
export async function shieldAndTrackZkRoute(
  routeId: string,
  railgunWalletIdOverride?: string,
  onStatus?: (msg: string, route: ZkRouteRecord) => void,
): Promise<ZkRouteRecord> {
  const vault = getUnlockedZkVault();
  if (!vault) throw new Error("Unlock your ZK Vault first.");
  const route = await loadZkRoute(routeId);
  if (!route) throw new Error(`ZK route ${routeId} not found.`);

  const cfg = ZK_CHAINS[route.chain];
  let railgunWalletId = railgunWalletIdOverride ?? vault.railgunWalletId;
  if (!railgunWalletId) {
    const info = await ensureRailgunWallet(vault.railgunEncryptionKey, vault.mnemonic);
    railgunWalletId = info.railgunWalletId;
  }

  if (!route.shieldTxHash) {
    route.phase = "shielding";
    await saveZkRoute(route);
    onStatus?.(`Shielding ETH into Railgun 0zk on ${cfg.label} (keeping ${formatEther(cfg.gasReserveWei)} ETH recovery gas)…`, route);

    const res = await shieldEntryEoaEth(
      route.chain,
      vault.mnemonic,
      route.routeIndex,
      route.railgunAddress,
    );
    const now = Math.floor(Date.now() / 1000);
    route.shieldTxHash = res.shieldTxHash;
    route.shieldedWei = res.shieldedWei.toString();
    route.phase = "ppoi_standby";
    route.ppoiStatus = "pending_standby";
    route.ppoiStandbyUntilUnix = now + PPOI_MIN_STANDBY_SECS;
    route.recommendedExitAfterUnix = now + PPOI_MIN_STANDBY_SECS + sampleRecommendedJitterSecs();
    // Pre-compute and persist staggered multi-chunk exit schedule in IndexedDB
    const netShieldedAfterFee = res.shieldedWei - (res.shieldedWei * RAILGUN_SHIELD_FEE_BPS) / BPS_DENOM;
    const residualWei = (netShieldedAfterFee * BigInt(route.residualPct)) / 100n;
    const totalExitGross = netShieldedAfterFee - residualWei;
    const dests =
      route.solDestinations && route.solDestinations.length > 0
        ? route.solDestinations
        : [{ address: route.solDestination, shareBps: 10_000 }];
    if (totalExitGross > 0n) {
      route.exitChunks = planStaggeredExitChunks(
        totalExitGross,
        dests,
        route.ppoiStandbyUntilUnix,
      );
    }
    route.lastError = undefined;
    await saveZkRoute(route);
  }

  onStatus?.("Refreshing Railgun PPOI status…", route);
  return refreshZkRoutePpoi(route.id, railgunWalletId);
}

/** Refreshes live Railgun PPOI status for a persisted route and promotes to ready_for_exit when Spendable. */
export async function refreshZkRoutePpoi(
  routeId: string,
  railgunWalletIdOverride?: string,
): Promise<ZkRouteRecord> {
  const vault = getUnlockedZkVault();
  if (!vault) throw new Error("Unlock your ZK Vault first.");
  const route = await loadZkRoute(routeId);
  if (!route) throw new Error(`ZK route ${routeId} not found.`);

  const walletId = railgunWalletIdOverride ?? vault.railgunWalletId;
  if (!walletId) throw new Error("Railgun wallet not initialized yet.");

  const summary = await syncZkBalancesAndPpoi(route.chain, walletId);
  route.ppoiStatus = summary.ppoiStatus;
  if (summary.ppoiStatus === "spendable" && route.phase === "ppoi_standby") {
    route.phase = "ready_for_exit";
  }
  if (route.exitChunks && summary.ppoiStatus === "spendable") {
    const now = Math.floor(Date.now() / 1000);
    for (const c of route.exitChunks) {
      if (c.status === "pending_ppoi" || c.status === "waiting_timer") {
        c.status = now >= c.releaseAfterUnix ? "ready" : "waiting_timer";
      }
    }
  }
  await saveZkRoute(route);
  return route;
}

// ============================================================================
// Phase 2 Leg 2 Exit: Gasless Waku Broadcaster + RelayAdapt -> Mayan Swift
// ============================================================================

export type RelayAdaptMayanExitInput = Omit<AtomicRelayAdaptMayanInput, "wethAddress" | "grossUnshieldWethWei"> & {
  unshieldTokenAddress: string;
  unshieldAmountWei: bigint;
  mayanValueWei?: bigint;
};

export type RelayAdaptMayanExitPlan = AtomicRelayAdaptMayanPlan;

/**
 * Pure builder for the atomic 3-call RelayAdapt -> Mayan Swift exit:
 *   Call 1: WETH.approve(mayanForwarder, exactNetWeth)
 *   Call 2: MayanForwarder swap calldata (refundAddress = exitRecoveryEOA)
 *   Call 3: WETH.approve(mayanForwarder, 0n)
 */
export function buildRelayAdaptMayanExitCalldata(
  input: RelayAdaptMayanExitInput,
): RelayAdaptMayanExitPlan {
  return buildAtomicRelayAdaptMayanCalls({
    chain: input.chain,
    ppoiStatus: input.ppoiStatus,
    entryEoaAddress: input.entryEoaAddress,
    exitRecoveryEoaAddress: input.exitRecoveryEoaAddress,
    wethAddress: input.unshieldTokenAddress,
    grossUnshieldWethWei: input.unshieldAmountWei,
    mayanForwarderAddress: input.mayanForwarderAddress,
    mayanSwapCalldata: input.mayanSwapCalldata,
  });
}

/**
 * Live Phase 2 Leg 2 Gasless Exit via Waku Broadcaster + Railgun RelayAdapt -> Mayan Swift.
 * Never signs or broadcasts from entryEOA.
 */
export async function executeRailgunToMayanExit(
  routeId: string,
  chunkIndex = 0,
  onProgress?: (pct: number, status: string) => void,
): Promise<GaslessExitExecutionResult> {
  return executeGaslessRailgunMayanExit({
    routeId,
    chunkIndex,
    onProgress,
  });
}
