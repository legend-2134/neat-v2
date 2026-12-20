// Pure client-side Multi-Leg ZK Private Route engine:
//   Leg 1:  deBridge DLN (Solana SOL -> Arbitrum / Ethereum native ETH to fresh entryEOA)
//   Middle: Railgun (0.25% shield -> 1h PPOI standby + jitter -> optional 3-12% residual WETH -> 0.25% unshield)
//   Leg 2:  Mayan Swift (Arbitrum / Ethereum WETH -> Solana SOL via RelayAdapt, refundAddress = exitRecoveryEOA)
//
// 100% browser-side, zero Neat servers, zero custody, CSPRNG jitter only.

import { formatEther } from "ethers";
import type { Quote as MayanQuote } from "@mayanfinance/swap-sdk";
import { base58Encode, base64ToBytes } from "../base58";
import { validateAssetAddress } from "../thor-assets";
import { signAndSend, type StdAccount, type StdWallet } from "../wallet";
import {
  BPS_DENOM,
  DEBRIDGE_API_BASE,
  DEBRIDGE_SOLANA_CHAIN_ID,
  DEBRIDGE_SOLANA_NATIVE,
  EVM_NATIVE_TOKEN,
  LIFI_API_BASE,
  LIFI_DENY_MAYAN_BRIDGES,
  LIFI_SOLANA_CHAIN,
  LIFI_SOLANA_NATIVE,
  MAYAN_SOLANA_NATIVE,
  NEAR_1CLICK_API_BASE,
  PPOI_MIN_STANDBY_SECS,
  RAILGUN_SHIELD_FEE_BPS,
  RAILGUN_TOTAL_FEE_BPS,
  RAILGUN_UNSHIELD_FEE_BPS,
  RESIDUAL_MAX_PCT,
  RESIDUAL_MIN_PCT,
  ZK_CHAINS,
  recommendZkChain,
  resolveNeatMayanFeeConfig,
  type NeatFeeConfig,
  type NeatMayanChainReferrers,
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

export type Leg1BridgeProvider = "oneclick" | "lifi" | "debridge";

export interface DebridgeQuoteResult {
  bridge?: Leg1BridgeProvider;
  /** Human-readable underlying bridge label when routed via LI.FI (e.g. "Relay", "NearIntents", "Across"). */
  bridgeToolName?: string;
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
  /** Base64-encoded Solana transaction returned by LI.FI (`transactionRequest.data`). */
  lifiTxBase64?: string;
  /** Solana deposit address returned by NEAR Intents 1Click when `dry: false`. */
  oneClickDepositAddress?: string;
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
  neatFee: NeatFeeConfig;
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

/** Default non-sensitive preview addresses used strictly for read-only quote estimation before wallet connect. */
const LIFI_PREVIEW_SOL_ADDRESS = "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j";
const LIFI_PREVIEW_EVM_ADDRESS = "0x1111111111111111111111111111111111111111";

// ---------------------------------------------------------------------------
// Direct Keyless NEAR Intents 1Click (https://1click.chaindefuser.com)
// ---------------------------------------------------------------------------

interface OneClickTokenEntry {
  assetId: string;
  blockchain: string;
  symbol: string;
  decimals: number;
  contractAddress?: string;
}

export interface OneClickAssetIds {
  sol: string;
  arbitrum: string;
  ethereum: string;
}

let cachedOneClickAssets: OneClickAssetIds | null = null;
let oneClickAssetsPromise: Promise<OneClickAssetIds> | null = null;

/** Resets cached 1Click token map (used in tests). */
export function resetOneClickTokenCache(): void {
  cachedOneClickAssets = null;
  oneClickAssetsPromise = null;
}

/** Resolves and caches exact native SOL / Arbitrum ETH / Ethereum ETH assetIds from GET /v0/tokens. */
export async function resolveOneClickAssetIds(
  fetchImpl: typeof fetch = fetch,
): Promise<OneClickAssetIds> {
  if (cachedOneClickAssets) return cachedOneClickAssets;
  if (oneClickAssetsPromise && fetchImpl === fetch) return oneClickAssetsPromise;

  const task = (async () => {
    const resp = await fetchImpl(`${NEAR_1CLICK_API_BASE}/tokens`, { method: "GET" });
    if (!resp.ok) throw new Error(`NEAR 1Click /v0/tokens HTTP ${resp.status}`);
    const tokens = (await resp.json()) as OneClickTokenEntry[];
    const sol = tokens.find(
      (t) => t.blockchain === "sol" && t.symbol === "SOL" && !t.contractAddress,
    );
    const arb = tokens.find(
      (t) => t.blockchain === "arb" && t.symbol === "ETH" && !t.contractAddress,
    );
    const eth = tokens.find(
      (t) => t.blockchain === "eth" && t.symbol === "ETH" && !t.contractAddress,
    );
    if (!sol?.assetId || !arb?.assetId || !eth?.assetId) {
      throw new Error("NEAR 1Click /v0/tokens missing native SOL/Arbitrum/Ethereum assetIds.");
    }
    const resolved: OneClickAssetIds = {
      sol: sol.assetId,
      arbitrum: arb.assetId,
      ethereum: eth.assetId,
    };
    if (fetchImpl === fetch) cachedOneClickAssets = resolved;
    return resolved;
  })();

  if (fetchImpl === fetch) {
    oneClickAssetsPromise = task.catch((err) => {
      oneClickAssetsPromise = null;
      throw err;
    });
    return oneClickAssetsPromise;
  }
  return task;
}

export interface FetchOneClickLeg1Params {
  chain: ZkChainKey;
  srcLamports: bigint;
  dry: boolean;
  recipientEvmAddress?: string;
  refundSolAddress?: string;
}

interface RawOneClickQuoteResponse {
  quote?: {
    amountIn?: string;
    amountInUsd?: string;
    amountOut?: string;
    amountOutUsd?: string;
    timeEstimate?: number;
    depositAddress?: string;
  };
  message?: string;
}

/** Builds the exact keyless POST https://1click.chaindefuser.com/v0/quote request body. */
export function buildOneClickQuoteBody(
  params: FetchOneClickLeg1Params,
  assets: OneClickAssetIds,
  nowMs = Date.now(),
) {
  return {
    dry: params.dry,
    swapType: "EXACT_INPUT" as const,
    slippageTolerance: 100,
    originAsset: assets.sol,
    destinationAsset: assets[params.chain],
    amount: params.srcLamports.toString(),
    depositType: "ORIGIN_CHAIN" as const,
    recipient: params.recipientEvmAddress || LIFI_PREVIEW_EVM_ADDRESS,
    recipientType: "DESTINATION_CHAIN" as const,
    refundTo: params.refundSolAddress || LIFI_PREVIEW_SOL_ADDRESS,
    refundType: "ORIGIN_CHAIN" as const,
    deadline: new Date(nowMs + 15 * 60_000).toISOString(),
  };
}

/**
 * Direct keyless NEAR Intents 1Click Leg 1 quote (`POST https://1click.chaindefuser.com/v0/quote`,
 * zero API key, zero aggregator surcharge). Validates Solana `depositAddress` when `dry === false`.
 */
export async function fetchOneClickLeg1(
  params: FetchOneClickLeg1Params,
  fetchImpl: typeof fetch = fetch,
  assetsOverride?: OneClickAssetIds,
): Promise<Leg1QuoteResult> {
  const assets = assetsOverride ?? (await resolveOneClickAssetIds(fetchImpl));
  const body = buildOneClickQuoteBody(params, assets);
  const resp = await fetchImpl(`${NEAR_1CLICK_API_BASE}/quote`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = (await resp.json().catch(() => ({}))) as RawOneClickQuoteResponse;
  const q = data.quote;
  if (!resp.ok || !q?.amountOut) {
    throw new Error(data.message || `NEAR 1Click HTTP ${resp.status}`);
  }
  const depositAddress = q.depositAddress?.trim();
  if (!params.dry) {
    if (!depositAddress || validateAssetAddress("SOL", depositAddress) !== null) {
      throw new Error(`NEAR 1Click returned invalid Solana depositAddress: "${depositAddress ?? ""}"`);
    }
  }
  return {
    bridge: "oneclick",
    bridgeToolName: "Direct",
    chain: params.chain,
    srcLamportsIn: BigInt(q.amountIn ?? params.srcLamports.toString()),
    srcOperatingExpenseLamports: 0n,
    srcUsdValue: Number(q.amountInUsd ?? 0),
    dstEthOutWei: BigInt(q.amountOut),
    dstUsdValue: Number(q.amountOutUsd ?? 0),
    recommendedSlippageBps: 100,
    etaSeconds: Math.max(1, Math.round(Number(q.timeEstimate ?? 20))),
    oneClickDepositAddress: depositAddress,
  };
}

/** Polls NEAR Intents 1Click deposit execution status (`GET https://1click.chaindefuser.com/v0/status?depositAddress=...`). */
export async function fetchOneClickStatus(
  depositAddress: string,
  fetchImpl: typeof fetch = fetch,
): Promise<{ status: string; fulfilled: boolean }> {
  const qs = new URLSearchParams({ depositAddress });
  const resp = await fetchImpl(`${NEAR_1CLICK_API_BASE}/status?${qs.toString()}`, { method: "GET" });
  if (!resp.ok) throw new Error(`NEAR 1Click status HTTP ${resp.status}`);
  const data = (await resp.json()) as { status?: string };
  const status = String(data.status ?? "PENDING_DEPOSIT").toUpperCase();
  const fulfilled = status === "SUCCESS";
  return { status, fulfilled };
}

/** Builds a standard native SOL SystemProgram.transfer wire transaction for NEAR 1Click depositAddress. */
export async function buildNativeSolTransferTx(
  fromSolAddress: string,
  toSolAddress: string,
  lamports: bigint,
  solanaRpcUrl: string,
): Promise<Uint8Array> {
  if (validateAssetAddress("SOL", fromSolAddress) !== null) {
    throw new Error("Invalid source Solana wallet address.");
  }
  if (validateAssetAddress("SOL", toSolAddress) !== null) {
    throw new Error("Invalid destination Solana depositAddress.");
  }
  if (lamports <= 0n || lamports > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("Invalid SOL transfer lamports amount.");
  }
  const web3 = await import("@solana/web3.js");
  const connection = new web3.Connection(solanaRpcUrl, "confirmed");
  const { blockhash } = await connection.getLatestBlockhash("confirmed");
  const tx = new web3.Transaction({
    feePayer: new web3.PublicKey(fromSolAddress),
    recentBlockhash: blockhash,
  }).add(
    web3.SystemProgram.transfer({
      fromPubkey: new web3.PublicKey(fromSolAddress),
      toPubkey: new web3.PublicKey(toSolAddress),
      lamports: Number(lamports),
    }),
  );
  return tx.serialize({ requireAllSignatures: false, verifySignatures: false });
}

interface RawLifiQuoteResponse {
  tool?: string;
  toolDetails?: { key?: string; name?: string };
  action?: { fromAmount?: string };
  estimate?: {
    fromAmount?: string;
    fromAmountUSD?: string;
    toAmount?: string;
    toAmountMin?: string;
    toAmountUSD?: string;
    executionDuration?: number;
  };
  transactionRequest?: {
    data?: string;
  };
  message?: string;
}

export interface FetchLifiLeg1Params {
  chain: ZkChainKey;
  srcLamports: bigint;
  fromSolAddress?: string;
  toEvmAddress?: string;
}

/**
 * Builds the keyless LI.FI quote URL (`GET https://li.quest/v1/quote`) with strict
 * `denyBridges=mayan` (plus all LI.FI Mayan variants) so Leg 1 stays strictly disjoint
 * from Leg 2 Mayan SWIFT.
 */
export function buildLifiQuoteUrl(params: FetchLifiLeg1Params): string {
  const cfg = ZK_CHAINS[params.chain];
  const qs = new URLSearchParams({
    fromChain: LIFI_SOLANA_CHAIN,
    toChain: String(cfg.chainId),
    fromToken: LIFI_SOLANA_NATIVE,
    toToken: EVM_NATIVE_TOKEN,
    fromAmount: params.srcLamports.toString(),
    fromAddress: params.fromSolAddress || LIFI_PREVIEW_SOL_ADDRESS,
    toAddress: params.toEvmAddress || LIFI_PREVIEW_EVM_ADDRESS,
  });
  for (const denied of LIFI_DENY_MAYAN_BRIDGES) {
    qs.append("denyBridges", denied);
  }
  return `${LIFI_API_BASE}/quote?${qs.toString()}`;
}

/**
 * Keyless LI.FI Leg 1 quote (`GET https://li.quest/v1/quote`, zero API keys, zero backend).
 * Hard-rejects any response whose selected tool is Mayan to preserve Leg 1 / Leg 2 bridge disjointness.
 */
export async function fetchLifiLeg1(
  params: FetchLifiLeg1Params,
  fetchImpl: typeof fetch = fetch,
): Promise<Leg1QuoteResult> {
  const url = buildLifiQuoteUrl(params);
  const resp = await fetchImpl(url, { method: "GET" });
  const data = (await resp.json().catch(() => ({}))) as RawLifiQuoteResponse;
  const outAmt = data.estimate?.toAmount;
  if (!resp.ok || !outAmt) {
    throw new Error(data.message || `LI.FI HTTP ${resp.status}`);
  }
  const toolKey = String(data.tool ?? "");
  const toolName = String(data.toolDetails?.name ?? toolKey);
  if (/mayan/i.test(toolKey) || /mayan/i.test(toolName)) {
    throw new Error(`Disjointness guard rejected LI.FI Mayan bridge "${toolName || toolKey}" on Leg 1.`);
  }

  return {
    bridge: "lifi",
    bridgeToolName: toolName || "Disjoint",
    chain: params.chain,
    srcLamportsIn: BigInt(data.action?.fromAmount ?? data.estimate?.fromAmount ?? params.srcLamports.toString()),
    srcOperatingExpenseLamports: 0n,
    srcUsdValue: Number(data.estimate?.fromAmountUSD ?? 0),
    dstEthOutWei: BigInt(outAmt),
    dstUsdValue: Number(data.estimate?.toAmountUSD ?? 0),
    recommendedSlippageBps: 50,
    etaSeconds: Math.max(1, Math.round(Number(data.estimate?.executionDuration ?? 20))),
    lifiTxBase64: data.transactionRequest?.data,
  };
}

/** Polls keyless LI.FI cross-chain transfer status (`GET https://li.quest/v1/status?txHash=...`). */
export async function fetchLifiStatus(
  txHash: string,
  chain: ZkChainKey,
  fetchImpl: typeof fetch = fetch,
): Promise<{ status: string; fulfilled: boolean }> {
  const cfg = ZK_CHAINS[chain];
  const qs = new URLSearchParams({
    txHash,
    fromChain: LIFI_SOLANA_CHAIN,
    toChain: String(cfg.chainId),
  });
  const resp = await fetchImpl(`${LIFI_API_BASE}/status?${qs.toString()}`, { method: "GET" });
  if (!resp.ok) throw new Error(`LI.FI status HTTP ${resp.status}`);
  const data = (await resp.json()) as { status?: string; substatus?: string };
  const status = String(data.status ?? "PENDING").toUpperCase();
  const fulfilled = status === "DONE";
  return { status, fulfilled };
}

/**
 * 3-Way Parallel Keyless Leg 1 Auto-Router:
 * Queries NEAR Intents 1Click (direct), LI.FI (`denyBridges=mayan,...`), and deBridge DLN
 * concurrently via `Promise.allSettled` and automatically picks whichever returns the highest
 * net Arbitrum/Ethereum ETH output per total SOL spent.
 */
export async function selectBestLeg1Quote(params: {
  mode: "quote" | "create-tx";
  chain: ZkChainKey;
  srcLamports: bigint;
  userSolAddress?: string;
  recipientEvmAddress?: string;
  fetchOneClickImpl?: (p: FetchOneClickLeg1Params) => Promise<Leg1QuoteResult>;
  fetchLifiImpl?: (p: FetchLifiLeg1Params) => Promise<Leg1QuoteResult>;
  fetchDebridgeImpl?: (p: Parameters<typeof buildDebridgeUrl>[0]) => Promise<Leg1QuoteResult>;
}): Promise<Leg1QuoteResult> {
  const oneClickFn = params.fetchOneClickImpl ?? ((p) => fetchOneClickLeg1(p));
  const lifiFn = params.fetchLifiImpl ?? ((p) => fetchLifiLeg1(p));
  const debridgeFn = params.fetchDebridgeImpl ?? ((p) => fetchDebridgeLeg1(p));

  // Always dry-quote 1Click during the parallel race so we never allocate an unused depositAddress;
  // executeZkLeg1 re-calls 1Click with dry: false ONLY if 1Click wins the race.
  const callOneClick = () =>
    oneClickFn({
      chain: params.chain,
      srcLamports: params.srcLamports,
      dry: true,
      recipientEvmAddress: params.recipientEvmAddress,
      refundSolAddress: params.userSolAddress,
    }).then((q) => ({ ...q, bridge: "oneclick" as const }));

  const callLifi = () =>
    lifiFn({
      chain: params.chain,
      srcLamports: params.srcLamports,
      fromSolAddress: params.userSolAddress,
      toEvmAddress: params.recipientEvmAddress,
    }).then((q) => ({ ...q, bridge: "lifi" as const }));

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

  const results = await Promise.allSettled([callOneClick(), callLifi(), callDebridge()]);
  const fulfilled: Leg1QuoteResult[] = [];
  let firstError: unknown;
  for (const r of results) {
    if (r.status === "fulfilled" && r.value.dstEthOutWei > 0n && r.value.srcLamportsIn > 0n) {
      fulfilled.push(r.value);
    } else if (r.status === "rejected" && firstError === undefined) {
      firstError = r.reason;
    }
  }
  if (fulfilled.length === 0) {
    throw firstError instanceof Error ? firstError : new Error(String(firstError ?? "All Leg 1 bridges unavailable."));
  }
  // Pick highest exact net ETH output per total lamport spent (cross-multiplied to avoid float precision loss).
  return fulfilled.reduce((best, cur) =>
    cur.dstEthOutWei * best.srcLamportsIn > best.dstEthOutWei * cur.srcLamportsIn ? cur : best,
  );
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

/** Fetches Leg 2 Mayan Swift quote (Arbitrum/Ethereum WETH or USDC -> Solana SOL) with optional tiered Neat referrers. */
export async function fetchMayanLeg2Quote(params: {
  chain: ZkChainKey;
  amountInWei: bigint;
  fromTokenAddress?: string;
  destinationAddress?: string;
  refundAddress?: string;
  referrers?: NeatMayanChainReferrers;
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
      ...(params.referrers ? { referrers: params.referrers } : {}),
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
  neatFeeEnvOverride?: { evm?: string; sol?: string };
  fetchOneClickImpl?: (p: FetchOneClickLeg1Params) => Promise<Leg1QuoteResult>;
  fetchLifiImpl?: (p: FetchLifiLeg1Params) => Promise<Leg1QuoteResult>;
  fetchDebridgeImpl?: (p: Parameters<typeof buildDebridgeUrl>[0]) => Promise<DebridgeQuoteResult>;
  fetchMayanImpl?: (p: Parameters<typeof fetchMayanLeg2Quote>[0]) => Promise<MayanExitQuoteSummary>;
}

/**
 * Pure client-side multi-leg quote aggregator:
 *   3-Way Keyless Leg 1 (NEAR 1Click vs LI.FI vs deBridge DLN) -> Railgun -> Mayan Swift (with tiered Neat referrers)
 */
export async function estimateZkMultiLegQuote(input: EstimateZkQuoteInput): Promise<ZkMultiLegQuote> {
  if (input.solLamports <= 0n) throw new Error("Enter a positive SOL amount.");
  const mayanFn = input.fetchMayanImpl ?? fetchMayanLeg2Quote;

  // Back-compat: if a test only injects fetchDebridgeImpl without other Leg 1 mocks, call deBridge directly.
  const leg1 =
    input.fetchDebridgeImpl && !input.fetchLifiImpl && !input.fetchOneClickImpl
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
          fetchOneClickImpl: input.fetchOneClickImpl,
          fetchLifiImpl: input.fetchLifiImpl,
          fetchDebridgeImpl: input.fetchDebridgeImpl,
        });

  const usdEstimate = leg1.srcUsdValue || leg1.dstUsdValue || 0;
  const recommendedChain = recommendZkChain(usdEstimate);
  const neatFee = resolveNeatMayanFeeConfig(usdEstimate, input.neatFeeEnvOverride);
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
    referrers: neatFee.mayanReferrers,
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
    neatFee,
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
  params.onStatus?.("Racing keyless NEAR 1Click, LI.FI & deBridge DLN for best Leg 1 rate…", route);

  try {
    let leg1Tx = await selectBestLeg1Quote({
      mode: "create-tx",
      chain: params.chain,
      srcLamports: params.solLamports,
      userSolAddress: params.account.address,
      recipientEvmAddress: keyset.entryWallet.address,
    });
    const bridge = leg1Tx.bridge ?? "oneclick";
    route.leg1Bridge = bridge;
    route.usdEstimate = leg1Tx.srcUsdValue || leg1Tx.dstUsdValue || 0;

    let txBytes: Uint8Array;
    let bridgeName: string;
    if (bridge === "oneclick") {
      bridgeName = "NEAR 1Click (Direct)";
      params.onStatus?.("Allocating fresh NEAR 1Click Solana deposit address…", route);
      leg1Tx = await fetchOneClickLeg1({
        chain: params.chain,
        srcLamports: params.solLamports,
        dry: false,
        recipientEvmAddress: keyset.entryWallet.address,
        refundSolAddress: params.account.address,
      });
      const depositAddress = leg1Tx.oneClickDepositAddress;
      if (!depositAddress || validateAssetAddress("SOL", depositAddress) !== null) {
        throw new Error("NEAR 1Click returned an invalid Solana depositAddress.");
      }
      route.oneClickDepositAddress = depositAddress;
      route.expectedEthOutWei = leg1Tx.dstEthOutWei.toString();
      await saveZkRoute(route);

      const rpcUrl =
        params.solanaRpcUrl ||
        (typeof location !== "undefined" && location.protocol === "https:"
          ? `${location.origin}/api/rpc`
          : "https://api.mainnet-beta.solana.com");
      params.onStatus?.("Building native SOL deposit transfer…", route);
      txBytes = await buildNativeSolTransferTx(
        params.account.address,
        depositAddress,
        leg1Tx.srcLamportsIn,
        rpcUrl,
      );
    } else if (bridge === "lifi") {
      bridgeName = `LI.FI (${leg1Tx.bridgeToolName || "Disjoint"})`;
      route.lifiToolName = leg1Tx.bridgeToolName;
      route.expectedEthOutWei = leg1Tx.dstEthOutWei.toString();
      await saveZkRoute(route);
      if (!leg1Tx.lifiTxBase64) {
        throw new Error("LI.FI returned no Solana transaction payload.");
      }
      txBytes = base64ToBytes(leg1Tx.lifiTxBase64);
    } else {
      bridgeName = "deBridge DLN";
      route.debridgeOrderId = leg1Tx.orderId;
      route.expectedEthOutWei = leg1Tx.dstEthOutWei.toString();
      await saveZkRoute(route);
      if (!leg1Tx.txDataHex) {
        throw new Error("deBridge create-tx returned no Solana transaction payload.");
      }
      txBytes = hexToUint8Array(leg1Tx.txDataHex);
    }

    params.onStatus?.(`Approve ${bridgeName} Solana transaction in wallet…`, route);
    const sigBytes = await signAndSend(params.wallet, params.account, txBytes, "solana:mainnet", params.solanaRpcUrl);
    route.solanaTxSig = base58Encode(sigBytes);
    route.phase = "debridge_submitted";
    await saveZkRoute(route);

    params.onStatus?.(`Leg 1 sent via ${bridgeName} (${route.solanaTxSig.slice(0, 8)}…). Waiting for ETH on ${cfg.label}…`, route);

    // Poll 1Click / LI.FI / deBridge status + entryEOA balance until ETH clears gas reserve.
    const pollMs = params.pollIntervalMs ?? 5_000;
    const maxAttempts = params.maxPollAttempts ?? 120; // up to 10 minutes
    let landed = false;
    for (let i = 0; i < maxAttempts; i++) {
      const bal = await getEvmNativeBalance(params.chain, route.entryEoaAddress).catch(() => 0n);
      if (bal > cfg.gasReserveWei) {
        landed = true;
        break;
      }
      if (route.leg1Bridge === "oneclick" && route.oneClickDepositAddress) {
        const st = await fetchOneClickStatus(route.oneClickDepositAddress).catch(() => null);
        if (st?.fulfilled) {
          const recheck = await getEvmNativeBalance(params.chain, route.entryEoaAddress).catch(() => 0n);
          if (recheck > cfg.gasReserveWei) {
            landed = true;
            break;
          }
        }
      } else if (route.leg1Bridge === "lifi" && route.solanaTxSig) {
        const st = await fetchLifiStatus(route.solanaTxSig, params.chain).catch(() => null);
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
