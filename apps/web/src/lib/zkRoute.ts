// Pure client-side Multi-Leg ZK Private Route engine:
//   Leg 1:  deBridge DLN (Solana SOL -> Arbitrum / Ethereum native ETH to fresh entryEOA)
//   Middle: Railgun (0.25% shield -> 1h PPOI standby + jitter -> optional 3-12% residual WETH -> 0.25% unshield)
//   Leg 2:  Mayan Swift (Arbitrum / Ethereum WETH -> Solana SOL via RelayAdapt, refundAddress = exitRecoveryEOA)
//
// 100% browser-side, zero Neat servers, zero custody, CSPRNG jitter only.

import { Interface, formatEther, isAddress, type ContractTransaction } from "ethers";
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
  type ZkPpoiStatus,
  type ZkRouteRecord,
} from "../railgun/vault";
import {
  createPrimaryJsonRpcProvider,
  ensureRailgunChainLoaded,
  ensureRailgunWallet,
  getEvmNativeBalance,
  shieldEntryEoaEth,
  syncZkBalancesAndPpoi,
} from "../railgun/engine";

const ERC20_APPROVE_IFACE = new Interface([
  "function approve(address spender, uint256 amount) returns (bool)",
]);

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

export interface DebridgeQuoteResult {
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
}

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
  destinationAddress?: string;
  refundAddress?: string;
  fetchDebridgeImpl?: (p: Parameters<typeof buildDebridgeUrl>[0]) => Promise<DebridgeQuoteResult>;
  fetchMayanImpl?: (p: Parameters<typeof fetchMayanLeg2Quote>[0]) => Promise<MayanExitQuoteSummary>;
}

/**
 * Pure client-side multi-leg quote aggregator:
 *   deBridge DLN (SOL -> ETH) -> Railgun (0.25% shield + residual + 0.25% unshield + gas) -> Mayan Swift (WETH -> SOL)
 */
export async function estimateZkMultiLegQuote(input: EstimateZkQuoteInput): Promise<ZkMultiLegQuote> {
  if (input.solLamports <= 0n) throw new Error("Enter a positive SOL amount.");
  const debridgeFn = input.fetchDebridgeImpl ?? ((p) => fetchDebridgeLeg1(p));
  const mayanFn = input.fetchMayanImpl ?? fetchMayanLeg2Quote;

  const leg1 = await debridgeFn({
    mode: "quote",
    chain: input.chain,
    srcLamports: input.solLamports,
  });

  const usdEstimate = leg1.srcUsdValue || leg1.dstUsdValue || 0;
  const recommendedChain = recommendZkChain(usdEstimate);
  const railgun = computeRailgunMiddle(input.chain, leg1.dstEthOutWei, input.residualPct);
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
    solAmountLamports: params.solLamports.toString(),
    entryEoaAddress: keyset.entryWallet.address,
    exitRecoveryEoaAddress: keyset.exitRecoveryWallet.address,
    railgunAddress,
    residualPct: params.residualPct,
    gasReserveWei: cfg.gasReserveWei.toString(),
  };

  // Crash-safety: persist route BEFORE requesting signature or broadcasting anything.
  await saveZkRoute(route);
  params.onStatus?.("Fetching deBridge DLN Solana transaction…", route);

  try {
    const leg1Tx = await fetchDebridgeLeg1({
      mode: "create-tx",
      chain: params.chain,
      srcLamports: params.solLamports,
      dstRecipient: keyset.entryWallet.address,
      srcOrderAuthority: params.account.address,
      dstOrderAuthority: keyset.entryWallet.address,
    });
    if (!leg1Tx.txDataHex) {
      throw new Error("deBridge create-tx returned no Solana transaction payload.");
    }
    route.debridgeOrderId = leg1Tx.orderId;
    route.expectedEthOutWei = leg1Tx.dstEthOutWei.toString();
    await saveZkRoute(route);

    params.onStatus?.("Approve Solana transaction in wallet…", route);
    const txBytes = hexToUint8Array(leg1Tx.txDataHex);
    const sigBytes = await signAndSend(params.wallet, params.account, txBytes, "solana:mainnet");
    route.solanaTxSig = base58Encode(sigBytes);
    route.phase = "debridge_submitted";
    await saveZkRoute(route);

    params.onStatus?.(`Leg 1 sent (${route.solanaTxSig.slice(0, 8)}…). Waiting for ETH on ${cfg.label}…`, route);

    // Poll deBridge order status + entryEOA balance until ETH clears gas reserve.
    const pollMs = params.pollIntervalMs ?? 5_000;
    const maxAttempts = params.maxPollAttempts ?? 120; // up to 10 minutes
    let landed = false;
    for (let i = 0; i < maxAttempts; i++) {
      const bal = await getEvmNativeBalance(params.chain, route.entryEoaAddress).catch(() => 0n);
      if (bal > cfg.gasReserveWei) {
        landed = true;
        break;
      }
      if (route.debridgeOrderId) {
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
        `Timed out waiting for deBridge ETH on ${cfg.label} entryEOA ${route.entryEoaAddress}. Use Vault → ZK Recovery to resume or sweep once landed.`,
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
  await saveZkRoute(route);
  return route;
}

// ============================================================================
// Phase 2 Leg 2 Exit Scaffold: Railgun RelayAdapt -> Approve -> Mayan Swift
// ============================================================================

export interface RelayAdaptMayanExitInput {
  chain: ZkChainKey;
  ppoiStatus: ZkPpoiStatus;
  entryEoaAddress: string;
  exitRecoveryEoaAddress: string;
  unshieldTokenAddress: string;
  unshieldAmountWei: bigint;
  mayanForwarderAddress: string;
  mayanSwapCalldata: string;
  mayanValueWei?: bigint;
}

export interface RelayAdaptMayanExitPlan {
  chain: ZkChainKey;
  relayAdaptContract: string;
  refundAddress: string;
  unshieldERC20Amounts: { tokenAddress: string; amount: bigint }[];
  crossContractCalls: ContractTransaction[];
}

/**
 * Pure, unit-testable builder for the Phase 2 RelayAdapt cross-contract call sequence:
 *   Step 1 (inside RelayAdapt): unshield WETH/USDC from Railgun 0zk -> RelayAdapt
 *   Step 2 (cross-contract call 0): ERC20.approve(mayanForwarder, unshieldAmountWei)
 *   Step 3 (cross-contract call 1): MayanSwift forwarder swap calldata (refundAddress = exitRecoveryEOA)
 *
 * Enforces:
 * - PPOI MUST be "spendable" before building exit calls.
 * - exitRecoveryEoaAddress MUST strictly differ from entryEoaAddress so expired Mayan orders
 *   never refund back to RelayAdapt or link back to entryEOA.
 */
export function buildRelayAdaptMayanExitCalldata(
  input: RelayAdaptMayanExitInput,
): RelayAdaptMayanExitPlan {
  if (input.ppoiStatus !== "spendable") {
    throw new Error(
      `Exit blocked: Railgun PPOI status is "${input.ppoiStatus}". Wait until PPOI marks funds Spendable (or use Unshield to Origin).`,
    );
  }
  if (!isAddress(input.entryEoaAddress) || !isAddress(input.exitRecoveryEoaAddress)) {
    throw new Error("Invalid entry or exit recovery EVM address.");
  }
  if (input.entryEoaAddress.toLowerCase() === input.exitRecoveryEoaAddress.toLowerCase()) {
    throw new Error("Privacy & recovery invariant violated: exitRecoveryEOA must differ from entryEOA.");
  }
  if (!isAddress(input.unshieldTokenAddress) || !isAddress(input.mayanForwarderAddress)) {
    throw new Error("Invalid unshield token or Mayan forwarder address.");
  }
  if (input.unshieldAmountWei <= 0n) {
    throw new Error("Unshield exit amount must be positive.");
  }
  if (!input.mayanSwapCalldata || !input.mayanSwapCalldata.startsWith("0x") || input.mayanSwapCalldata.length < 10) {
    throw new Error("Invalid Mayan Swift calldata.");
  }

  const cfg = ZK_CHAINS[input.chain];
  const approveData = ERC20_APPROVE_IFACE.encodeFunctionData("approve", [
    input.mayanForwarderAddress,
    input.unshieldAmountWei,
  ]);

  const crossContractCalls: ContractTransaction[] = [
    {
      to: input.unshieldTokenAddress,
      data: approveData,
      value: 0n,
    },
    {
      to: input.mayanForwarderAddress,
      data: input.mayanSwapCalldata,
      value: input.mayanValueWei ?? 0n,
    },
  ];

  return {
    chain: input.chain,
    relayAdaptContract: cfg.relayAdapt,
    refundAddress: input.exitRecoveryEoaAddress,
    unshieldERC20Amounts: [
      { tokenAddress: input.unshieldTokenAddress, amount: input.unshieldAmountWei },
    ],
    crossContractCalls,
  };
}

export interface ExecuteRailgunExitResult {
  routeId: string;
  status: "ready_for_broadcaster_exit";
  plan: RelayAdaptMayanExitPlan;
  mayanQuote: MayanExitQuoteSummary;
  note: string;
}

/**
 * Phase 2 Leg 2 Exit entry point (`Ready for Broadcaster Exit` once PPOI marks tokens Spendable):
 *   1. Asserts PPOI === "spendable" and distinct exitRecoveryEOA.
 *   2. Fetches a fresh Mayan Swift quote and builds EVM tx payload with refundAddress = exitRecoveryEOA.
 *   3. Constructs the exact RelayAdapt cross-contract call sequence (`unshield -> approve -> MayanSwift`).
 *   4. Returns the verified RelayAdapt exit plan ready for Waku Broadcaster proof & relay submission.
 */
export async function executeRailgunToMayanExit(
  routeId: string,
  exitAmountWeiOverride?: bigint,
): Promise<ExecuteRailgunExitResult> {
  const vault = getUnlockedZkVault();
  if (!vault) throw new Error("Unlock your ZK Vault first.");
  const route = await loadZkRoute(routeId);
  if (!route) throw new Error(`ZK route ${routeId} not found.`);
  if (route.ppoiStatus !== "spendable") {
    throw new Error(
      `Route is not Spendable yet (current PPOI: ${route.ppoiStatus}). Wait for 1h PPOI standby or use Unshield to Origin.`,
    );
  }

  await ensureRailgunChainLoaded(route.chain);
  const cfg = ZK_CHAINS[route.chain];
  const shieldedWei = BigInt(route.shieldedWei ?? "0");
  const residualWei = (shieldedWei * BigInt(route.residualPct)) / 100n;
  const exitAmountWei = exitAmountWeiOverride ?? (shieldedWei - residualWei);
  if (exitAmountWei <= 0n) throw new Error("No spendable WETH available for exit after residual hold.");

  const mayanQuote = await fetchMayanLeg2Quote({
    chain: route.chain,
    amountInWei: exitAmountWei,
    destinationAddress: route.solDestination,
    refundAddress: route.exitRecoveryEoaAddress,
  });

  const { getSwapFromEvmTxPayload } = await import("@mayanfinance/swap-sdk");
  const evmProvider = createPrimaryJsonRpcProvider(route.chain);
  const txPayload = await getSwapFromEvmTxPayload(
    mayanQuote.rawQuote,
    cfg.relayAdapt, // swapperAddress = Railgun RelayAdapt contract
    route.solDestination,
    null,
    cfg.relayAdapt, // signerAddress
    cfg.chainId,
    null,
    null,
    {
      evmProvider,
      allowBlinkEvmDirectTransfer: false,
      refundAddress: route.exitRecoveryEoaAddress,
      swiftRefundAddress: route.exitRecoveryEoaAddress,
    },
  );

  const forwarderTo = String(txPayload.to ?? "");
  const swapData = String(txPayload.data ?? "");
  const swapValue = txPayload.value !== undefined && txPayload.value !== null ? BigInt(txPayload.value.toString()) : 0n;

  const plan = buildRelayAdaptMayanExitCalldata({
    chain: route.chain,
    ppoiStatus: route.ppoiStatus,
    entryEoaAddress: route.entryEoaAddress,
    exitRecoveryEoaAddress: route.exitRecoveryEoaAddress,
    unshieldTokenAddress: cfg.wethAddress,
    unshieldAmountWei: exitAmountWei,
    mayanForwarderAddress: forwarderTo,
    mayanSwapCalldata: swapData,
    mayanValueWei: swapValue,
  });

  return {
    routeId: route.id,
    status: "ready_for_broadcaster_exit",
    plan,
    mayanQuote,
    note: `RelayAdapt calldata built (${plan.crossContractCalls.length} calls, refundAddress=${route.exitRecoveryEoaAddress}). Ready for Railgun Waku Broadcaster submission.`,
  };
}
