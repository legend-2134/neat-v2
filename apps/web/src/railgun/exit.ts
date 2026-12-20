// Phase 2 Gasless Railgun RelayAdapt -> Mayan Swift Leg 2 Exit Engine.
//
// 100% browser-side, zero Neat servers, zero entryEOA involvement:
//   1. Strict pre-flight guards (PPOI === "spendable", exitRecoveryEOA !== entryEOA, entryEOA banned).
//   2. Exact post-0.25%-unshield WETH sizing + Waku Broadcaster WETH fee solvency check.
//   3. Fresh non-gasless Mayan SWIFT quote (blink: false, gasless: false) + MayanForwarder payload.
//   4. Atomic 3-call RelayAdapt crossContractCalls:
//        Call 1: WETH.approve(mayanForwarder, exactNetWeth)
//        Call 2: { to: mayanForwarder, data: mayanPayload.data, value: 0n }
//        Call 3: WETH.approve(mayanForwarder, 0n)  // zero residual allowance on shared RelayAdapt
//   5. gasEstimateForUnprovenCrossContractCalls -> calculateBroadcasterFeeERC20Amount ->
//      generateCrossContractCallsProof (streaming %) -> populateProvedCrossContractCalls ->
//      BroadcasterTransaction.create(..., useRelayAdapt: true) -> BroadcasterTransaction.send().
//   6. Persists txHash + nullifiers in IndexedDB and polls Mayan Explorer API until SOL lands
//      or flags refunded so Sweep exitRecoveryEOA surfaces automatically.

import { Interface, isAddress, type ContractTransaction } from "ethers";
import type { Quote as MayanQuote } from "@mayanfinance/swap-sdk";
import type {
  FeeTokenDetails,
  NetworkName as RailgunNetworkName,
  TransactionGasDetails,
} from "@railgun-community/shared-models";
import {
  BPS_DENOM,
  MAYAN_SOLANA_NATIVE,
  RAILGUN_UNSHIELD_FEE_BPS,
  ZK_CHAINS,
  resolveNeatMayanFeeConfig,
  type NeatFeeConfig,
  type NeatMayanChainReferrers,
  type ZkChainKey,
} from "./constants";
import {
  getUnlockedZkVault,
  loadZkRoute,
  saveZkRoute,
  type ZkExitChunk,
  type ZkPpoiStatus,
} from "./vault";
import {
  createEvmFailoverProvider,
  createPrimaryJsonRpcProvider,
  ensureRailgunChainLoaded,
  ensureRailgunWallet,
  syncZkBalancesAndPpoi,
} from "./engine";
import {
  broadcastProvedRelayAdaptTx,
  findBestWethBroadcaster,
  markBroadcasterFailed,
} from "./broadcaster";
import type { ZkMultiLegQuote } from "../lib/zkRoute";

const ERC20_APPROVE_IFACE = new Interface([
  "function approve(address spender, uint256 amount) returns (bool)",
]);

export const MAYAN_EXPLORER_API_BASE = "https://explorer-api.mayan.finance/v3";

/** Conservative minimum gas limit for RelayAdapt unshield + approve + MayanForwarder + approve(0). */
export const RELAY_ADAPT_MIN_GAS_LIMIT: Record<ZkChainKey, bigint> = {
  arbitrum: 2_200_000n,
  ethereum: 1_200_000n,
};

/** Rejection-sampled CSPRNG integer in [min, max] inclusive. */
function csprngInt(min: number, max: number): number {
  if (min >= max) return min;
  const span = max - min + 1;
  const limit = Math.floor(0x1_0000_0000 / span) * span;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return min + (buf[0] % span);
  }
}

/**
 * HARD SECURITY INVARIANT:
 * entryEOA MUST NEVER sign, broadcast, refund, or appear anywhere in a Leg 2 exit path.
 */
export function assertNoEntryEoaInLeg2(
  entryEoaAddress: string,
  candidates: Record<string, string | undefined>,
): void {
  if (!entryEoaAddress) throw new Error("entryEOA address is required for Leg 2 isolation check.");
  const entryLower = entryEoaAddress.trim().toLowerCase();
  for (const [role, addr] of Object.entries(candidates)) {
    if (addr && addr.trim().toLowerCase() === entryLower) {
      throw new Error(
        `SECURITY ABORT: entryEOA (${entryEoaAddress}) is strictly forbidden in Leg 2 path (${role}).`,
      );
    }
  }
}

/**
 * Computes the exact net WETH that lands in RelayAdapt after Railgun's 0.25% unshield fee.
 * Mirrors Railgun's integer fee deduction: fee = (gross * 25) / 10000, net = gross - fee.
 */
export function computeExactPostUnshieldWeth(grossUnshieldWei: bigint): {
  grossUnshieldWei: bigint;
  unshieldFeeWei: bigint;
  exactNetWethWei: bigint;
} {
  if (grossUnshieldWei <= 0n) {
    throw new Error("Gross unshield WETH amount must be positive.");
  }
  const unshieldFeeWei = (grossUnshieldWei * RAILGUN_UNSHIELD_FEE_BPS) / BPS_DENOM;
  const exactNetWethWei = grossUnshieldWei - unshieldFeeWei;
  if (exactNetWethWei <= 0n) {
    throw new Error("Net WETH after 0.25% Railgun unshield fee must be positive.");
  }
  return { grossUnshieldWei, unshieldFeeWei, exactNetWethWei };
}

/** Verifies that gross unshield + Waku Broadcaster WETH fee fits inside spendable 0zk WETH balance. */
export function assertBroadcasterSolvency(
  spendableWethWei: bigint,
  grossUnshieldWei: bigint,
  broadcasterFeeWei: bigint,
): void {
  if (broadcasterFeeWei < 0n) throw new Error("Invalid negative Broadcaster fee.");
  const totalRequired = grossUnshieldWei + broadcasterFeeWei;
  if (totalRequired > spendableWethWei) {
    throw new Error(
      `Insufficient spendable 0zk WETH: need ${totalRequired.toString()} wei (${grossUnshieldWei.toString()} unshield + ${broadcasterFeeWei.toString()} Broadcaster fee), have ${spendableWethWei.toString()} wei.`,
    );
  }
}

/**
 * Validates that the Leg 2 Mayan quote is strictly a non-gasless SWIFT quote.
 * Rejects BLINK or gasless quotes whenever refundAddress !== swapperAddress (RelayAdapt).
 */
export function assertNonGaslessSwiftQuote(
  quote: Pick<MayanQuote, "type"> & { gasless?: boolean },
  swapperAddress: string,
  refundAddress: string,
): void {
  if (quote.type === "BLINK" || quote.gasless === true) {
    if (swapperAddress.toLowerCase() !== refundAddress.toLowerCase()) {
      throw new Error(
        `Rejected ${quote.type || "gasless"} Mayan quote: gasless/Blink quotes are forbidden when refundAddress (${refundAddress}) differs from RelayAdapt swapper (${swapperAddress}).`,
      );
    }
  }
  if (quote.type !== "SWIFT") {
    throw new Error(`Expected non-gasless Mayan SWIFT quote for RelayAdapt exit, got "${quote.type}".`);
  }
}

export interface AtomicRelayAdaptMayanInput {
  chain: ZkChainKey;
  ppoiStatus: ZkPpoiStatus;
  entryEoaAddress: string;
  exitRecoveryEoaAddress: string;
  wethAddress?: string;
  grossUnshieldWethWei: bigint;
  mayanForwarderAddress: string;
  mayanSwapCalldata: string;
}

export interface AtomicRelayAdaptMayanPlan {
  chain: ZkChainKey;
  relayAdaptContract: string;
  refundAddress: string;
  grossUnshieldWethWei: bigint;
  unshieldFeeWei: bigint;
  exactNetWethWei: bigint;
  unshieldERC20Amounts: { tokenAddress: string; amount: bigint }[];
  crossContractCalls: ContractTransaction[];
}

/**
 * Pure, unit-testable builder for the atomic 3-call RelayAdapt -> Mayan Swift exit:
 *   Call 1: WETH.approve(mayanForwarder, exactNetWethWei)
 *   Call 2: { to: mayanForwarder, data: mayanSwapCalldata, value: 0n }
 *   Call 3: WETH.approve(mayanForwarder, 0n)  // zero residual allowance on shared RelayAdapt
 */
export function buildAtomicRelayAdaptMayanCalls(
  input: AtomicRelayAdaptMayanInput,
): AtomicRelayAdaptMayanPlan {
  if (input.ppoiStatus !== "spendable") {
    throw new Error(
      `Exit blocked: Railgun PPOI status is "${input.ppoiStatus}". Wait until PPOI marks funds Spendable (or use Unshield to Origin).`,
    );
  }
  if (!isAddress(input.entryEoaAddress) || !isAddress(input.exitRecoveryEoaAddress)) {
    throw new Error("Invalid entryEOA or exitRecoveryEOA address.");
  }
  assertNoEntryEoaInLeg2(input.entryEoaAddress, {
    exitRecoveryEoa: input.exitRecoveryEoaAddress,
    mayanForwarder: input.mayanForwarderAddress,
  });

  const cfg = ZK_CHAINS[input.chain];
  const wethAddress = input.wethAddress ?? cfg.wethAddress;
  if (!isAddress(wethAddress) || !isAddress(input.mayanForwarderAddress)) {
    throw new Error("Invalid WETH or MayanForwarder address.");
  }
  if (!input.mayanSwapCalldata || !input.mayanSwapCalldata.startsWith("0x") || input.mayanSwapCalldata.length < 10) {
    throw new Error("Invalid MayanForwarder swap calldata.");
  }

  const { grossUnshieldWethWei, unshieldFeeWei, exactNetWethWei } = (() => {
    const r = computeExactPostUnshieldWeth(input.grossUnshieldWethWei);
    return {
      grossUnshieldWethWei: r.grossUnshieldWei,
      unshieldFeeWei: r.unshieldFeeWei,
      exactNetWethWei: r.exactNetWethWei,
    };
  })();

  const approveExactData = ERC20_APPROVE_IFACE.encodeFunctionData("approve", [
    input.mayanForwarderAddress,
    exactNetWethWei,
  ]);
  const approveZeroData = ERC20_APPROVE_IFACE.encodeFunctionData("approve", [
    input.mayanForwarderAddress,
    0n,
  ]);

  const crossContractCalls: ContractTransaction[] = [
    {
      to: wethAddress,
      data: approveExactData,
      value: 0n,
    },
    {
      to: input.mayanForwarderAddress,
      data: input.mayanSwapCalldata,
      value: 0n,
    },
    {
      to: wethAddress,
      data: approveZeroData,
      value: 0n,
    },
  ];

  return {
    chain: input.chain,
    relayAdaptContract: cfg.relayAdapt,
    refundAddress: input.exitRecoveryEoaAddress,
    grossUnshieldWethWei,
    unshieldFeeWei,
    exactNetWethWei,
    unshieldERC20Amounts: [{ tokenAddress: wethAddress, amount: grossUnshieldWethWei }],
    crossContractCalls,
  };
}

/**
 * Generates CSPRNG uneven basis-point splits summing to 10,000 for 1-3 Solana recipients,
 * deliberately avoiding exact 50/50 or 33/33/34 fingerprints.
 */
export function generateUnevenChunkSplitsBps(count: number): number[] {
  if (!Number.isInteger(count) || count < 1 || count > 3) {
    throw new Error("Staggered ZK exit supports 1 to 3 destination Solana wallets.");
  }
  if (count === 1) return [10_000];
  if (count === 2) {
    // Pick between 34%..46% or 54%..66% (never 50/50)
    const first = csprngInt(0, 1) === 0 ? csprngInt(3400, 4600) : csprngInt(5400, 6600);
    return [first, 10_000 - first];
  }
  // 3 recipients: distinct uneven shares each >= 2000 bps (20%)
  const a = csprngInt(2100, 3100);
  const b = csprngInt(3300, 4400);
  const c = 10_000 - a - b;
  return [a, b, c];
}

/**
 * Builds persisted staggered multi-chunk exit schedule after Leg 1 shielding.
 * Every chunk releases strictly at or after ppoiStandbyUntilUnix, with CSPRNG 25m-75m spacing between chunks.
 */
export function planStaggeredExitChunks(
  totalExitGrossWethWei: bigint,
  destinations: { address: string; shareBps: number }[],
  ppoiStandbyUntilUnix: number,
): ZkExitChunk[] {
  if (destinations.length < 1 || destinations.length > 3) {
    throw new Error("Expected 1 to 3 exit destinations.");
  }
  const sumBps = destinations.reduce((acc, d) => acc + d.shareBps, 0);
  if (sumBps !== 10_000) {
    throw new Error(`Chunk split shares must sum to 10000 bps, got ${sumBps}.`);
  }
  let remaining = totalExitGrossWethWei;
  let cursorUnix = ppoiStandbyUntilUnix + csprngInt(5 * 60, 25 * 60);
  return destinations.map((dest, i) => {
    const isLast = i === destinations.length - 1;
    const chunkWei = isLast
      ? remaining
      : (totalExitGrossWethWei * BigInt(dest.shareBps)) / BPS_DENOM;
    remaining -= chunkWei;
    if (i > 0) {
      cursorUnix += csprngInt(25 * 60, 75 * 60);
    }
    return {
      index: i,
      destinationSol: dest.address,
      shareBps: dest.shareBps,
      grossUnshieldWethWei: chunkWei.toString(),
      releaseAfterUnix: cursorUnix,
      status: "pending_ppoi",
    };
  });
}

/**
 * Cleanly separates true Network & Protocol Fees from Funds Kept in Your Vault
 * ("Still yours — spendable or sweepable anytime") so users never mistake their own
 * residual 0zk WETH or entryEOA gas reserve for a fee.
 */
export interface ZkQuoteClarityBreakdown {
  inputSol: number;
  inputUsd: number;
  estimatedNetSolOut: number;
  minNetSolOut: number;
  /** Funds STILL owned by the user in their local vaults (separated accurately: 0zk residual vs entryEOA gas reserve). */
  keptInVault: {
    residualWethWei: bigint;
    residualPct: number;
    residualSolValue: number;
    residualUsdValue: number;
    entryReserveEthWei: bigint;
    entryReserveSolValue: number;
    entryReserveUsdValue: number;
    totalKeptEthWei: bigint;
    approxSolValue: number;
    approxUsdValue: number;
  };
  /** True non-recoverable network + protocol + bridge fees. */
  actualFees: {
    debridgeOpFeeSol: number;
    railgunProtocolFeeWethWei: bigint;
    broadcasterGasWethWei: bigint;
    neatFeeBps: number;
    neatFeeSol: number;
    neatFeeUsd: number;
    totalFeesSol: number;
    totalFeesUsd: number;
    effectiveFeePct: number;
  };
  totalValuePreservedSol: number;
}

export function computeZkQuoteClarity(quote: ZkMultiLegQuote): ZkQuoteClarityBreakdown {
  const inputSol = Number(quote.solInputLamports) / 1e9;
  const solUsdPrice = inputSol > 0 && quote.usdEstimate > 0 ? quote.usdEstimate / inputSol : 0;
  const ethTotalFromBridge = Number(quote.leg1.dstEthOutWei) / 1e18;
  const solPerEth =
    quote.leg2.inputWethWei > 0n && quote.leg2.expectedSolOut > 0
      ? quote.leg2.expectedSolOut / (Number(quote.leg2.inputWethWei) / 1e18)
      : ethTotalFromBridge > 0
        ? inputSol / ethTotalFromBridge
        : 0;

  const residualSolValue = (Number(quote.railgun.residualWethWei) / 1e18) * solPerEth;
  const residualUsdValue = residualSolValue * solUsdPrice;
  const entryReserveSolValue = (Number(quote.railgun.gasReserveKeptWei) / 1e18) * solPerEth;
  const entryReserveUsdValue = entryReserveSolValue * solUsdPrice;
  const totalKeptEthWei = quote.railgun.residualWethWei + quote.railgun.gasReserveKeptWei;
  const keptSol = residualSolValue + entryReserveSolValue;
  const keptUsd = residualUsdValue + entryReserveUsdValue;

  const totalValuePreservedSol = quote.estimatedNetSolOut + keptSol;
  const debridgeOpFeeSol = Number(quote.leg1.srcOperatingExpenseLamports) / 1e9;
  // Total true fee = (SOL paid including any prepended op expense) - (SOL received + value kept in user vaults)
  const totalSolSpent = Number(quote.leg1.srcLamportsIn) / 1e9;
  const rawFeesSol = Math.max(0, totalSolSpent - totalValuePreservedSol);
  const totalFeesUsd = rawFeesSol * solUsdPrice;
  const effectiveFeePct = totalSolSpent > 0 ? (rawFeesSol / totalSolSpent) * 100 : 0;
  const neatFeeBps = quote.neatFee?.effectiveBps ?? 0;
  const neatFeeSol = neatFeeBps > 0 ? (quote.estimatedNetSolOut * neatFeeBps) / 10_000 : 0;
  const neatFeeUsd = neatFeeSol * solUsdPrice;

  return {
    inputSol,
    inputUsd: quote.usdEstimate,
    estimatedNetSolOut: quote.estimatedNetSolOut,
    minNetSolOut: quote.minNetSolOut,
    keptInVault: {
      residualWethWei: quote.railgun.residualWethWei,
      residualPct: quote.railgun.residualPct,
      residualSolValue,
      residualUsdValue,
      entryReserveEthWei: quote.railgun.gasReserveKeptWei,
      entryReserveSolValue,
      entryReserveUsdValue,
      totalKeptEthWei,
      approxSolValue: keptSol,
      approxUsdValue: keptUsd,
    },
    actualFees: {
      debridgeOpFeeSol,
      railgunProtocolFeeWethWei: quote.railgun.totalProtocolFeeWei,
      broadcasterGasWethWei: quote.railgun.broadcasterGasWei,
      neatFeeBps,
      neatFeeSol,
      neatFeeUsd,
      totalFeesSol: rawFeesSol,
      totalFeesUsd,
      effectiveFeePct,
    },
    totalValuePreservedSol,
  };
}

/**
 * Pure builder guaranteeing byte-for-byte identical Mayan v16.2 `referrers` propagation
 * between `fetchQuote(..., options)` and `getSwapFromEvmTxPayload(..., referrerAddresses, ...)`.
 */
export function buildMayanExitCallParams(input: {
  chain: ZkChainKey;
  exactNetWethWei: bigint;
  destinationSol: string;
  exitRecoveryEoaAddress: string;
  usdEstimate: number;
  neatFeeEnvOverride?: { evm?: string; sol?: string };
}): {
  neatFee: NeatFeeConfig;
  fetchQuoteParams: {
    amountIn64: string;
    fromToken: string;
    fromChain: "arbitrum" | "ethereum";
    toToken: string;
    toChain: "solana";
    slippageBps: "auto";
    swapperAddress: string;
    destinationAddress: string;
    refundAddress: string;
  };
  fetchQuoteOptions: {
    swift: true;
    mctp: false;
    gasless: false;
    onlyDirect: false;
    blink: false;
    referrers?: NeatMayanChainReferrers;
  };
  txPayloadReferrers: NeatMayanChainReferrers | null;
} {
  const cfg = ZK_CHAINS[input.chain];
  const neatFee = resolveNeatMayanFeeConfig(input.usdEstimate, input.neatFeeEnvOverride);
  const referrers = neatFee.mayanReferrers;
  return {
    neatFee,
    fetchQuoteParams: {
      amountIn64: input.exactNetWethWei.toString(),
      fromToken: cfg.wethAddress,
      fromChain: cfg.mayanChainName,
      toToken: MAYAN_SOLANA_NATIVE,
      toChain: "solana",
      slippageBps: "auto",
      swapperAddress: cfg.relayAdapt,
      destinationAddress: input.destinationSol,
      refundAddress: input.exitRecoveryEoaAddress,
    },
    fetchQuoteOptions: {
      swift: true,
      mctp: false,
      gasless: false,
      onlyDirect: false,
      blink: false,
      ...(referrers ? { referrers } : {}),
    },
    txPayloadReferrers: referrers ?? null,
  };
}

export interface MayanExplorerStatus {
  rawStatus: string;
  completed: boolean;
  refunded: boolean;
  destTxHash?: string;
}

/** Polls Mayan Explorer API v3 for a broadcasted EVM RelayAdapt txHash. */
export async function fetchMayanExplorerStatus(
  evmTxHash: string,
  fetchImpl: typeof fetch = fetch,
): Promise<MayanExplorerStatus> {
  const resp = await fetchImpl(
    `${MAYAN_EXPLORER_API_BASE}/swap/trx/${encodeURIComponent(evmTxHash)}`,
    { method: "GET" },
  );
  if (resp.status === 404) {
    return { rawStatus: "INDEXING", completed: false, refunded: false };
  }
  if (!resp.ok) {
    throw new Error(`Mayan explorer HTTP ${resp.status}`);
  }
  const data = (await resp.json()) as {
    status?: string;
    clientStatus?: string;
    fulfillTxHash?: string;
    destTxHash?: string;
  };
  const raw = String(data.clientStatus || data.status || "PENDING").toUpperCase();
  const completed = raw === "COMPLETED" || raw === "SETTLED" || raw === "UNLOCKED";
  const refunded = raw === "REFUNDED" || raw === "EXPIRED" || raw === "CANCELED";
  return {
    rawStatus: raw,
    completed,
    refunded,
    destTxHash: data.fulfillTxHash || data.destTxHash,
  };
}

export interface GaslessExitExecutionResult {
  routeId: string;
  chunkIndex: number;
  txHash: string;
  nullifiers: string[];
  plan: AtomicRelayAdaptMayanPlan;
  broadcasterFeeWethWei: bigint;
  broadcasterRailgunAddress: string;
  mayanStatus: MayanExplorerStatus;
}

/**
 * Full live client-side gasless Leg 2 exit via Waku Broadcaster + Railgun RelayAdapt -> Mayan Swift.
 * Never signs or broadcasts from entryEOA.
 */
export async function executeGaslessRailgunMayanExit(params: {
  routeId: string;
  chunkIndex?: number;
  onProgress?: (pct: number, status: string) => void;
  pollMayanAfterBroadcast?: boolean;
}): Promise<GaslessExitExecutionResult> {
  const vault = getUnlockedZkVault();
  if (!vault) throw new Error("Unlock your ZK Vault first.");
  const route = await loadZkRoute(params.routeId);
  if (!route) throw new Error(`ZK route ${params.routeId} not found.`);

  const chunkIndex = params.chunkIndex ?? 0;
  const chunk = route.exitChunks?.[chunkIndex];
  const destinationSol = chunk?.destinationSol ?? route.solDestination;

  // 1. Strict pre-flight security guards
  if (route.ppoiStatus !== "spendable") {
    throw new Error(
      `Exit blocked: PPOI status is "${route.ppoiStatus}". Wait until tokens are Spendable or use Unshield to Origin.`,
    );
  }
  assertNoEntryEoaInLeg2(route.entryEoaAddress, {
    exitRecoveryEoa: route.exitRecoveryEoaAddress,
    destinationSol,
  });

  const cfg = ZK_CHAINS[route.chain];
  params.onProgress?.(4, `Loading Railgun ${cfg.label} state & verifying Spendable 0zk WETH…`);
  await ensureRailgunChainLoaded(route.chain);
  const { railgunWalletId } = await ensureRailgunWallet(
    vault.railgunEncryptionKey,
    vault.mnemonic,
    vault.railgunWalletId,
  );
  const bal = await syncZkBalancesAndPpoi(route.chain, railgunWalletId);
  route.ppoiStatus = bal.ppoiStatus;
  if (bal.ppoiStatus !== "spendable" || bal.spendableWethWei <= 0n) {
    await saveZkRoute(route);
    throw new Error(
      `Live Railgun balance check shows 0 spendable WETH (PPOI: ${bal.ppoiStatus}). Wait for PPOI confirmation.`,
    );
  }

  // 2. Discover best Waku Broadcaster accepting WETH for RelayAdapt (with failover across up to 3 broadcasters)
  const [walletSdk, models] = await Promise.all([
    import("@railgun-community/wallet"),
    import("@railgun-community/shared-models"),
  ]);
  const networkName: RailgunNetworkName =
    route.chain === "arbitrum" ? models.NetworkName.Arbitrum : models.NetworkName.Ethereum;
  const minGasLimit = RELAY_ADAPT_MIN_GAS_LIMIT[route.chain];
  const triedBroadcasters = new Set<string>();
  const maxBroadcasterAttempts = 3;

  let broadcaster = await findBestWethBroadcaster(route.chain, 12_000, triedBroadcasters);
  const liveFeeData = await createEvmFailoverProvider(route.chain).getFeeData();
  const rawGasPrice = liveFeeData.gasPrice ?? 0n;
  const rawMaxFee = liveFeeData.maxFeePerGas ?? 0n;
  // On Arbitrum, use max(gasPrice, maxFeePerGas, 0.03 gwei) so overallBatchMinGasPrice & fee match Broadcaster EIP-1559 pricing.
  const computeEffectiveGasPrice = (gp: bigint, mf: bigint): bigint => {
    const base = mf > gp ? mf : gp;
    if (route.chain === "arbitrum") {
      const floor = 30_000_000n; // 0.03 gwei
      return base > floor ? base : floor;
    }
    return base > 0n ? base : 15_000_000_000n;
  };
  const estGasPrice = computeEffectiveGasPrice(rawGasPrice, rawMaxFee);
  // Reserve 2.2x of estimated broadcaster fee before sizing Mayan unshield so L2 1.3x multiplier + failover broadcasters always clear solvency.
  const initialFeePerUnitGas = BigInt(broadcaster.tokenFee.feePerUnitGas);
  const initialBroadcasterReserve =
    (initialFeePerUnitGas * minGasLimit * estGasPrice * 220n) / (100n * 1_000_000_000_000_000_000n);

  // Determine gross unshield WETH for this chunk (bounded by spendableWethWei - broadcasterReserve)
  let desiredGrossWei: bigint;
  if (chunk) {
    desiredGrossWei = BigInt(chunk.grossUnshieldWethWei);
  } else {
    const shieldedWei = BigInt(route.shieldedWei ?? bal.spendableWethWei.toString());
    const residualWei = (shieldedWei * BigInt(route.residualPct)) / 100n;
    desiredGrossWei = shieldedWei - residualWei;
  }
  const maxGrossAfterFee = bal.spendableWethWei - initialBroadcasterReserve;
  if (maxGrossAfterFee <= 0n) {
    throw new Error(
      `Spendable 0zk WETH (${bal.spendableWethWei.toString()} wei) cannot cover Waku Broadcaster fee reserve (${initialBroadcasterReserve.toString()} wei).`,
    );
  }
  const grossUnshieldWei = desiredGrossWei <= maxGrossAfterFee ? desiredGrossWei : maxGrossAfterFee;
  const { exactNetWethWei } = computeExactPostUnshieldWeth(grossUnshieldWei);

  // 3. Fetch fresh non-gasless Mayan SWIFT quote for EXACT post-0.25%-unshield net WETH
  //    passing identical tiered Neat `referrers` to both fetchQuote and getSwapFromEvmTxPayload.
  params.onProgress?.(18, "Fetching fresh non-gasless Mayan SWIFT quote for exact net WETH…");
  const { fetchQuote, getSwapFromEvmTxPayload } = await import("@mayanfinance/swap-sdk");
  const mayanCall = buildMayanExitCallParams({
    chain: route.chain,
    exactNetWethWei,
    destinationSol,
    exitRecoveryEoaAddress: route.exitRecoveryEoaAddress,
    usdEstimate: route.usdEstimate ?? 0,
  });
  const mayanQuotes = await fetchQuote(mayanCall.fetchQuoteParams, mayanCall.fetchQuoteOptions);
  const swiftQuote = mayanQuotes.find((q) => q.type === "SWIFT") ?? mayanQuotes[0];
  if (!swiftQuote) throw new Error(`Mayan returned no SWIFT exit quote on ${cfg.label}.`);
  assertNonGaslessSwiftQuote(swiftQuote, cfg.relayAdapt, route.exitRecoveryEoaAddress);

  params.onProgress?.(25, "Building MayanForwarder calldata with isolated exitRecoveryEOA refund…");
  const evmProvider = createPrimaryJsonRpcProvider(route.chain);
  const mayanPayload = await getSwapFromEvmTxPayload(
    swiftQuote,
    cfg.relayAdapt,
    destinationSol,
    mayanCall.txPayloadReferrers,
    cfg.relayAdapt,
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

  const mayanForwarder = String(mayanPayload.to ?? "");
  const mayanData = String(mayanPayload.data ?? "");
  assertNoEntryEoaInLeg2(route.entryEoaAddress, {
    mayanForwarder,
    exitRecoveryEoa: route.exitRecoveryEoaAddress,
  });

  // 4. Construct atomic 3-call RelayAdapt crossContractCalls (approve(exact) -> MayanForwarder -> approve(0))
  const plan = buildAtomicRelayAdaptMayanCalls({
    chain: route.chain,
    ppoiStatus: bal.ppoiStatus,
    entryEoaAddress: route.entryEoaAddress,
    exitRecoveryEoaAddress: route.exitRecoveryEoaAddress,
    wethAddress: cfg.wethAddress,
    grossUnshieldWethWei: grossUnshieldWei,
    mayanForwarderAddress: mayanForwarder,
    mayanSwapCalldata: mayanData,
  });

  // 5. Gas estimate -> final Broadcaster fee -> solvency re-check -> Groth16 proof -> populate -> Waku broadcast
  //    Automatically fails over to next healthy WETH broadcaster if a broadcaster rejects gas/fee.
  if (chunk) {
    chunk.status = "proving";
    chunk.lastError = undefined;
    await saveZkRoute(route);
  }

  let txHash = "";
  let nullifiers: string[] = [];
  let finalBroadcasterFeeAmountWei = 0n;
  let lastBroadcasterErr: unknown;

  try {
    for (let bAttempt = 1; bAttempt <= maxBroadcasterAttempts; bAttempt++) {
      if (bAttempt > 1) {
        params.onProgress?.(
          30,
          `Broadcaster #${bAttempt - 1} rejected tx — failing over to backup Waku Broadcaster #${bAttempt}…`,
        );
        broadcaster = await findBestWethBroadcaster(route.chain, 10_000, triedBroadcasters);
      }
      triedBroadcasters.add(broadcaster.railgunAddress.toLowerCase());

      const feePerUnitGas = BigInt(broadcaster.tokenFee.feePerUnitGas);
      const feeData = await createEvmFailoverProvider(route.chain).getFeeData();
      const gasPrice = computeEffectiveGasPrice(feeData.gasPrice ?? 0n, feeData.maxFeePerGas ?? 0n);
      const evmGasType = models.getEVMGasTypeForTransaction(networkName, false);
      const originalGasDetails: TransactionGasDetails =
        evmGasType === models.EVMGasType.Type2
          ? {
              evmGasType: models.EVMGasType.Type2,
              gasEstimate: minGasLimit,
              maxFeePerGas: feeData.maxFeePerGas ?? gasPrice,
              maxPriorityFeePerGas: feeData.maxPriorityFeePerGas ?? 100_000_000n,
            }
          : {
              evmGasType: evmGasType === models.EVMGasType.Type1 ? models.EVMGasType.Type1 : models.EVMGasType.Type0,
              gasEstimate: minGasLimit,
              gasPrice,
            };
      const feeTokenDetails: FeeTokenDetails = {
        tokenAddress: cfg.wethAddress,
        feePerUnitGas,
      };

      params.onProgress?.(32, `Estimating RelayAdapt cross-contract gas (Broadcaster #${bAttempt})…`);
      const gasEst = await walletSdk.gasEstimateForUnprovenCrossContractCalls(
        models.TXIDVersion.V2_PoseidonMerkle,
        networkName,
        railgunWalletId,
        vault.railgunEncryptionKey,
        plan.unshieldERC20Amounts,
        [],
        [],
        [],
        plan.crossContractCalls,
        originalGasDetails,
        feeTokenDetails,
        false, // sendWithPublicWallet = false (gasless via Broadcaster)
        minGasLimit,
      );

      const finalGasLimit = gasEst.gasEstimate > minGasLimit ? gasEst.gasEstimate : minGasLimit;
      const finalGasDetails: TransactionGasDetails =
        evmGasType === models.EVMGasType.Type2
          ? {
              evmGasType: models.EVMGasType.Type2,
              gasEstimate: finalGasLimit,
              maxFeePerGas: feeData.maxFeePerGas ?? gasPrice,
              maxPriorityFeePerGas: feeData.maxPriorityFeePerGas ?? 100_000_000n,
            }
          : {
              evmGasType: evmGasType === models.EVMGasType.Type1 ? models.EVMGasType.Type1 : models.EVMGasType.Type0,
              gasEstimate: finalGasLimit,
              gasPrice,
            };
      const rawBroadcasterFee = walletSdk.calculateBroadcasterFeeERC20Amount(
        feeTokenDetails,
        finalGasDetails,
      );
      // Add 20% L2 fee buffer on Arbitrum so packaged fee always clears Broadcaster's 1.3x L2 multiplier & baseFee ticks.
      const paddedFeeAmount =
        route.chain === "arbitrum"
          ? (rawBroadcasterFee.amount * 120n) / 100n
          : (rawBroadcasterFee.amount * 110n) / 100n;
      const remainingHeadroom = bal.spendableWethWei - grossUnshieldWei;
      const effectiveFeeAmount =
        paddedFeeAmount <= remainingHeadroom ? paddedFeeAmount : rawBroadcasterFee.amount;
      assertBroadcasterSolvency(bal.spendableWethWei, grossUnshieldWei, effectiveFeeAmount);
      finalBroadcasterFeeAmountWei = effectiveFeeAmount;

      const broadcasterFeeRecipient = {
        tokenAddress: rawBroadcasterFee.tokenAddress,
        amount: effectiveFeeAmount,
        recipientAddress: broadcaster.railgunAddress,
      };

      const runProof = async (attempt: number) => {
        params.onProgress?.(
          40,
          attempt === 1
            ? `Generating local Groth16 RelayAdapt proof (Broadcaster #${bAttempt})…`
            : "Retrying Railgun artifact download & Groth16 proof…",
        );
        await walletSdk.generateCrossContractCallsProof(
          models.TXIDVersion.V2_PoseidonMerkle,
          networkName,
          railgunWalletId,
          vault.railgunEncryptionKey,
          plan.unshieldERC20Amounts,
          [],
          [],
          [],
          plan.crossContractCalls,
          broadcasterFeeRecipient,
          false, // sendWithPublicWallet = false
          gasPrice,
          finalGasLimit,
          (pct, status) => {
            const scaled = Math.min(88, Math.round(40 + pct * 0.48));
            params.onProgress?.(scaled, `Groth16 proof (${Math.round(pct)}%): ${status || "proving…"}`);
          },
        );
      };

      try {
        await runProof(1);
      } catch (proofErr) {
        const msg = proofErr instanceof Error ? proofErr.message : String(proofErr);
        if (/network error|timed out|failed to fetch|could not download/i.test(msg)) {
          await runProof(2);
        } else {
          throw proofErr;
        }
      }

      params.onProgress?.(90, "Populating proved RelayAdapt transaction…");
      const populated = await walletSdk.populateProvedCrossContractCalls(
        models.TXIDVersion.V2_PoseidonMerkle,
        networkName,
        railgunWalletId,
        plan.unshieldERC20Amounts,
        [],
        [],
        [],
        plan.crossContractCalls,
        broadcasterFeeRecipient,
        false,
        gasPrice,
        finalGasDetails,
      );

      nullifiers = populated.nullifiers ?? [];
      if (!populated.transaction.to || !populated.transaction.data) {
        throw new Error("Railgun populateProvedCrossContractCalls returned empty transaction.");
      }

      params.onProgress?.(94, `Broadcasting anonymously via Waku Broadcaster #${bAttempt}…`);
      try {
        txHash = await broadcastProvedRelayAdaptTx({
          chain: route.chain,
          txidVersion: models.TXIDVersion.V2_PoseidonMerkle,
          to: String(populated.transaction.to),
          data: String(populated.transaction.data),
          broadcasterRailgunAddress: broadcaster.railgunAddress,
          broadcasterFeesID: broadcaster.tokenFee.feesID,
          nullifiers,
          overallBatchMinGasPrice: gasPrice,
          preTransactionPOIsPerTxidLeafPerList: populated.preTransactionPOIsPerTxidLeafPerList ?? {},
        });
        lastBroadcasterErr = undefined;
        break;
      } catch (bcastErr) {
        lastBroadcasterErr = bcastErr;
        const bMsg = bcastErr instanceof Error ? bcastErr.message : String(bcastErr);
        // Never retry if the note was already spent or transaction already sent!
        if (/already spent|already been sent/i.test(bMsg)) {
          throw bcastErr;
        }
        markBroadcasterFailed(broadcaster.railgunAddress);
        if (bAttempt === maxBroadcasterAttempts) {
          throw bcastErr;
        }
      }
    }
    if (!txHash) {
      throw lastBroadcasterErr ?? new Error("All Waku Broadcasters failed to accept transaction.");
    }
  } catch (err) {
    // CRITICAL: Never leave a chunk permanently stuck in "proving" if proving or broadcast failed!
    const parts: string[] = [];
    let cur: unknown = err;
    for (let depth = 0; depth < 4 && cur; depth++) {
      const m = cur instanceof Error ? cur.message : String(cur);
      if (m && !parts.includes(m)) parts.push(m);
      cur = cur instanceof Error ? (cur as Error & { cause?: unknown }).cause : undefined;
    }
    const rawMsg = parts.join(" — ") || "Unknown exit error";
    const friendly = /network error/i.test(rawMsg)
      ? "Transient network error while downloading Railgun proving artifacts — funds are still safely in your 0zk vault. Click Deliver again to retry."
      : rawMsg;
    if (chunk) {
      chunk.status = "ready";
      chunk.lastError = friendly;
      await saveZkRoute(route);
    }
    throw new Error(friendly);
  }

  // 6. Persist broadcast state in IndexedDB immediately for crash recovery
  route.phase = "exiting";
  route.exitTxHash = txHash;
  route.exitNullifiers = nullifiers;
  if (chunk) {
    chunk.status = "broadcast";
    chunk.txHash = txHash;
    chunk.nullifiers = nullifiers;
    chunk.lastError = undefined;
  }
  await saveZkRoute(route);

  params.onProgress?.(97, `Broadcasted tx ${txHash.slice(0, 12)}… Tracking Mayan SWIFT delivery…`);
  let mayanStatus: MayanExplorerStatus = { rawStatus: "SUBMITTED", completed: false, refunded: false };
  if (params.pollMayanAfterBroadcast !== false) {
    mayanStatus = await pollZkExitMayanDelivery(route.id, chunkIndex, txHash, (st) => {
      params.onProgress?.(98, `Mayan SWIFT status: ${st.rawStatus}`);
    });
  }

  params.onProgress?.(100, mayanStatus.completed ? "SOL delivered to destination wallet!" : `Mayan status: ${mayanStatus.rawStatus}`);
  return {
    routeId: route.id,
    chunkIndex,
    txHash,
    nullifiers,
    plan,
    broadcasterFeeWethWei: finalBroadcasterFeeAmountWei,
    broadcasterRailgunAddress: broadcaster.railgunAddress,
    mayanStatus,
  };
}

/** Polls Mayan Explorer v3 for delivery or refund and updates IndexedDB route/chunk state. */
export async function pollZkExitMayanDelivery(
  routeId: string,
  chunkIndex: number,
  evmTxHash: string,
  onUpdate?: (st: MayanExplorerStatus) => void,
  maxAttempts = 24,
  intervalMs = 5_000,
): Promise<MayanExplorerStatus> {
  let latest: MayanExplorerStatus = { rawStatus: "INDEXING", completed: false, refunded: false };
  for (let i = 0; i < maxAttempts; i++) {
    latest = await fetchMayanExplorerStatus(evmTxHash).catch(() => latest);
    onUpdate?.(latest);
    const route = await loadZkRoute(routeId);
    if (route) {
      route.mayanOrderStatus = latest.rawStatus;
      route.mayanDestTxHash = latest.destTxHash;
      route.mayanRefunded = latest.refunded;
      const chunk = route.exitChunks?.[chunkIndex];
      if (chunk) {
        chunk.mayanStatus = latest.rawStatus;
        chunk.mayanDestTxHash = latest.destTxHash;
        if (latest.completed) chunk.status = "completed";
        else if (latest.refunded) chunk.status = "refunded";
      }
      const allDone = route.exitChunks
        ? route.exitChunks.every((c) => c.status === "completed")
        : latest.completed;
      if (allDone) route.phase = "completed";
      await saveZkRoute(route);
    }
    if (latest.completed || latest.refunded) return latest;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  return latest;
}
