// Verified network, contract, RPC, PPOI, and fee constants for Neat's client-side
// Multi-Leg ZK Private Route (deBridge DLN -> Railgun Arbitrum/Ethereum -> Mayan Swift).
// All addresses match @railgun-community/shared-models NETWORK_CONFIG (verified live).

import { isAddress } from "ethers";
import { validateAssetAddress } from "../thor-assets";

export type ZkChainKey = "arbitrum" | "ethereum";

export interface ZkChainConfig {
  key: ZkChainKey;
  label: string;
  chainId: number;
  railgunNetworkName: "Arbitrum" | "Ethereum";
  mayanChainName: "arbitrum" | "ethereum";
  nativeSymbol: "ETH";
  wethAddress: string;
  usdcAddress: string;
  railgunProxy: string;
  relayAdapt: string;
  deploymentBlock: number;
  poiLaunchBlock: number;
  /** Minimum ETH kept in entryEOA so shield gas + emergency Unshield-to-Origin always work without external funding. */
  gasReserveWei: bigint;
  /** Conservative estimated Railgun Broadcaster gas fee (in wei of WETH) for single-unshield + RelayAdapt exit. */
  estimatedBroadcasterGasWei: bigint;
  /** Verified HTTPS + CORS public failover RPC endpoints. */
  rpcUrls: readonly string[];
  explorerTxPrefix: string;
}

export const ARB_ENTRY_GAS_RESERVE_ETH = "0.0001";
export const ETH_ENTRY_GAS_RESERVE_ETH = "0.004";

export const ZK_CHAINS: Record<ZkChainKey, ZkChainConfig> = {
  arbitrum: {
    key: "arbitrum",
    label: "Arbitrum",
    chainId: 42161,
    railgunNetworkName: "Arbitrum",
    mayanChainName: "arbitrum",
    nativeSymbol: "ETH",
    wethAddress: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    railgunProxy: "0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9",
    relayAdapt: "0xB4F2d77bD12c6b548Ae398244d7FAD4ABCE4D89b",
    deploymentBlock: 56109834,
    poiLaunchBlock: 223895116,
    gasReserveWei: 100_000_000_000_000n, // 0.0001 ETH (Arbitrum L2 shield + Unshield-to-Origin gas)
    estimatedBroadcasterGasWei: 100_000_000_000_000n, // 0.0001 ETH (~$0.16 realistic Arbitrum L2 fallback when Waku idle)
    rpcUrls: [
      "https://arb1.arbitrum.io/rpc",
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arbitrum.drpc.org",
    ],
    explorerTxPrefix: "https://arbiscan.io/tx/",
  },
  ethereum: {
    key: "ethereum",
    label: "Ethereum",
    chainId: 1,
    railgunNetworkName: "Ethereum",
    mayanChainName: "ethereum",
    nativeSymbol: "ETH",
    wethAddress: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    usdcAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    railgunProxy: "0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9",
    relayAdapt: "0xAc9f360Ae85469B27aEDdEaFC579Ef2d052aD405",
    deploymentBlock: 14737691,
    poiLaunchBlock: 18514200,
    gasReserveWei: 4_000_000_000_000_000n, // 0.004 ETH
    estimatedBroadcasterGasWei: 4_500_000_000_000_000n, // 0.0045 ETH
    rpcUrls: [
      "https://ethereum-rpc.publicnode.com",
      "https://eth.drpc.org",
    ],
    explorerTxPrefix: "https://etherscan.io/tx/",
  },
};

/** Official verified Railgun PPOI aggregator URLs (HTTPS + CORS). */
export const RAILGUN_PPOI_NODE_URLS: readonly string[] = [
  "https://ppoi.fdi.network",
];

/** Keyless NEAR Intents 1Click API (3rd parallel Leg 1 source raced against LI.FI and deBridge DLN). */
export const NEAR_1CLICK_API_BASE = "https://1click.chaindefuser.com/v0";

/** Keyless LI.FI aggregator API (parallel Leg 1 bridge raced against NEAR 1Click & deBridge DLN). */
export const LIFI_API_BASE = "https://li.quest/v1";
export const LIFI_SOLANA_CHAIN = "SOL";
export const LIFI_SOLANA_NATIVE = "11111111111111111111111111111111";
/** All Mayan bridge keys on LI.FI — denied so Leg 1 stays strictly disjoint from Leg 2 Mayan SWIFT. */
export const LIFI_DENY_MAYAN_BRIDGES: readonly string[] = [
  "mayan",
  "mayanWH",
  "mayanMCTP",
  "mayanFastMCTP",
];

/** deBridge DLN chain IDs and native token placeholders (raced in parallel with LI.FI). */
export const DEBRIDGE_API_BASE = "https://dln.debridge.finance/v1.0";
export const DEBRIDGE_SOLANA_CHAIN_ID = 7565164;
export const DEBRIDGE_SOLANA_NATIVE = "11111111111111111111111111111111";
export const EVM_NATIVE_TOKEN = "0x0000000000000000000000000000000000000000";
export const MAYAN_SOLANA_NATIVE = "0x0000000000000000000000000000000000000000";

/** Railgun protocol fee constants (basis points). */
export const RAILGUN_SHIELD_FEE_BPS = 25n; // 0.25%
export const RAILGUN_UNSHIELD_FEE_BPS = 25n; // 0.25%
export const RAILGUN_TOTAL_FEE_BPS = 50n; // 0.50%
export const BPS_DENOM = 10_000n;

/** Recommended USD threshold where Ethereum mainnet TVL is preferred over Arbitrum. */
export const ETHEREUM_RECOMMENDED_USD_THRESHOLD = 5_000;

/** Railgun Private Proof of Innocence (PPOI) minimum standby period: 1 hour. */
export const PPOI_MIN_STANDBY_SECS = 3600;

/** Default residual WETH hold percentage (0% so users receive full net SOL by default). */
export const DEFAULT_ZK_RESIDUAL_PCT = 0;

/** Randomized residual WETH hold range (inclusive %) when opt-in Random pill is chosen. */
export const RESIDUAL_MIN_PCT = 3;
export const RESIDUAL_MAX_PCT = 12;

/** HD derivation paths strictly isolating Entry Transit EOAs from Exit Recovery EOAs. */
export const ENTRY_TRANSIT_PATH_PREFIX = "m/44'/60'/0'/0/";
export const EXIT_RECOVERY_PATH_PREFIX = "m/44'/60'/1'/0/";

export function recommendZkChain(usdEstimate: number): ZkChainKey {
  return Number.isFinite(usdEstimate) && usdEstimate >= ETHEREUM_RECOMMENDED_USD_THRESHOLD
    ? "ethereum"
    : "arbitrum";
}

/**
 * Tiered Neat interface fee in integer basis points (collected on-chain via Mayan SWIFT referrers):
 *   - < $250:           10 bps (0.10%)
 *   - $250 – $999.99:   20 bps (0.20%)
 *   - >= $1,000:        25 bps (0.25%)
 */
export function getNeatFeeTierBps(usdEstimate: number): number {
  if (!Number.isFinite(usdEstimate) || usdEstimate < 250) return 10;
  if (usdEstimate < 1_000) return 20;
  return 25;
}

export interface NeatMayanReferrerEntry {
  address: string;
  bps: number;
}

export interface NeatMayanChainReferrers {
  evm?: NeatMayanReferrerEntry[];
  solana?: NeatMayanReferrerEntry[];
}

export interface NeatFeeConfig {
  tierBps: number;
  /** Effective bps applied on-chain (0 if neither valid EVM nor Solana payout address is configured). */
  effectiveBps: number;
  evmAddress?: string;
  solAddress?: string;
  /** Exact ChainReferrers object passed identically to Mayan v16.2 fetchQuote & getSwapFromEvmTxPayload. */
  mayanReferrers?: NeatMayanChainReferrers;
}

/**
 * Resolves Neat's tiered Mayan SWIFT referrer fee configuration from VITE_NEAT_FEE_EVM_ADDRESS
 * and VITE_NEAT_FEE_SOL_ADDRESS. Gracefully forces effectiveBps = 0 when neither valid payout
 * address is configured (never fails a quote or sends fees to a placeholder address).
 */
export function resolveNeatMayanFeeConfig(
  usdEstimate: number,
  envOverride?: { evm?: string; sol?: string },
): NeatFeeConfig {
  const tierBps = getNeatFeeTierBps(usdEstimate);
  const rawEvm = (envOverride ? envOverride.evm : import.meta.env.VITE_NEAT_FEE_EVM_ADDRESS)?.trim() ?? "";
  const rawSol = (envOverride ? envOverride.sol : import.meta.env.VITE_NEAT_FEE_SOL_ADDRESS)?.trim() ?? "";

  const validEvm = rawEvm && isAddress(rawEvm) ? rawEvm : undefined;
  const validSol = rawSol && validateAssetAddress("SOL", rawSol) === null ? rawSol : undefined;

  if (!validEvm && !validSol) {
    return { tierBps, effectiveBps: 0 };
  }

  const mayanReferrers: NeatMayanChainReferrers = {};
  if (validEvm) mayanReferrers.evm = [{ address: validEvm, bps: tierBps }];
  if (validSol) mayanReferrers.solana = [{ address: validSol, bps: tierBps }];

  return {
    tierBps,
    effectiveBps: tierBps,
    evmAddress: validEvm,
    solAddress: validSol,
    mayanReferrers,
  };
}
