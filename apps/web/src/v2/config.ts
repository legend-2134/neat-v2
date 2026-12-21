// Neat v2 One-Click Consumer Rail configuration, tranche sizing, and auto-chain routing.
// Zero secrets, 100% static client-side config with env overrides for Sapphire / ROFL / factories.

export type V2ChainKey = "arbitrum" | "ethereum";
export type V2PrivacyLevel = "standard" | "deep";

/** Verified live Arbitrum One `NeatExitRouter` (routed via `MayanForwarder2`, Sourcify exact_match). */
export const DEFAULT_ARB_EXIT_ROUTER = "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4";
/** Verified live Arbitrum One `ShieldForwarderFactory` (CREATE2 Native USDC, Sourcify exact_match). */
export const DEFAULT_ARB_SHIELD_FACTORY = "0x33b1d51c2B961fE1Cb51e20cF68BB1b505A13DCF";
/** Verified live Arbitrum One `ShieldForwarderFactory.FORWARDER_INIT_CODE_HASH()`. */
export const DEFAULT_ARB_FORWARDER_INIT_CODE_HASH =
  "0xb4ef3687274eac120ae8c3f722e91c235d3ec291500f84cff8b1b316ab6a48aa";
/** Verified live `MayanForwarder2` on BOTH Arbitrum One and Ethereum Mainnet. */
export const MAYAN_FORWARDER_V2 = "0x337685fdaB40D39bd02028545a4FfA7D287cC3E2";
/** Verified live `MayanSwift V2` on BOTH Arbitrum One and Ethereum Mainnet. */
export const MAYAN_SWIFT_V2 = "0x40fFE85A28DC9993541449464d7529a922142960";
/** Verified live Railgun `V2_PoseidonMerkle` proxy on BOTH Arbitrum One and Ethereum Mainnet. */
export const RAILGUN_PROXY_V2 = "0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9";
/** Zero referrer bytes32 — hard zero-fingerprint invariant on Leg 2 Mayan SWIFT exits. */
export const ZERO_MAYAN_REFERRER = "0x0000000000000000000000000000000000000000";

export const DEFAULT_SAPPHIRE_RPC_URL = "https://sapphire.oasis.io";
export const DEFAULT_LEG1_APP_FEE_BPS = 15;
export const V2_RAILGUN_SHIELD_FEE_BPS = 25;
export const V2_RAILGUN_UNSHIELD_FEE_BPS = 25;
/** Leg 1 bridge slippage + keeper tip buffer (~1.5%) routed into private 0zk change UTXO. */
export const V2_LEG1_BUFFER_BPS = 150;
export const V2_DEFAULT_POW_DIFFICULTY_BITS = 20;
export const V2_MAX_KEEPER_TIP_USDC = 100_000n; // $0.10 default on Arbitrum (cap <= $5.00 in enclave)
export const V2_ETH_MAX_KEEPER_TIP_USDC = 1_500_000n; // $1.50 default on Ethereum L1
export const V2_REFUND_DELAY_SECS = 86_400; // 24h escape hatch

/** Rounded Native USDC tranche denominations in whole USD. */
export const V2_TRANCHE_TIERS_USD = [25, 50, 100, 250, 500, 1000, 2500, 5000] as const;
export const V2_MIN_TRANCHE_USD = 25;
export const V2_MAX_BETA_TRANCHE_USD = 5000;
export const V2_MAX_BETA_TRANCHE_USDC = 5_000_000_000n; // 5,000.000000 USDC (6 decimals)
export const V2_ETH_ROUTING_THRESHOLD_USD = 500;
export const V2_ETH_LOW_GWEI_THRESHOLD = 0.5;

export interface V2ChainConfig {
  key: V2ChainKey;
  chainId: number;
  label: string;
  usdcAddress: string;
  usdcDomainName: string;
  usdcDomainVersion: string;
  rpcUrls: readonly string[];
  explorerTxBase: string;
  defaultKeeperTipUsdc: bigint;
  exitRouterAddress: string;
  shieldFactoryAddress: string;
}

export interface V2PrivacyPreset {
  key: V2PrivacyLevel;
  label: string;
  windowLabel: string;
  minDwellSecs: number;
  maxDwellSecs: number;
  minJitterSecs: number;
  maxJitterSecs: number;
}

export const V2_PRIVACY_PRESETS: Record<V2PrivacyLevel, V2PrivacyPreset> = {
  standard: {
    key: "standard",
    label: "Standard (1–2h)",
    windowLabel: "1–2h dwell + 2–15m exit jitter",
    minDwellSecs: 3600,
    maxDwellSecs: 7200,
    minJitterSecs: 120,
    maxJitterSecs: 900,
  },
  deep: {
    key: "deep",
    label: "Deep (8–24h)",
    windowLabel: "8–24h dwell + 2–15m exit jitter",
    minDwellSecs: 28_800,
    maxDwellSecs: 86_400,
    minJitterSecs: 120,
    maxJitterSecs: 900,
  },
};

export interface V2RuntimeConfig {
  chains: Record<V2ChainKey, V2ChainConfig>;
  sapphireRpcUrl: string;
  sapphireJobQueueAddress: string;
  roflAppId: string;
  roflRelayUrl: string;
  roflX25519PubkeyFallback: string;
  complianceApiUrl: string;
  leg1AppFeeBps: number;
  feeSolAddress: string;
  feeEvmAddress: string;
}

function readEnv(key: string): string {
  try {
    const meta = (import.meta as unknown as { env?: Record<string, string | undefined> })?.env;
    const v = meta?.[key];
    return typeof v === "string" ? v.trim() : "";
  } catch {
    return "";
  }
}

export function getV2Config(): V2RuntimeConfig {
  const arbExit = readEnv("VITE_ARB_EXIT_ROUTER") || DEFAULT_ARB_EXIT_ROUTER;
  const arbFactory = readEnv("VITE_ARB_SHIELD_FACTORY") || DEFAULT_ARB_SHIELD_FACTORY;
  const ethExit = readEnv("VITE_ETH_EXIT_ROUTER");
  const ethFactory = readEnv("VITE_ETH_SHIELD_FACTORY");
  const feeBpsRaw = Number(readEnv("VITE_LEG1_APP_FEE_BPS") || String(DEFAULT_LEG1_APP_FEE_BPS));
  const leg1AppFeeBps =
    Number.isInteger(feeBpsRaw) && feeBpsRaw >= 0 && feeBpsRaw <= 50 ? feeBpsRaw : DEFAULT_LEG1_APP_FEE_BPS;

  return {
    chains: {
      arbitrum: {
        key: "arbitrum",
        chainId: 42161,
        label: "Arbitrum USDC",
        usdcAddress: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        usdcDomainName: "USD Coin",
        usdcDomainVersion: "2",
        rpcUrls: [
          "https://arb1.arbitrum.io/rpc",
          "https://arbitrum-one-rpc.publicnode.com",
          "https://arbitrum.drpc.org",
        ],
        explorerTxBase: "https://arbiscan.io/tx/",
        defaultKeeperTipUsdc: V2_MAX_KEEPER_TIP_USDC,
        exitRouterAddress: arbExit,
        shieldFactoryAddress: arbFactory,
      },
      ethereum: {
        key: "ethereum",
        chainId: 1,
        label: "Ethereum USDC",
        usdcAddress: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        usdcDomainName: "USD Coin",
        usdcDomainVersion: "2",
        rpcUrls: [
          "https://ethereum-rpc.publicnode.com",
          "https://eth.drpc.org",
        ],
        explorerTxBase: "https://etherscan.io/tx/",
        defaultKeeperTipUsdc: V2_ETH_MAX_KEEPER_TIP_USDC,
        exitRouterAddress: ethExit,
        shieldFactoryAddress: ethFactory,
      },
    },
    sapphireRpcUrl: readEnv("VITE_SAPPHIRE_RPC_URL") || DEFAULT_SAPPHIRE_RPC_URL,
    sapphireJobQueueAddress: readEnv("VITE_SAPPHIRE_JOB_QUEUE"),
    roflAppId: readEnv("VITE_ROFL_APP_ID"),
    roflRelayUrl: readEnv("VITE_ROFL_RELAY_URL"),
    roflX25519PubkeyFallback: readEnv("VITE_ROFL_X25519_PUBKEY_FALLBACK"),
    complianceApiUrl: readEnv("VITE_COMPLIANCE_API_URL"),
    leg1AppFeeBps,
    feeSolAddress: readEnv("VITE_NEAT_FEE_SOL_ADDRESS"),
    feeEvmAddress: readEnv("VITE_NEAT_FEE_EVM_ADDRESS"),
  };
}

export interface TrancheSelection {
  ok: true;
  trancheUsd: number;
  trancheUsdc: bigint;
  chain: V2ChainKey;
  chainReason: string;
  /** Minimum Native USDC needed at `predictedForwarder` before shield tip + 0.25% shield fee + 0.25% unshield fee + ~1.5% buffer. */
  recommendedLeg1Usdc: bigint;
  /** Estimated private 0zk change UTXO left in user's deterministic keyset (USDC 6 dec). */
  estimatedChangeUsdc: bigint;
}

export interface TrancheSelectionError {
  ok: false;
  code: "below_min" | "above_beta_cap" | "invalid_amount";
  message: string;
}

/**
 * Selects the exact rounded Native USDC tranche (`$25..$5,000`) and target chain
 * (`Arbitrum USDC` < $500; `Ethereum USDC` >= $500 or when Ethereum L1 gas < 0.5 gwei).
 * Enforces the `$5,000` beta tranche cap cleanly.
 */
export function selectV2TrancheAndChain(
  usdEstimate: number,
  ethL1GasGwei?: number,
  ethContractsConfigured = true,
): TrancheSelection | TrancheSelectionError {
  if (!Number.isFinite(usdEstimate) || usdEstimate <= 0) {
    return { ok: false, code: "invalid_amount", message: "Enter a positive SOL amount." };
  }
  if (usdEstimate > V2_MAX_BETA_TRANCHE_USD * 1.05) {
    return {
      ok: false,
      code: "above_beta_cap",
      message: `Beta tranche cap is $${V2_MAX_BETA_TRANCHE_USD.toLocaleString()} USDC per transfer.`,
    };
  }
  // Reserve ~2% for Leg 1 spread/buffer + Railgun 0.50% total shield/unshield fees so tranche clears cleanly.
  const netDeliverableUsd = usdEstimate * 0.98;
  let picked = 0;
  for (const tier of V2_TRANCHE_TIERS_USD) {
    if (netDeliverableUsd >= tier) {
      picked = tier;
    }
  }
  if (picked === 0) {
    return {
      ok: false,
      code: "below_min",
      message: `Minimum 1-Click private tranche is $${V2_MIN_TRANCHE_USD} USDC (~$${(V2_MIN_TRANCHE_USD / 0.98).toFixed(0)} in SOL).`,
    };
  }

  const useEth =
    ethContractsConfigured &&
    (picked >= V2_ETH_ROUTING_THRESHOLD_USD ||
      (ethL1GasGwei !== undefined &&
        Number.isFinite(ethL1GasGwei) &&
        ethL1GasGwei > 0 &&
        ethL1GasGwei < V2_ETH_LOW_GWEI_THRESHOLD));
  const chain: V2ChainKey = useEth ? "ethereum" : "arbitrum";
  const chainReason = !ethContractsConfigured
    ? "routed via Arbitrum USDC (Arbitrum One Track B live)"
    : picked >= V2_ETH_ROUTING_THRESHOLD_USD
      ? "≥ $500 routed via Ethereum USDC"
      : useEth
        ? `Ethereum L1 gas < ${V2_ETH_LOW_GWEI_THRESHOLD} gwei`
        : "< $500 routed via Arbitrum USDC";

  const trancheUsdc = BigInt(picked) * 1_000_000n;
  // Gross unshield needed so (gross - floor(gross*25/10000)) >= trancheUsdc
  const grossUnshield = (trancheUsdc * 10_000n + 9_974n) / 9_975n;
  // Pre-shield needed so (preShield - floor(preShield*25/10000)) >= grossUnshield
  const preShield = (grossUnshield * 10_000n + 9_974n) / 9_975n;
  const keeperTip = chain === "ethereum" ? V2_ETH_MAX_KEEPER_TIP_USDC : V2_MAX_KEEPER_TIP_USDC;
  const buffer = (trancheUsdc * BigInt(V2_LEG1_BUFFER_BPS)) / 10_000n;
  const recommendedLeg1Usdc = preShield + keeperTip + buffer;
  const estimatedChangeUsdc = buffer;

  return {
    ok: true,
    trancheUsd: picked,
    trancheUsdc,
    chain,
    chainReason,
    recommendedLeg1Usdc,
    estimatedChangeUsdc,
  };
}

/**
 * Rejection-sampled CSPRNG integer in `[min, max]` inclusive (never uses `Math.random()`).
 */
export function sampleCsprngInt(min: number, max: number): number {
  if (!Number.isInteger(min) || !Number.isInteger(max) || max < min) {
    throw new Error("Invalid CSPRNG range");
  }
  const span = max - min + 1;
  if (span === 1) return min;
  const maxUint32 = 0x1_0000_0000;
  const limit = maxUint32 - (maxUint32 % span);
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return min + (buf[0] % span);
    }
  }
}

export function samplePrivacyTimings(
  level: V2PrivacyLevel,
  nowUnix = Math.floor(Date.now() / 1000),
): { dwellSecs: number; targetDwellUnix: number; exitJitterSecs: number } {
  const preset = V2_PRIVACY_PRESETS[level];
  const dwellSecs = sampleCsprngInt(preset.minDwellSecs, preset.maxDwellSecs);
  const exitJitterSecs = sampleCsprngInt(preset.minJitterSecs, preset.maxJitterSecs);
  return {
    dwellSecs,
    targetDwellUnix: nowUnix + dwellSecs,
    exitJitterSecs,
  };
}
