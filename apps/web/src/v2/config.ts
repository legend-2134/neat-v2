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
/** Verified live Ethereum Mainnet `NeatExitRouter` (routed via `MayanForwarder2`, Sourcify exact_match). */
export const DEFAULT_ETH_EXIT_ROUTER = "0x57E4E15573cEbb0aF7Ff05Fd1A6b06a53Bf3974e";
/** Verified live Ethereum Mainnet `ShieldForwarderFactory` (CREATE2 Native USDC, Sourcify exact_match). */
export const DEFAULT_ETH_SHIELD_FACTORY = "0x9a233b1b15f0457D05838d232aD84208874175B1";
/** Verified live Ethereum Mainnet `ShieldForwarderFactory.FORWARDER_INIT_CODE_HASH()`. */
export const DEFAULT_ETH_FORWARDER_INIT_CODE_HASH =
  "0xd615f561e946d2f00d4310682341ec6edcaf27ff196cb89e7451924ffd6b366f";
/** Verified live `MayanForwarder2` on BOTH Arbitrum One and Ethereum Mainnet. */
export const MAYAN_FORWARDER_V2 = "0x337685fdaB40D39bd02028545a4FfA7D287cC3E2";
/** Verified live `MayanSwift V2` on BOTH Arbitrum One and Ethereum Mainnet. */
export const MAYAN_SWIFT_V2 = "0x40fFE85A28DC9993541449464d7529a922142960";
/** Verified live Railgun `V2_PoseidonMerkle` proxy on BOTH Arbitrum One and Ethereum Mainnet. */
export const RAILGUN_PROXY_V2 = "0xFA7093CDD9EE6932B4eb2c9e1cde7CE00B1FA4b9";
/** Zero referrer bytes32 — hard zero-fingerprint invariant on Leg 2 Mayan SWIFT exits. */
export const ZERO_MAYAN_REFERRER = "0x0000000000000000000000000000000000000000";

export const DEFAULT_SAPPHIRE_RPC_URL = "https://sapphire.oasis.io";
/** Verified live Oasis Sapphire Mainnet silent zero-leak `NeatJobQueue` (`v2.5.1`, 0 events, auth-gated reads). */
export const DEFAULT_SAPPHIRE_JOB_QUEUE = "0xD6325BE49C5229aaF4FC4d949E7c3022d4A42eC3";
/** Verified live Oasis Sapphire Mainnet silent Post-Quantum `NeatXmrJobQueue` (`v3.6`, replica-fenced + append-only WAL). */
export const DEFAULT_SAPPHIRE_XMR_JOB_QUEUE = "0xa92DE118F1740e5F3b1E908637b0488c247a0883";
export const DEFAULT_XMR_ROFL_APP_ID = "rofl1qpug7t5fvvac635nmwdwr95x9jhmam5spgt5wnsy";
export const DEFAULT_XMR_ROFL_RELAY_URL = "https://p8080.m372.opf-mainnet-rofl-55.rofl.app";
/** Verified live Oasis Sapphire Mainnet Zcash Ironwood (`v4.3`) silent Post-Quantum queue & Intel TDX enclave. */
export const DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE = "0x0643D4De15c50cd92FB2DdB0504e76E7EFc85Bbc";
export const DEFAULT_ZEC_ROFL_APP_ID = "rofl1qrcu3e3dvemydjpl5zt9ttc4725tp7adzqe579qq";
export const DEFAULT_ZEC_ROFL_RELAY_URL = "https://p8080.m374.opf-mainnet-rofl-55.rofl.app";
/** Verified live immutable Solana SBF 0.50% fee router (`Authority: none`, 0.25% Treasury + 0.25% $Neat auto-burn). */
export const NEAT_SBF_FEE_ROUTER_PROGRAM = "4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY";
export const DEFAULT_LEG1_APP_FEE_BPS = 30;
/** Public `$Neat` SPL token mint (Tokenkeg, 6 decimals, mint/freeze authority revoked). */
export const NEAT_TOKEN_MINT = "62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX";
export const NEAT_TOKEN_INITIAL_SUPPLY = 1_000_000_000;
/** Public Solana buy-and-burn collector wallet (`50%` of Leg 1 fees auto-swap & SPL Burn). */
export const NEAT_BURN_COLLECTOR_SOL = "4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k";
/** Default NEAR `intents.near` implicit account (`hex(pubkey)` of `NEAT_BURN_COLLECTOR_SOL`) for 50% auto buy-and-burn. */
export const DEFAULT_NEAT_BURN_FEE_RECIPIENT =
  "37a13609a4bed355c4375aa8eb4577b2ef6ecb419695c92a0e8f50093b992da9";
export const V2_RAILGUN_SHIELD_FEE_BPS = 25;
export const V2_RAILGUN_UNSHIELD_FEE_BPS = 25;
/** Standardized per-tier pre-shield buffer (1.25% = 125 bps) routed into private 0zk change UTXO. */
export const V2_LEG1_BUFFER_BPS = 125;
/** Post-shield anonymity band half-width (±0.75% = 75 bps) around each tier's standardized target. */
export const V2_POST_SHIELD_BAND_HALF_WIDTH_BPS = 75;
export const V2_DEFAULT_POW_DIFFICULTY_BITS = 20;
export const V2_MAX_KEEPER_TIP_USDC = 100_000n; // $0.10 default on Arbitrum (cap <= $5.00 in enclave)
export const V2_ETH_MIN_KEEPER_TIP_USDC = 350_000n; // $0.35 floor per side on Ethereum L1
export const V2_ETH_MAX_KEEPER_TIP_USDC = 1_500_000n; // $1.50 ceiling per side on Ethereum L1
export const V2_ETH_GAS_UNITS_PER_SIDE = 1_500_000; // ~1.45M deployAndShield or ~1.41M transact+exit
export const V2_ETH_GAS_TIP_MULTIPLIER = 2.5;
export const V2_DEFAULT_ETH_USD_PRICE = 2_000;
export const V2_REFUND_DELAY_SECS = 86_400; // 24h escape hatch

/** Rounded Native USDC tranche denominations in whole USD (uncapped: amounts > $1M round in $250k tiers). */
export const V2_TRANCHE_TIERS_USD = [
  25, 50, 100, 250, 500, 1000, 2500, 5000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000,
  1_000_000,
] as const;
export type V2TrancheTierUsd = number;
export const V2_MIN_TRANCHE_USD = 25;
/** Legacy export retained for backward compatibility; deposits are uncapped (protocol arithmetic ceiling $1B). */
export const V2_MAX_BETA_TRANCHE_USD = 1_000_000_000;
export const V2_MAX_BETA_TRANCHE_USDC = 1_000_000_000_000_000n;
export const V2_ETH_ROUTING_THRESHOLD_USD = 500;

/**
 * Dynamically calibrates the Ethereum L1 per-side keeper tip to `~2.5x` live L1 gas
 * (`~1.5M` gas per side), rounded cleanly to `$0.05` increments and bounded to `[$0.35, $1.50]`
 * so low-gwei Ethereum L1 transfers do not over-collect tips while staying strictly within enclave bounds.
 */
export function computeDynamicEthKeeperTipUsdc(
  ethL1GasGwei?: number,
  ethUsdPrice = V2_DEFAULT_ETH_USD_PRICE,
): bigint {
  if (
    ethL1GasGwei === undefined ||
    !Number.isFinite(ethL1GasGwei) ||
    ethL1GasGwei <= 0 ||
    !Number.isFinite(ethUsdPrice) ||
    ethUsdPrice <= 0
  ) {
    return V2_ETH_MAX_KEEPER_TIP_USDC;
  }
  const gasEth = (V2_ETH_GAS_UNITS_PER_SIDE * ethL1GasGwei) / 1e9;
  const targetUsd = gasEth * ethUsdPrice * V2_ETH_GAS_TIP_MULTIPLIER;
  const stepMicro = 50_000n; // $0.05 quantum
  const rawMicro = BigInt(Math.ceil(targetUsd * 1e6));
  const rounded = ((rawMicro + stepMicro - 1n) / stepMicro) * stepMicro;
  if (rounded < V2_ETH_MIN_KEEPER_TIP_USDC) return V2_ETH_MIN_KEEPER_TIP_USDC;
  if (rounded > V2_ETH_MAX_KEEPER_TIP_USDC) return V2_ETH_MAX_KEEPER_TIP_USDC;
  return rounded;
}

export interface V2StandardizedTierSizing {
  trancheUsd: V2TrancheTierUsd;
  trancheUsdc: bigint;
  keeperTipUsdc: bigint;
  grossUnshieldUsdc: bigint;
  /** Exact rounded Leg 1 USDC arrival target at `predictedForwarder` ($0.25 ceiling quantum). */
  standardizedLeg1TargetUsdc: bigint;
  /** Exact expected post-tip, post-0.25%-shield-fee USDC note value inside Railgun. */
  expectedPostShieldUsdc: bigint;
  /** Lower bound of tight ±0.75% post-shield anonymity band (strictly >= grossUnshieldUsdc). */
  bandMinPostShieldUsdc: bigint;
  /** Upper bound of tight ±0.75% post-shield anonymity band. */
  bandMaxPostShieldUsdc: bigint;
}

/**
 * Computes the canonical standardized pre-shield USDC target and tight post-shield anonymity band
 * for a rounded tier (`$25..$5,000`) so all concurrent users in the same tier land inside the
 * exact same post-shield band instead of drifting with arbitrary SOL inputs.
 * Mirrors `compute_standardized_tier_sizing()` in `crates/neat-rofl/src/policy.rs` bit-for-bit.
 */
export function getStandardizedTierSizing(
  trancheUsd: V2TrancheTierUsd,
  chain: V2ChainKey,
): V2StandardizedTierSizing {
  const trancheUsdc = BigInt(trancheUsd) * 1_000_000n;
  const keeperTipUsdc = chain === "ethereum" ? V2_ETH_MAX_KEEPER_TIP_USDC : V2_MAX_KEEPER_TIP_USDC;
  // Gross unshield needed so (gross - floor(gross * 25 / 10000)) >= trancheUsdc (Lean 4 RailgunSolvency)
  const grossUnshieldUsdc = (trancheUsdc * 10_000n + 9_974n) / 9_975n;
  const minPreShieldUsdc = (grossUnshieldUsdc * 10_000n + 9_974n) / 9_975n;
  const bufferUsdc = (trancheUsdc * BigInt(V2_LEG1_BUFFER_BPS)) / 10_000n;
  const rawTarget = minPreShieldUsdc + keeperTipUsdc + bufferUsdc;
  // Round cleanly UP to nearest $0.25 (250,000 micro-USDC)
  const quantum = 250_000n;
  const standardizedLeg1TargetUsdc = ((rawTarget + quantum - 1n) / quantum) * quantum;

  const effectiveTip =
    keeperTipUsdc < standardizedLeg1TargetUsdc / 20n
      ? keeperTipUsdc
      : standardizedLeg1TargetUsdc / 20n;
  const preShield = standardizedLeg1TargetUsdc - effectiveTip;
  const shieldFee = (preShield * BigInt(V2_RAILGUN_SHIELD_FEE_BPS)) / 10_000n;
  const expectedPostShieldUsdc = preShield - shieldFee;

  const halfBand = (expectedPostShieldUsdc * BigInt(V2_POST_SHIELD_BAND_HALF_WIDTH_BPS)) / 10_000n;
  const rawMin = expectedPostShieldUsdc - halfBand;
  const bandMinPostShieldUsdc = rawMin > grossUnshieldUsdc ? rawMin : grossUnshieldUsdc;
  const bandMaxPostShieldUsdc = expectedPostShieldUsdc + halfBand;

  return {
    trancheUsd,
    trancheUsdc,
    keeperTipUsdc,
    grossUnshieldUsdc,
    standardizedLeg1TargetUsdc,
    expectedPostShieldUsdc,
    bandMinPostShieldUsdc,
    bandMaxPostShieldUsdc,
  };
}

function buildTierTable(chain: V2ChainKey): Record<V2TrancheTierUsd, V2StandardizedTierSizing> {
  const out = {} as Record<V2TrancheTierUsd, V2StandardizedTierSizing>;
  for (const tier of V2_TRANCHE_TIERS_USD) {
    out[tier] = getStandardizedTierSizing(tier, chain);
  }
  return out;
}

/** Precomputed canonical per-tier Leg 1 pre-shield & post-shield band table for Arbitrum and Ethereum. */
export const V2_STANDARDIZED_TIERS: Record<
  V2ChainKey,
  Record<V2TrancheTierUsd, V2StandardizedTierSizing>
> = {
  arbitrum: buildTierTable("arbitrum"),
  ethereum: buildTierTable("ethereum"),
};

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
  /** Primary ROFL relay URL (first entry of `roflRelayUrls`). */
  roflRelayUrl: string;
  /** Ordered list of independent ROFL replica HTTPS relay URLs for automatic failover. */
  roflRelayUrls: readonly string[];
  roflX25519PubkeyFallback: string;
  complianceApiUrl: string;
  leg1AppFeeBps: number;
  feeSolAddress: string;
  feeEvmAddress: string;
  /** Optional secondary NEAR Intents `appFees` recipient (lowercase `0x...` / 64-hex implicit / `.near`) for 50% buy-and-burn split. */
  burnFeeRecipient: string;
  sapphireXmrJobQueueAddress: string;
  xmrRoflAppId: string;
  xmrRoflRelayUrl: string;
}

/** Parse comma- or whitespace-separated ROFL replica relay URLs into a deduplicated ordered list. */
export function parseRoflRelayUrls(rawList: string, singleFallback = ""): string[] {
  const combined = rawList.trim() ? rawList : singleFallback;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of combined.split(/[\s,]+/)) {
    const clean = part.trim().replace(/\/+$/, "");
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

function cleanEnv(v: string | undefined): string {
  return typeof v === "string" ? v.trim() : "";
}

export function getV2Config(): V2RuntimeConfig {
  // Static `import.meta.env.VITE_*` property accesses are required so Vite injects them
  // reliably in both `vite dev` and `vite build` (dynamic `(import.meta)?.env[key]` is skipped by Vite dev).
  const arbExit = cleanEnv(import.meta.env.VITE_ARB_EXIT_ROUTER) || DEFAULT_ARB_EXIT_ROUTER;
  const arbFactory = cleanEnv(import.meta.env.VITE_ARB_SHIELD_FACTORY) || DEFAULT_ARB_SHIELD_FACTORY;
  const ethExit = cleanEnv(import.meta.env.VITE_ETH_EXIT_ROUTER) || DEFAULT_ETH_EXIT_ROUTER;
  const ethFactory = cleanEnv(import.meta.env.VITE_ETH_SHIELD_FACTORY) || DEFAULT_ETH_SHIELD_FACTORY;
  const feeBpsRaw = Number(
    cleanEnv(import.meta.env.VITE_LEG1_APP_FEE_BPS) || String(DEFAULT_LEG1_APP_FEE_BPS),
  );
  const leg1AppFeeBps =
    Number.isInteger(feeBpsRaw) && feeBpsRaw >= 0 && feeBpsRaw <= 50 ? feeBpsRaw : DEFAULT_LEG1_APP_FEE_BPS;

  const roflRelayUrls = parseRoflRelayUrls(
    cleanEnv(import.meta.env.VITE_ROFL_RELAY_URLS),
    cleanEnv(import.meta.env.VITE_ROFL_RELAY_URL),
  );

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
    sapphireRpcUrl: cleanEnv(import.meta.env.VITE_SAPPHIRE_RPC_URL) || DEFAULT_SAPPHIRE_RPC_URL,
    sapphireJobQueueAddress:
      cleanEnv(import.meta.env.VITE_SAPPHIRE_JOB_QUEUE) || DEFAULT_SAPPHIRE_JOB_QUEUE,
    roflAppId: cleanEnv(import.meta.env.VITE_ROFL_APP_ID),
    roflRelayUrl: roflRelayUrls[0] ?? "",
    roflRelayUrls,
    roflX25519PubkeyFallback: cleanEnv(import.meta.env.VITE_ROFL_X25519_PUBKEY_FALLBACK),
    complianceApiUrl: cleanEnv(import.meta.env.VITE_COMPLIANCE_API_URL),
    leg1AppFeeBps,
    feeSolAddress: cleanEnv(import.meta.env.VITE_NEAT_FEE_SOL_ADDRESS),
    feeEvmAddress: cleanEnv(import.meta.env.VITE_NEAT_FEE_EVM_ADDRESS),
    burnFeeRecipient:
      cleanEnv(import.meta.env.VITE_NEAT_BURN_FEE_RECIPIENT) || DEFAULT_NEAT_BURN_FEE_RECIPIENT,
    sapphireXmrJobQueueAddress:
      cleanEnv(import.meta.env.VITE_SAPPHIRE_XMR_JOB_QUEUE) || DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
    xmrRoflAppId: cleanEnv(import.meta.env.VITE_XMR_ROFL_APP_ID) || DEFAULT_XMR_ROFL_APP_ID,
    xmrRoflRelayUrl:
      (cleanEnv(import.meta.env.VITE_XMR_ROFL_RELAY_URL) || DEFAULT_XMR_ROFL_RELAY_URL).replace(
        /\/+$/,
        "",
      ),
  };
}

export type V2TrancheSnapMode = "floor" | "nearest";

export interface TrancheSelection {
  ok: true;
  trancheUsd: V2TrancheTierUsd;
  trancheUsdc: bigint;
  chain: V2ChainKey;
  chainReason: string;
  /** Per-side keeper tip USDC (Arbitrum fixed $0.10; Ethereum L1 dynamically calibrated ~2.5x live gas, capped [$0.35, $1.50]). */
  keeperTipUsdc: bigint;
  /** Canonical standardized pre-shield & post-shield anonymity band for this tier and chain. */
  tierSizing: V2StandardizedTierSizing;
  /** Standardized Native USDC target at `predictedForwarder` (tranche + fixed tier tip + 1.25% buffer, rounded to $0.25). */
  recommendedLeg1Usdc: bigint;
  /** Estimated private 0zk change UTXO left in user's deterministic keyset (USDC 6 dec). */
  estimatedChangeUsdc: bigint;
  /** Nearest lower standardized tier bracket for one-click switching (when off-bucket). */
  lowerBracketUsd?: number;
  /** Nearest upper standardized tier bracket for one-click switching (when off-bucket). */
  upperBracketUsd?: number;
}

/**
 * Exact visible net difference in basis points between the displayed exact deposit and
 * estimated received amount: `round(((exactDeposit - estimatedReceived) / exactDeposit) * 10000)`.
 * Ensures the headline `%` pill matches a manual calculator check to 2 decimal places.
 */
export function computeDisplayedSpreadBps(
  exactDeposit: number,
  estimatedReceived: number,
): number {
  if (
    !Number.isFinite(exactDeposit) ||
    exactDeposit <= 0 ||
    !Number.isFinite(estimatedReceived) ||
    estimatedReceived < 0
  ) {
    return 0;
  }
  const diff = exactDeposit - estimatedReceived;
  return Math.max(0, Math.round((diff / exactDeposit) * 10_000));
}

export interface TrancheSelectionError {
  ok: false;
  code: "below_min" | "above_beta_cap" | "invalid_amount";
  message: string;
}

/** High-fanout recipient count threshold where Arbitrum One is preferred unless large L1 batch + low gas. */
export const V2_HIGH_FANOUT_ARB_THRESHOLD = 20;
export const V2_HIGH_FANOUT_ETH_MIN_USD = 50_000;
export const V2_HIGH_FANOUT_ETH_MAX_GWEI = 0.5;

/** Neat v2.4.0 "True Any-Amount" minimums & auto-stagger 1->1 thresholds (mirrors policy.rs). */
export const V2_MIN_ANY_AMOUNT_ARB_USD = 10;
export const V2_MIN_ANY_AMOUNT_ETH_USD = 50;
export const V2_AUTO_STAGGER_ARB_MIN_USD = 20;
export const V2_AUTO_STAGGER_ETH_MIN_USD = 50;

/** Neat v2.5.0 Quantized Whole-Dollar Unshield Denominations (6-dec USDC, mirrors policy.rs). */
export const V2_QUANTIZE_BAND_MID_USDC = 500_000_000n; // $500
export const V2_QUANTIZE_BAND_HIGH_USDC = 2_500_000_000n; // $2,500
export const V2_QUANTIZE_TOTAL_STEP_LOW_USDC = 2_000_000n; // $2 total step (< $500)
export const V2_QUANTIZE_LEG_STEP_LOW_USDC = 1_000_000n; // $1 per-leg step (< $500)
export const V2_QUANTIZE_TOTAL_STEP_MID_USDC = 5_000_000n; // $5 total step ($500..<$2,500)
export const V2_QUANTIZE_LEG_STEP_MID_USDC = 1_000_000n; // $1 per-leg step ($500..<$2,500)
export const V2_QUANTIZE_TOTAL_STEP_HIGH_USDC = 25_000_000n; // $25 total step (>= $2,500)
export const V2_QUANTIZE_LEG_STEP_HIGH_USDC = 5_000_000n; // $5 per-leg step (>= $2,500)

/** Returns canonical `(totalStepUsdc, legStepUsdc)` matching `quantize_steps_usdc()` in Rust bit-for-bit. */
export function getQuantizeStepsUsdc(actualShieldedUsdc: bigint): {
  totalStepUsdc: bigint;
  legStepUsdc: bigint;
} {
  if (actualShieldedUsdc >= V2_QUANTIZE_BAND_HIGH_USDC) {
    return {
      totalStepUsdc: V2_QUANTIZE_TOTAL_STEP_HIGH_USDC,
      legStepUsdc: V2_QUANTIZE_LEG_STEP_HIGH_USDC,
    };
  }
  if (actualShieldedUsdc >= V2_QUANTIZE_BAND_MID_USDC) {
    return {
      totalStepUsdc: V2_QUANTIZE_TOTAL_STEP_MID_USDC,
      legStepUsdc: V2_QUANTIZE_LEG_STEP_MID_USDC,
    };
  }
  return {
    totalStepUsdc: V2_QUANTIZE_TOTAL_STEP_LOW_USDC,
    legStepUsdc: V2_QUANTIZE_LEG_STEP_LOW_USDC,
  };
}

/**
 * Floors an actual shielded note to the canonical integer-dollar gross unshield total, leaving the
 * `< totalStep` sub-step residual privately inside Output [0] (user's own Railgun 0zk change note).
 * Matches `quantize_total_gross_usdc()` in `crates/neat-rofl/src/policy.rs` bit-for-bit.
 */
export function quantizeTotalGrossUsdc(actualShieldedUsdc: bigint): {
  quantizedTotalGrossUsdc: bigint;
  privateChangeUsdc: bigint;
  totalStepUsdc: bigint;
  legStepUsdc: bigint;
} {
  const { totalStepUsdc, legStepUsdc } = getQuantizeStepsUsdc(actualShieldedUsdc);
  const quantizedTotalGrossUsdc = (actualShieldedUsdc / totalStepUsdc) * totalStepUsdc;
  const privateChangeUsdc = actualShieldedUsdc - quantizedTotalGrossUsdc;
  return { quantizedTotalGrossUsdc, privateChangeUsdc, totalStepUsdc, legStepUsdc };
}

/**
 * Neat v2.4.0 "True Any-Amount" route & chain selector:
 * Accepts ANY exact deposit amount `>= $10` (Arbitrum) / `>= $50` (Ethereum) with zero bucket
 * flooring, routing `< $500` (or `>= 20` wallets) cleanly to Arbitrum One and `>= $500` to Ethereum L1.
 */
export function selectV2AnyAmountChain(
  usdEstimate: number,
  ethL1GasGwei?: number,
  ethContractsConfigured = true,
  ethUsdPrice = V2_DEFAULT_ETH_USD_PRICE,
  recipientCount = 1,
): TrancheSelection | TrancheSelectionError {
  if (!Number.isFinite(usdEstimate) || usdEstimate <= 0) {
    return { ok: false, code: "invalid_amount", message: "Enter a positive amount." };
  }
  if (usdEstimate > V2_MAX_BETA_TRANCHE_USD) {
    return {
      ok: false,
      code: "above_beta_cap",
      message: "Amount exceeds maximum single-transaction protocol limit.",
    };
  }

  const forceArbitrumForFanout =
    recipientCount >= V2_HIGH_FANOUT_ARB_THRESHOLD &&
    !(
      usdEstimate >= V2_HIGH_FANOUT_ETH_MIN_USD &&
      ethL1GasGwei !== undefined &&
      ethL1GasGwei > 0 &&
      ethL1GasGwei <= V2_HIGH_FANOUT_ETH_MAX_GWEI
    );

  const chain: V2ChainKey =
    !forceArbitrumForFanout && ethContractsConfigured && usdEstimate >= V2_ETH_ROUTING_THRESHOLD_USD
      ? "ethereum"
      : "arbitrum";

  const minLegUsd = chain === "ethereum" ? 15 : 5;
  const minChainUsd = chain === "ethereum" ? V2_MIN_ANY_AMOUNT_ETH_USD : V2_MIN_ANY_AMOUNT_ARB_USD;
  const minRequiredUsd = Math.max(minChainUsd, recipientCount * minLegUsd) * 1.01;
  if (usdEstimate < minRequiredUsd) {
    return {
      ok: false,
      code: "below_min",
      message:
        recipientCount > 1
          ? `Minimum for ${recipientCount} wallets on ${chain === "ethereum" ? "Ethereum" : "Arbitrum"} is ~$${Math.ceil(minRequiredUsd)} ($${minLegUsd}/wallet).`
          : `Minimum private transfer is $${minChainUsd} (~$${Math.ceil(minRequiredUsd)} incl. fees).`,
    };
  }

  const keeperTipUsdc =
    chain === "ethereum"
      ? computeDynamicEthKeeperTipUsdc(ethL1GasGwei, ethUsdPrice)
      : V2_MAX_KEEPER_TIP_USDC;
  const rawArrivalUsdc = BigInt(Math.max(1, Math.round(usdEstimate * 1e6)));
  const effectiveTip = keeperTipUsdc < rawArrivalUsdc / 20n ? keeperTipUsdc : rawArrivalUsdc / 20n;
  const preShield = rawArrivalUsdc > effectiveTip ? rawArrivalUsdc - effectiveTip : 0n;
  const shieldFee = (preShield * BigInt(V2_RAILGUN_SHIELD_FEE_BPS)) / 10_000n;
  const expectedPostShieldUsdc = preShield - shieldFee;
  const { quantizedTotalGrossUsdc, privateChangeUsdc } = quantizeTotalGrossUsdc(
    expectedPostShieldUsdc,
  );
  const effectiveGross =
    quantizedTotalGrossUsdc > 0n ? quantizedTotalGrossUsdc : expectedPostShieldUsdc;
  const effectiveChange = quantizedTotalGrossUsdc > 0n ? privateChangeUsdc : 0n;
  const unshieldFee = (effectiveGross * BigInt(V2_RAILGUN_UNSHIELD_FEE_BPS)) / 10_000n;
  const trancheUsdc = effectiveGross - unshieldFee;
  const trancheUsd = Math.round((Number(trancheUsdc) / 1e6) * 100) / 100;

  const chainReason = forceArbitrumForFanout
    ? `${recipientCount}-wallet fanout routed via Arbitrum USDC (low egress gas guardrail)`
    : !ethContractsConfigured
      ? "routed via Arbitrum USDC"
      : chain === "ethereum"
        ? "≥ $500 routed via Ethereum USDC"
        : "< $500 routed via Arbitrum USDC";

  return {
    ok: true,
    trancheUsd,
    trancheUsdc,
    chain,
    chainReason,
    keeperTipUsdc,
    tierSizing: {
      trancheUsd,
      trancheUsdc,
      keeperTipUsdc,
      grossUnshieldUsdc: effectiveGross,
      standardizedLeg1TargetUsdc: rawArrivalUsdc,
      expectedPostShieldUsdc,
      bandMinPostShieldUsdc: effectiveGross,
      bandMaxPostShieldUsdc: expectedPostShieldUsdc,
    },
    recommendedLeg1Usdc: rawArrivalUsdc,
    estimatedChangeUsdc: effectiveChange,
  };
}

/**
 * Selects the exact rounded Native USDC tranche (`$25..$1M+`, uncapped) and target chain:
 * - Strictly `Arbitrum USDC` for `< $500` (blending with Arbitrum's `$7.74–$499` crowd & `$0.10`/side tips)
 * - Strictly `Ethereum USDC` for `>= $500` when configured (blending with L1's larger crowd,
 *   with dynamic `~2.5x` live L1 gas tip capped at `$1.50`/side)
 * - High-fanout egress gas guardrail: for `>= 20` destination wallets, routes cleanly to
 *   `Arbitrum USDC` (`~$0.05` gas/leg) unless total transfer `>= $50,000` AND live L1 gas `<= 0.5 gwei`
 *   so large 50–100 wallet batches never exhaust the L1 egress submitter during a gas spike.
 * Amounts above `$1,000,000` round cleanly to `$250,000` buckets with zero artificial deposit cap.
 */
export function selectV2TrancheAndChain(
  usdEstimate: number,
  ethL1GasGwei?: number,
  ethContractsConfigured = true,
  ethUsdPrice = V2_DEFAULT_ETH_USD_PRICE,
  customTargetUsdcFn?: (tier: number, chain: V2ChainKey) => bigint,
  recipientCount = 1,
  snapMode: V2TrancheSnapMode = "floor",
  forcedTierUsd?: number,
): TrancheSelection | TrancheSelectionError {
  if (!Number.isFinite(usdEstimate) || usdEstimate <= 0) {
    return { ok: false, code: "invalid_amount", message: "Enter a positive SOL amount." };
  }
  if (usdEstimate > V2_MAX_BETA_TRANCHE_USD) {
    return {
      ok: false,
      code: "above_beta_cap",
      message: `Amount exceeds maximum single-transaction protocol limit.`,
    };
  }

  const forceArbitrumForFanout =
    recipientCount >= V2_HIGH_FANOUT_ARB_THRESHOLD &&
    !(
      usdEstimate >= V2_HIGH_FANOUT_ETH_MIN_USD &&
      ethL1GasGwei !== undefined &&
      ethL1GasGwei > 0 &&
      ethL1GasGwei <= V2_HIGH_FANOUT_ETH_MAX_GWEI
    );

  const chainForTier = (tier: number): V2ChainKey =>
    !forceArbitrumForFanout && ethContractsConfigured && tier >= V2_ETH_ROUTING_THRESHOLD_USD
      ? "ethereum"
      : "arbitrum";

  const requiredUsdFor = (tier: number, candidateChain: V2ChainKey): number => {
    if (customTargetUsdcFn) {
      return Number(customTargetUsdcFn(tier, candidateChain)) / 1e6;
    }
    const sizing =
      V2_STANDARDIZED_TIERS[candidateChain][tier] ?? getStandardizedTierSizing(tier, candidateChain);
    return (Number(sizing.standardizedLeg1TargetUsdc) / 1e6) * 1.005;
  };

  // Explicit bucket selection (e.g., user clicked a tier pill or bracket chip)
  let picked = 0;
  let pickedChain: V2ChainKey = "arbitrum";
  let lowerBracketUsd: number | undefined;
  let upperBracketUsd: number | undefined;

  if (forcedTierUsd !== undefined && Number.isFinite(forcedTierUsd) && forcedTierUsd >= V2_MIN_TRANCHE_USD) {
    const cleanForced = Math.round(forcedTierUsd);
    if (cleanForced > V2_MAX_BETA_TRANCHE_USD) {
      return {
        ok: false,
        code: "above_beta_cap",
        message: `Amount exceeds maximum single-transaction protocol limit.`,
      };
    }
    picked = cleanForced;
    pickedChain = chainForTier(cleanForced);
  } else {
    // Build ordered candidate tiers covering usdEstimate (including $250k whale buckets > $1M)
    const candidates: number[] = [...V2_TRANCHE_TIERS_USD];
    const stepUsd = 250_000;
    if (usdEstimate >= 1_000_000) {
      const floorWhale = Math.max(1_250_000, Math.floor(usdEstimate / stepUsd) * stepUsd);
      for (const w of [floorWhale - stepUsd, floorWhale, floorWhale + stepUsd]) {
        if (w > 1_000_000 && w <= V2_MAX_BETA_TRANCHE_USD && !candidates.includes(w)) {
          candidates.push(w);
        }
      }
      candidates.sort((a, b) => a - b);
    }

    let lowerIdx = -1;
    for (let i = 0; i < candidates.length; i++) {
      const t = candidates[i];
      if (usdEstimate >= requiredUsdFor(t, chainForTier(t))) {
        lowerIdx = i;
      }
    }

    const lowerTier = lowerIdx >= 0 ? candidates[lowerIdx] : undefined;
    const upperTier = lowerIdx + 1 < candidates.length ? candidates[lowerIdx + 1] : undefined;
    lowerBracketUsd = lowerTier;
    upperBracketUsd = upperTier;

    if (snapMode === "nearest") {
      const minTarget = requiredUsdFor(V2_MIN_TRANCHE_USD, "arbitrum");
      if (usdEstimate < 15) {
        return {
          ok: false,
          code: "below_min",
          message: `Minimum 1-Click private tranche is $${V2_MIN_TRANCHE_USD} USDC (~$${Math.ceil(minTarget)} minimum).`,
        };
      }
      if (lowerTier === undefined) {
        picked = V2_MIN_TRANCHE_USD;
        lowerBracketUsd = V2_MIN_TRANCHE_USD;
        upperBracketUsd = 50;
      } else if (upperTier === undefined) {
        picked = lowerTier;
      } else {
        const reqLower = requiredUsdFor(lowerTier, chainForTier(lowerTier));
        const reqUpper = requiredUsdFor(upperTier, chainForTier(upperTier));
        picked =
          Math.abs(usdEstimate - reqUpper) < Math.abs(usdEstimate - reqLower)
            ? upperTier
            : lowerTier;
      }
      pickedChain = chainForTier(picked);
    } else {
      if (lowerTier === undefined) {
        const minTarget = requiredUsdFor(V2_MIN_TRANCHE_USD, "arbitrum");
        return {
          ok: false,
          code: "below_min",
          message: `Minimum 1-Click private tranche is $${V2_MIN_TRANCHE_USD} USDC (~$${Math.ceil(minTarget)} minimum).`,
        };
      }
      picked = lowerTier;
      pickedChain = chainForTier(picked);
    }
  }

  const chain: V2ChainKey = pickedChain;
  const chainReason = forceArbitrumForFanout
    ? `${recipientCount}-wallet fanout routed via Arbitrum USDC (low egress gas guardrail)`
    : !ethContractsConfigured
      ? "routed via Arbitrum USDC (Arbitrum One Track B live)"
      : chain === "ethereum"
        ? "≥ $500 routed via Ethereum USDC"
        : "< $500 routed via Arbitrum USDC";

  const tierSizing =
    V2_STANDARDIZED_TIERS[chain][picked] ?? getStandardizedTierSizing(picked, chain);
  const keeperTipUsdc =
    chain === "ethereum"
      ? computeDynamicEthKeeperTipUsdc(ethL1GasGwei, ethUsdPrice)
      : V2_MAX_KEEPER_TIP_USDC;
  const recommendedLeg1Usdc = tierSizing.standardizedLeg1TargetUsdc;
  const estimatedChangeUsdc =
    tierSizing.expectedPostShieldUsdc > tierSizing.grossUnshieldUsdc
      ? tierSizing.expectedPostShieldUsdc - tierSizing.grossUnshieldUsdc
      : 0n;

  return {
    ok: true,
    trancheUsd: picked,
    trancheUsdc: tierSizing.trancheUsdc,
    chain,
    chainReason,
    keeperTipUsdc,
    tierSizing,
    recommendedLeg1Usdc,
    estimatedChangeUsdc,
    lowerBracketUsd,
    upperBracketUsd,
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

/** Coarse UTC epoch alignment (30m for Standard, 60m for Deep) to eliminate FIFO arrival correlation. */
export const V2_DWELL_EPOCH_SECS: Record<V2PrivacyLevel, number> = {
  standard: 1800, // 30-minute UTC epochs
  deep: 3600, // 60-minute UTC epochs
};

export function computeEpochAlignedDwellBase(level: V2PrivacyLevel, nowUnix: number): number {
  const preset = V2_PRIVACY_PRESETS[level];
  const epochSecs = V2_DWELL_EPOCH_SECS[level];
  return (Math.floor((nowUnix + preset.minDwellSecs) / epochSecs) + 1) * epochSecs;
}

export function samplePrivacyTimings(
  level: V2PrivacyLevel,
  nowUnix = Math.floor(Date.now() / 1000),
): { dwellSecs: number; targetDwellUnix: number; exitJitterSecs: number } {
  const preset = V2_PRIVACY_PRESETS[level];
  const epochBase = computeEpochAlignedDwellBase(level, nowUnix);
  const spreadSecs = Math.max(0, preset.maxDwellSecs - preset.minDwellSecs);
  const epochJitter = sampleCsprngInt(0, spreadSecs);
  const targetDwellUnix = epochBase + epochJitter;
  const dwellSecs = targetDwellUnix - nowUnix;
  const exitJitterSecs = sampleCsprngInt(preset.minJitterSecs, preset.maxJitterSecs);
  return {
    dwellSecs,
    targetDwellUnix,
    exitJitterSecs,
  };
}

export type V2SplitMode = "randomized" | "equal";

/** Minimum USDC per individual split leg (covers Mayan SWIFT min + keeper tip cleanly). */
export function minSplitLegUsdcForChain(chain: V2ChainKey): bigint {
  return chain === "ethereum" ? 15_000_000n : 5_000_000n; // $15 Eth L1, $5 Arbitrum
}

/**
 * Samples CSPRNG randomized weights (`[20..100]`) for `count` wallets (`1..=100`), returning
 * weights for `allocateRandomizedSplitUsdc`.
 */
export function sampleSplitWeights(count: number, mode: V2SplitMode = "randomized"): number[] {
  const n = Math.max(1, Math.min(100, Math.floor(count)));
  if (n === 1) return [100];
  if (mode === "equal") return Array.from({ length: n }, () => 100);
  // CSPRNG uneven weights in [20..100] so shares look naturally uneven without tiny dust legs
  return Array.from({ length: n }, () => sampleCsprngInt(20, 100));
}

/**
 * Exact floor-plus-remainder randomized weight allocator mirroring Lean 4 Theorem 14
 * (`split_sum_exact_and_positive`):
 * - `sum(result) === totalUsdc` (zero dust loss)
 * - `every leg >= minLegUsdc`
 * - `every leg <= totalUsdc`
 */
export function allocateRandomizedSplitUsdc(
  totalUsdc: bigint,
  weights: readonly number[],
  minLegUsdc = 5_000_000n,
): bigint[] {
  const n = weights.length;
  if (n === 0) throw new Error("At least 1 recipient is required.");
  if (n === 1) {
    if (totalUsdc < minLegUsdc) {
      throw new Error(`Amount must be at least $${Number(minLegUsdc) / 1e6} USDC.`);
    }
    return [totalUsdc];
  }
  const baseTotal = minLegUsdc * BigInt(n);
  if (totalUsdc < baseTotal) {
    throw new Error(
      `Splitting across ${n} wallets requires at least $${Number(baseTotal) / 1e6} USDC ($${Number(minLegUsdc) / 1e6}/wallet).`,
    );
  }
  const wBig = weights.map((w) => BigInt(Math.max(1, Math.floor(w))));
  let remWeight = wBig.reduce((acc, w) => acc + w, 0n);
  let remDist = totalUsdc - baseTotal;
  const out: bigint[] = [];
  for (let i = 0; i < n; i++) {
    if (i === n - 1) {
      out.push(minLegUsdc + remDist);
    } else {
      const share = remWeight === 0n ? 0n : (remDist * wBig[i]) / remWeight;
      out.push(minLegUsdc + share);
      remDist -= share;
      remWeight -= wBig[i];
    }
  }
  return out;
}

/**
 * Generates a monotonically non-decreasing staggered exit schedule across `legCount` wallets (`1..=100`)
 * mirroring Lean 4 Theorem 15 (`staggered_schedule_monotone_and_above_dwell`):
 * - Every leg satisfies `notBeforeUnix >= nowUnix + 3600` (mandatory Railgun PPOI floor)
 * - Scales inter-wallet spacing cleanly for large batches (up to 100 wallets) so all exits settle
 *   within a natural staggered window without taking weeks
 * - Every leg gets an independent CSPRNG `exitJitterSecs` in `[120, 900]`
 */
export function sampleStaggeredLegSchedule(
  level: V2PrivacyLevel,
  legCount: number,
  nowUnix = Math.floor(Date.now() / 1000),
): Array<{ notBeforeUnix: number; deltaDelaySecs: number; exitJitterSecs: number }> {
  const n = Math.max(1, Math.min(100, Math.floor(legCount)));
  const preset = V2_PRIVACY_PRESETS[level];
  const base = samplePrivacyTimings(level, nowUnix);
  const out: Array<{ notBeforeUnix: number; deltaDelaySecs: number; exitJitterSecs: number }> = [
    { notBeforeUnix: base.targetDwellUnix, deltaDelaySecs: 0, exitJitterSecs: base.exitJitterSecs },
  ];
  let cursor = base.targetDwellUnix;
  const [minStep, maxStep] =
    n <= 8
      ? level === "deep"
        ? [2700, 10_800] // 45m–3h per hop
        : [600, 2400] // 10–40m per hop
      : n <= 25
        ? level === "deep"
          ? [600, 2400] // 10–40m per hop
          : [120, 480] // 2–8m per hop
        : level === "deep"
          ? [180, 720] // 3–12m per hop (~12h total for 100 wallets)
          : [30, 150]; // 30s–2.5m per hop (~2.5h total for 100 wallets)

  for (let i = 1; i < n; i++) {
    const delta = sampleCsprngInt(minStep, maxStep);
    cursor += delta;
    const jitter = sampleCsprngInt(preset.minJitterSecs, preset.maxJitterSecs);
    out.push({ notBeforeUnix: cursor, deltaDelaySecs: delta, exitJitterSecs: jitter });
  }
  return out;
}
