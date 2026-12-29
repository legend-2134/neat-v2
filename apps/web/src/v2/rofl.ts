// Oasis Sapphire ROFL metadata discovery, `NeatJobQueue.sol` status polling,
// Hashcash-PoW-protected `POST /v1/jobs` submission, and Leg 1 SOL -> Native USDC quoting.

import { AbiCoder, getAddress, hexlify, keccak256, toUtf8Bytes } from "ethers";
import { base64ToBytes } from "../base58";
import {
  RAILGUN_PROXY_V2,
  V2_AUTO_STAGGER_ARB_MIN_USD,
  V2_AUTO_STAGGER_ETH_MIN_USD,
  V2_DEFAULT_POW_DIFFICULTY_BITS,
  V2_ETH_MAX_KEEPER_TIP_USDC,
  V2_ETH_ROUTING_THRESHOLD_USD,
  V2_HIGH_FANOUT_ARB_THRESHOLD,
  V2_HIGH_FANOUT_ETH_MAX_GWEI,
  V2_HIGH_FANOUT_ETH_MIN_USD,
  V2_MAX_KEEPER_TIP_USDC,
  V2_RAILGUN_SHIELD_FEE_BPS,
  V2_RAILGUN_UNSHIELD_FEE_BPS,
  computeDisplayedSpreadBps,
  quantizeTotalGrossUsdc,
  selectV2AnyAmountChain,
  selectV2TrancheAndChain,
  type TrancheSelection,
  type V2ChainConfig,
  type V2ChainKey,
  type V2RuntimeConfig,
  type V2TrancheSnapMode,
} from "./config";
import type { V2TransferRecord } from "./compliance";
import { encodePredictShieldForwarderCalldata, type TrackBShieldParams } from "./crypto";
import { POW_HEADER_NAME } from "./pow";

const abi = AbiCoder.defaultAbiCoder();
const GET_JOB_STATUS_SELECTOR = keccak256(toUtf8Bytes("getJobStatus(bytes32)")).slice(0, 10);
const RAILGUN_TREE_NUMBER_SELECTOR = keccak256(toUtf8Bytes("treeNumber()")).slice(0, 10);
const STORAGE_KEY_V2_TRANSFERS = "neat_v2_transfers_v1";
const STORAGE_KEY_V2_COUNTER = "neat_v2_transfer_counter_v1";

export interface RoflEnclaveMetadata {
  x25519PubkeyHex: string;
  submitterAddrHex: string;
  ingressSubmitterAddrHex: string;
  egressSubmitterAddrHex: string;
  sapphireSubmitterAddrHex: string;
  roflAppId: string;
  powDifficultyBits: number;
  source: "sapphire" | "relay" | "env";
  attested: boolean;
}

export type SapphireQueueStatus = "unknown" | "pending" | "completed" | "aborted_to_origin";
export type V2InputAsset = "SOL" | "USDC";

/** Native Solana SPL USDC mint address. */
export const SOL_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
/** Native SOL mint sentinel used by LI.FI / deBridge. */
export const SOL_NATIVE_MINT = "11111111111111111111111111111111";

/** NEAR Intents 1Click canonical asset IDs (verified live against `/v0/tokens`). */
export const NEAR_INTENTS_API_BASE = "https://1click.chaindefuser.com";
export const NEAR_INTENTS_ASSET_IDS = {
  sol: "nep141:sol.omft.near",
  solUsdc: "nep141:sol-5ce3bf3a31af18be40ba30f721101b4341690186.omft.near",
  ethUsdc: "nep141:eth-0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48.omft.near",
  arbUsdc: "nep141:arb-0xaf88d065e77c8cc2239327c5edb3a432268e5831.omft.near",
} as const;

/** One-time deposit address quote validity window: 60 minutes (NEAR Intents accepts up to 24h). */
export const V2_DEPOSIT_QUOTE_VALIDITY_SECS = 3600;

export interface NearIntentsDepositQuote {
  inputAsset: V2InputAsset;
  chain: V2ChainKey;
  /** Unique one-time Solana deposit address (present when `dry: false`). */
  depositAddress: string;
  /** Exact input amount in base units (lamports for SOL, 6-dec micro-USDC for USDC). */
  amountInBaseUnits: bigint;
  /** Human-readable formatted input amount (e.g. "88.1473" or "5142.20"). */
  amountInFormatted: string;
  amountInUsd: number;
  /** Guaranteed Native USDC output delivered to `predictedForwarder` (6-dec micro-USDC). */
  amountOutUsdc: bigint;
  amountOutFormatted: string;
  /** Estimated settlement time in seconds once deposit lands (~20-30s). */
  timeEstimateSecs: number;
  /** Quote expiry ISO timestamp and Unix seconds. */
  deadlineIso: string;
  deadlineUnix: number;
}

export interface NearIntentsDepositStatus {
  status: string;
  originTxHash?: string;
  destinationTxHash?: string;
}

export interface V2BracketOption {
  tierUsd: number;
  chain: V2ChainKey;
  estDepositFormatted: string;
}

export interface V2AllInQuote {
  /** Input currency selected by user (`SOL` or `USDC`). */
  inputAsset: V2InputAsset;
  /** User's requested SOL input lamports (or equivalent SOL lamports when inputAsset === "USDC"). */
  solLamports: bigint;
  /** Calibrated SOL input lamports targeting the selected tier's standardized pre-shield USDC band (<= solLamports). */
  calibratedSolLamports: bigint;
  /** Exact deposit amount formatted for the selected `inputAsset` (SOL or Solana USDC). */
  depositAmountFormatted: string;
  /** Exact deposit amount in base units (`9` decimals for SOL, `6` decimals for USDC). */
  depositAmountBaseUnits: bigint;
  /** Estimated deposit-to-forwarder fill time in seconds (~20-30s). */
  depositTimeEstimateSecs: number;
  solUsdPrice: number;
  inputUsd: number;
  selection: TrancheSelection;
  leg1BridgeLabel: string;
  leg1EstimatedUsdc: bigint;
  leg1SpreadBps: number;
  leg1FeeBps: number;
  keeperTipBps: number;
  railgunFeeBps: number;
  mayanSpreadBps: number;
  privateBufferBps: number;
  /** Direct protocol + bridge + keeper fees (excluding user's private 0zk change buffer). */
  protocolFeesBps: number;
  /** Exact visible deposit-to-received net difference in bps: `(exactDeposit - estimatedReceived) / exactDeposit`. */
  totalEstimatedFeeBps: number;
  estimatedNetSolOut: number;
  /** True when a 1->1 send is eligible for automatic 2–3 leg staggered unshielding inside TDX. */
  autoStaggerEligible: boolean;
  /** One-click surrounding bucket choices (empty in v2.4.0 true any-amount mode). */
  bracketOptions: V2BracketOption[];
  /** Ready-to-sign Solana transaction bytes if a live Wallet Connect bridge returned calldata. */
  leg1SolanaTxBytes?: Uint8Array;
}

/**
 * Calibrates exact-in SOL lamports so Leg 1 delivers tightly at the selected tier's standardized
 * pre-shield USDC target (`targetLeg1Usdc`) rather than drifting with arbitrary SOL inputs.
 * Never exceeds `requestedSolLamports` (any excess SOL remains untouched in Wallet A).
 */
export function calibrateLeg1SolLamports(
  requestedSolLamports: bigint,
  quotedUsdcOut: bigint,
  targetLeg1Usdc: bigint,
): bigint {
  if (requestedSolLamports <= 0n || quotedUsdcOut <= 0n || targetLeg1Usdc <= 0n) {
    return requestedSolLamports;
  }
  if (quotedUsdcOut <= targetLeg1Usdc) {
    return requestedSolLamports;
  }
  const calibrated =
    (requestedSolLamports * targetLeg1Usdc + quotedUsdcOut - 1n) / quotedUsdcOut;
  if (calibrated <= 0n) return 1n;
  return calibrated < requestedSolLamports ? calibrated : requestedSolLamports;
}

async function evmRpcCall(rpcUrls: readonly string[], method: string, params: unknown[]): Promise<unknown> {
  let lastErr: Error | null = null;
  for (const url of rpcUrls) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
      if (json.error) throw new Error(json.error.message || "RPC error");
      return json.result;
    } catch (e) {
      lastErr = e instanceof Error ? e : new Error(String(e));
    }
  }
  throw lastErr ?? new Error(`All RPC endpoints failed for ${method}`);
}

/**
 * Zero-trust Oasis Sapphire ROFL metadata discovery:
 * 1. Queries Sapphire RPC (`rofl_appMetadata` / `oasis_callDataPublicKey` health check) and/or ROFL relay `/health`
 *    when configured, cross-verifying the 32-byte X25519 pubkey format.
 * 2. Falls back cleanly to `VITE_ROFL_X25519_PUBKEY_FALLBACK` for local/testnet development.
 */
export async function discoverRoflEnclaveMetadata(
  cfg: V2RuntimeConfig,
  fetchImpl: typeof fetch = fetch,
): Promise<RoflEnclaveMetadata> {
  const isHex32 = (s: string) => /^0x[0-9a-fA-F]{64}$/.test(s);

  // 1. Try Oasis Nexus on-chain ROFL instance metadata (authoritative Sapphire replica metadata)
  if (cfg.roflAppId && cfg.sapphireRpcUrl) {
    const isTestnet = cfg.sapphireRpcUrl.toLowerCase().includes("testnet");
    const nexusBase = isTestnet
      ? "https://testnet.nexus.oasis.io"
      : "https://nexus.oasis.io";
    try {
      const res = await fetchImpl(
        `${nexusBase}/v1/sapphire/rofl_apps/${encodeURIComponent(cfg.roflAppId)}/instances`,
        { headers: { Accept: "application/json" } },
      );
      if (res.ok) {
        const j = (await res.json()) as {
          instances?: Array<{ metadata?: Record<string, string> }>;
        };
        for (const inst of j.instances ?? []) {
          const md = inst.metadata;
          const pub = md?.["net.oasis.app.neat_x25519_pubkey"] || md?.neat_x25519_pubkey;
          if (pub && isHex32(pub)) {
            const ingress =
              md?.["net.oasis.app.neat_ingress_submitter_addr"] ||
              md?.neat_ingress_submitter_addr ||
              md?.["net.oasis.app.neat_submitter_addr"] ||
              md?.neat_submitter_addr ||
              "";
            const egress =
              md?.["net.oasis.app.neat_egress_submitter_addr"] ||
              md?.neat_egress_submitter_addr ||
              "";
            const sapphire =
              md?.["net.oasis.app.neat_sapphire_submitter_addr"] ||
              md?.neat_sapphire_submitter_addr ||
              "";
            return {
              x25519PubkeyHex: pub.toLowerCase(),
              submitterAddrHex: ingress,
              ingressSubmitterAddrHex: ingress,
              egressSubmitterAddrHex: egress,
              sapphireSubmitterAddrHex: sapphire,
              roflAppId: cfg.roflAppId,
              powDifficultyBits: V2_DEFAULT_POW_DIFFICULTY_BITS,
              source: "sapphire",
              attested: true,
            };
          }
        }
      }
    } catch {
      // Fall through to Sapphire RPC / relay / env fallback
    }

    try {
      const res = await fetchImpl(cfg.sapphireRpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "rofl_app",
          params: [cfg.roflAppId],
        }),
      });
      if (res.ok) {
        const j = (await res.json()) as {
          result?: { metadata?: Record<string, string> };
        };
        const md = j.result?.metadata;
        const pub = md?.["net.oasis.app.neat_x25519_pubkey"] || md?.neat_x25519_pubkey;
        if (pub && isHex32(pub)) {
          const ingress =
            md?.["net.oasis.app.neat_ingress_submitter_addr"] ||
            md?.neat_ingress_submitter_addr ||
            md?.["net.oasis.app.neat_submitter_addr"] ||
            md?.neat_submitter_addr ||
            "";
          const egress =
            md?.["net.oasis.app.neat_egress_submitter_addr"] ||
            md?.neat_egress_submitter_addr ||
            "";
          const sapphire =
            md?.["net.oasis.app.neat_sapphire_submitter_addr"] ||
            md?.neat_sapphire_submitter_addr ||
            "";
          return {
            x25519PubkeyHex: pub.toLowerCase(),
            submitterAddrHex: ingress,
            ingressSubmitterAddrHex: ingress,
            egressSubmitterAddrHex: egress,
            sapphireSubmitterAddrHex: sapphire,
            roflAppId: cfg.roflAppId,
            powDifficultyBits: V2_DEFAULT_POW_DIFFICULTY_BITS,
            source: "sapphire",
            attested: true,
          };
        }
      }
    } catch {
      // Fall through to relay / env fallback
    }
  }

  // 2. Try ROFL relay `/health` across configured replicas (automatic Replica 0 -> Replica 1 failover)
  const relayCandidates =
    cfg.roflRelayUrls && cfg.roflRelayUrls.length > 0
      ? cfg.roflRelayUrls
      : cfg.roflRelayUrl
        ? [cfg.roflRelayUrl]
        : [];
  for (const relay of relayCandidates) {
    try {
      const base = relay.replace(/\/+$/, "");
      const res = await fetchImpl(`${base}/health`, { headers: { Accept: "application/json" } });
      if (res.ok) {
        const j = (await res.json()) as {
          neat_x25519_pubkey?: string;
          neat_submitter_addr?: string;
          neat_ingress_submitter_addr?: string;
          neat_egress_submitter_addr?: string;
          neat_sapphire_submitter_addr?: string;
          pow_difficulty_bits?: number;
        };
        if (j.neat_x25519_pubkey && isHex32(j.neat_x25519_pubkey)) {
          const ingress = j.neat_ingress_submitter_addr || j.neat_submitter_addr || "";
          return {
            x25519PubkeyHex: j.neat_x25519_pubkey.toLowerCase(),
            submitterAddrHex: ingress,
            ingressSubmitterAddrHex: ingress,
            egressSubmitterAddrHex: j.neat_egress_submitter_addr || "",
            sapphireSubmitterAddrHex: j.neat_sapphire_submitter_addr || "",
            roflAppId: cfg.roflAppId || "rofl-relay-discovered",
            powDifficultyBits:
              typeof j.pow_difficulty_bits === "number"
                ? j.pow_difficulty_bits
                : V2_DEFAULT_POW_DIFFICULTY_BITS,
            source: "relay",
            attested: Boolean(cfg.roflAppId),
          };
        }
      }
    } catch {
      // Try next replica URL before falling through to env fallback
    }
  }

  // 3. Explicit `.env` fallback for Sapphire testnet / local smoke testing
  if (cfg.roflX25519PubkeyFallback && isHex32(cfg.roflX25519PubkeyFallback)) {
    return {
      x25519PubkeyHex: cfg.roflX25519PubkeyFallback.toLowerCase(),
      submitterAddrHex: "",
      ingressSubmitterAddrHex: "",
      egressSubmitterAddrHex: "",
      sapphireSubmitterAddrHex: "",
      roflAppId: cfg.roflAppId || "env-fallback",
      powDifficultyBits: V2_DEFAULT_POW_DIFFICULTY_BITS,
      source: "env",
      attested: false,
    };
  }

  throw new Error(
    "Enclave X25519 public key unavailable — configure VITE_ROFL_APP_ID, VITE_ROFL_RELAY_URL, or VITE_ROFL_X25519_PUBKEY_FALLBACK.",
  );
}

/**
 * Polls `NeatJobQueue.getJobStatus(bytes32 jobId)` on Oasis Sapphire by opaque `jobId` hash.
 */
export async function pollSapphireJobStatus(
  sapphireRpcUrl: string,
  queueContract: string,
  jobIdHex: string,
): Promise<{ status: SapphireQueueStatus; notBefore: number }> {
  if (!sapphireRpcUrl || !queueContract) {
    return { status: "unknown", notBefore: 0 };
  }
  const encoded = `${GET_JOB_STATUS_SELECTOR}${abi.encode(["bytes32"], [jobIdHex]).slice(2)}`;
  const raw = (await evmRpcCall([sapphireRpcUrl], "eth_call", [
    { to: getAddress(queueContract), data: encoded },
    "latest",
  ])) as string;
  if (!raw || raw === "0x") return { status: "unknown", notBefore: 0 };
  const [statusCode, notBefore] = abi.decode(["uint8", "uint64"], raw);
  const code = Number(statusCode);
  const status: SapphireQueueStatus =
    code === 1
      ? "pending"
      : code === 2
        ? "completed"
        : code === 3
          ? "aborted_to_origin"
          : "unknown";
  return { status, notBefore: Number(notBefore) };
}

/**
 * Submits the X25519-sealed job payload to `POST /v1/jobs` with `X-Neat-Pow` Hashcash header,
 * automatically failing over across configured ROFL replica URLs (`relayUrls` / `relayUrl`).
 * MUST return HTTP 200/201 BEFORE the UI prompts the user's Solana wallet to send SOL!
 */
export async function submitSealedJobToRoflRelay(params: {
  relayUrl?: string;
  relayUrls?: readonly string[];
  jobIdHex: string;
  notBefore: number;
  sealedBytes: Uint8Array;
  powNonce: string;
  fetchImpl?: typeof fetch;
}): Promise<{ jobId: string; status: string; relayUrl: string }> {
  const candidates = Array.from(
    new Set(
      [...(params.relayUrls ?? []), ...(params.relayUrl ? [params.relayUrl] : [])]
        .map((u) => u.trim().replace(/\/+$/, ""))
        .filter(Boolean),
    ),
  );
  if (!candidates.length) {
    throw new Error("ROFL relay URL (VITE_ROFL_RELAY_URLS / VITE_ROFL_RELAY_URL) is not configured.");
  }
  const fetcher = params.fetchImpl ?? fetch;
  const payloadBody = JSON.stringify({
    job_id: params.jobIdHex,
    not_before: params.notBefore,
    encrypted_payload_hex: hexlify(params.sealedBytes),
  });

  let lastDetail = "unreachable";
  for (const base of candidates) {
    try {
      const res = await fetcher(`${base}/v1/jobs`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [POW_HEADER_NAME]: params.powNonce,
        },
        body: payloadBody,
      });
      if (res.status === 200 || res.status === 201) {
        const body = (await res.json()) as { job_id?: string; status?: string };
        return {
          jobId: body.job_id || params.jobIdHex,
          status: body.status || "accepted",
          relayUrl: base,
        };
      }
      let detail = `HTTP ${res.status}`;
      try {
        const errJson = (await res.json()) as { error?: string };
        if (errJson.error) detail = `${detail}: ${errJson.error}`;
      } catch {
        // ignore parse failure
      }
      lastDetail = detail;
      // Client-side validation / PoW errors (400/403) won't succeed on another replica; abort immediately.
      if (res.status === 400 || res.status === 403) {
        break;
      }
    } catch (e) {
      lastDetail = e instanceof Error ? e.message : String(e);
    }
  }
  throw new Error(`Enclave relay rejected job (${lastDetail}) — Solana funds were NOT sent.`);
}

/** Queries counterfactual CREATE2 `ShieldForwarderFactory.predictAddress(p)` on Arbitrum/Ethereum. */
export async function queryPredictedShieldForwarder(
  chainCfg: V2ChainConfig,
  shieldParams: TrackBShieldParams,
): Promise<string> {
  if (!chainCfg.shieldFactoryAddress) {
    throw new Error(`ShieldForwarderFactory address not configured for ${chainCfg.label}.`);
  }
  const calldata = encodePredictShieldForwarderCalldata(shieldParams);
  const res = (await evmRpcCall(chainCfg.rpcUrls, "eth_call", [
    { to: getAddress(chainCfg.shieldFactoryAddress), data: calldata },
    "latest",
  ])) as string;
  const [addr] = abi.decode(["address"], res);
  return getAddress(addr as string);
}

/** Queries live `RailgunSmartWallet.treeNumber()` on Arbitrum/Ethereum (fallback: arb=2, eth=5). */
export async function queryRailgunTreeNumber(chainCfg: V2ChainConfig): Promise<number> {
  const fallback = chainCfg.key === "arbitrum" ? 2 : 5;
  try {
    const res = (await evmRpcCall(chainCfg.rpcUrls, "eth_call", [
      { to: getAddress(RAILGUN_PROXY_V2), data: RAILGUN_TREE_NUMBER_SELECTOR },
      "latest",
    ])) as string;
    if (!res || res === "0x") return fallback;
    const [tn] = abi.decode(["uint256"], res);
    const num = Number(tn);
    return Number.isInteger(num) && num >= 0 && num < 65_536 ? num : fallback;
  } catch {
    return fallback;
  }
}

/** Fetches live Arbitrum/Ethereum L1 gas price (gwei) — returns `undefined` on transient RPC failure. */
export async function fetchEthGasGwei(ethRpcUrls: readonly string[]): Promise<number | undefined> {
  try {
    const hex = (await evmRpcCall(ethRpcUrls, "eth_gasPrice", [])) as string;
    const wei = BigInt(hex);
    return Number(wei) / 1e9;
  } catch {
    return undefined;
  }
}

let cachedSolPrice: { usd: number; fetchedAtMs: number } | null = null;

/** Fetches live SOL/USD price from NEAR Intents `/v0/tokens` (60s in-memory cache). */
export async function fetchNearIntentsSolUsdPrice(
  fetchImpl: typeof fetch = fetch,
): Promise<number> {
  const now = Date.now();
  if (cachedSolPrice && now - cachedSolPrice.fetchedAtMs < 60_000 && cachedSolPrice.usd > 0) {
    return cachedSolPrice.usd;
  }
  const res = await fetchImpl(`${NEAR_INTENTS_API_BASE}/v0/tokens`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`NEAR Intents tokens HTTP ${res.status}`);
  const list = (await res.json()) as Array<{
    assetId?: string;
    blockchain?: string;
    symbol?: string;
    price?: number;
  }>;
  const sol = list.find(
    (t) => t.assetId === NEAR_INTENTS_ASSET_IDS.sol || (t.blockchain === "sol" && t.symbol === "SOL"),
  );
  const usd = Number(sol?.price || 0);
  if (!Number.isFinite(usd) || usd <= 0) {
    throw new Error("SOL/USD price unavailable from NEAR Intents");
  }
  cachedSolPrice = { usd, fetchedAtMs: now };
  return usd;
}

/**
 * Computes the lean standardized Leg 1 arrival target (and hard minimum solvent arrival) for
 * Deposit-Address mode (`FLEX_INPUT`). Supports 1..8 chained multi-wallet split legs by summing
 * exact per-leg `grossUnshieldForTranche(leg_i)` (matching Lean 4 Theorem 13 `chained_unshield_solvency`)
 * while guaranteeing `minAmountOut >= minArrivalUsdc` even at worst-case slippage.
 */
export function computeDepositTargetUsdc(
  trancheUsd: number,
  chain: V2ChainKey,
  inputAsset: V2InputAsset,
  legAmountsUsdc?: readonly bigint[],
): { targetUsdc: bigint; minArrivalUsdc: bigint; slippageBps: number } {
  const trancheUsdc = BigInt(trancheUsd) * 1_000_000n;
  const keeperTipUsdc = chain === "ethereum" ? V2_ETH_MAX_KEEPER_TIP_USDC : V2_MAX_KEEPER_TIP_USDC;
  const legs = legAmountsUsdc && legAmountsUsdc.length > 0 ? legAmountsUsdc : [trancheUsdc];
  let totalGrossUnshieldUsdc = 0n;
  for (const leg of legs) {
    totalGrossUnshieldUsdc += (leg * 10_000n + 9_974n) / 9_975n;
  }
  const minPreShieldUsdc = (totalGrossUnshieldUsdc * 10_000n + 9_974n) / 9_975n;
  const minArrivalUsdc = minPreShieldUsdc + keeperTipUsdc;

  const isUsdc = inputAsset === "USDC";
  const slippageBps = isUsdc ? 15 : 50;
  const minBuf = isUsdc ? 250_000n : 300_000n;
  const pctBuf = (trancheUsdc * (isUsdc ? 20n : 55n)) / 10_000n;
  const buffer = pctBuf > minBuf ? pctBuf : minBuf;
  const quantum = 250_000n; // $0.25 clean tier quantum
  const rawTarget = minArrivalUsdc + buffer;
  const targetUsdc = ((rawTarget + quantum - 1n) / quantum) * quantum;
  return { targetUsdc, minArrivalUsdc, slippageBps };
}

/**
 * Requests a calibrated `FLEX_INPUT` quote (dry preview or live one-time Solana deposit address)
 * from NEAR Intents 1Click (`1click.chaindefuser.com`) targeting our counterfactual `ShieldForwarder`.
 *
 * Uses calibrated `FLEX_INPUT` instead of `EXACT_OUTPUT` so solvers quote actual market spread
 * (`~0.04%` USDC / `~0.26%` SOL) instead of baking the full slippage tolerance into upfront deposit,
 * while guaranteeing `minAmountOut >= minArrivalUsdc` (100% Railgun solvency).
 */
export async function fetchNearIntentsDepositQuote(params: {
  dry: boolean;
  inputAsset: V2InputAsset;
  chain: V2ChainKey;
  targetUsdcAmount: bigint;
  minArrivalUsdc?: bigint;
  predictedForwarder: string;
  refundSolAddress: string;
  solUsdPrice?: number;
  validitySecs?: number;
  fetchImpl?: typeof fetch;
}): Promise<NearIntentsDepositQuote> {
  const fetcher = params.fetchImpl ?? fetch;
  const validitySecs = Math.max(300, Math.min(86_400, params.validitySecs ?? V2_DEPOSIT_QUOTE_VALIDITY_SECS));
  const deadlineUnix = Math.floor(Date.now() / 1000) + validitySecs;
  const deadlineIso = new Date(deadlineUnix * 1000).toISOString();

  const originAsset =
    params.inputAsset === "USDC" ? NEAR_INTENTS_ASSET_IDS.solUsdc : NEAR_INTENTS_ASSET_IDS.sol;
  const destinationAsset =
    params.chain === "ethereum" ? NEAR_INTENTS_ASSET_IDS.ethUsdc : NEAR_INTENTS_ASSET_IDS.arbUsdc;
  const slippageTolerance = params.inputAsset === "USDC" ? 15 : 50; // 0.15% USDC, 0.50% SOL
  const minRequiredOut = params.minArrivalUsdc ?? params.targetUsdcAmount;

  async function callFlexQuote(dry: boolean, amountBaseUnits: bigint) {
    const res = await fetcher(`${NEAR_INTENTS_API_BASE}/v0/quote`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        dry,
        swapType: "FLEX_INPUT",
        slippageTolerance,
        originAsset,
        depositType: "ORIGIN_CHAIN",
        destinationAsset,
        amount: amountBaseUnits.toString(),
        refundTo: params.refundSolAddress,
        refundType: "ORIGIN_CHAIN",
        recipient: params.predictedForwarder,
        recipientType: "DESTINATION_CHAIN",
        deadline: deadlineIso,
      }),
    });
    const j = (await res.json()) as {
      message?: string;
      quote?: {
        depositAddress?: string;
        amountIn?: string;
        amountInFormatted?: string;
        amountInUsd?: string;
        amountOut?: string;
        amountOutFormatted?: string;
        minAmountOut?: string;
        timeEstimate?: number;
        deadline?: string;
      };
    };
    if (!res.ok || !j.quote?.amountIn || !j.quote?.amountOut) {
      throw new Error(j.message || `NEAR Intents quote failed (HTTP ${res.status})`);
    }
    return j.quote;
  }

  // Compute initial calibrated input estimate
  let estIn: bigint;
  if (params.inputAsset === "USDC") {
    const cushion = (params.targetUsdcAmount * 10n) / 10_000n;
    estIn = params.targetUsdcAmount + (cushion > 250_000n ? cushion : 250_000n);
  } else {
    const price =
      params.solUsdPrice && params.solUsdPrice > 0
        ? params.solUsdPrice
        : await fetchNearIntentsSolUsdPrice(fetcher);
    const targetUsd = Number(params.targetUsdcAmount) / 1e6;
    estIn = BigInt(Math.max(10_000, Math.ceil(((targetUsd * 1.0035) / price) * 1e9)));
  }

  // Probe once dry to get exact live solver exchange rate, then lock exact calibrated FLEX_INPUT
  const probe = await callFlexQuote(true, estIn);
  const probeOut = BigInt(probe.amountOut || "0");
  let finalQuote = probe;

  if (probeOut > 0n) {
    const desiredOut = params.targetUsdcAmount;
    const minOutProbe = BigInt(probe.minAmountOut || "0");
    const needsRecalibration =
      !params.dry ||
      probeOut < desiredOut ||
      minOutProbe < minRequiredOut ||
      probeOut > desiredOut + (desiredOut * 20n) / 10_000n;

    if (needsRecalibration) {
      // Scale input proportionally so amountOut hits desiredOut (+5 bps rounding cushion)
      let calibratedIn =
        (estIn * desiredOut + probeOut - 1n) / probeOut;
      calibratedIn = calibratedIn + (calibratedIn * 5n) / 10_000n + 1n;
      // Ensure worst-case minAmountOut >= minRequiredOut
      const expectedMinOut = (desiredOut * BigInt(10_000 - slippageTolerance)) / 10_000n;
      if (expectedMinOut < minRequiredOut) {
        const safeTarget =
          (minRequiredOut * 10_000n + BigInt(10_000 - slippageTolerance) - 1n) /
          BigInt(10_000 - slippageTolerance);
        calibratedIn = (estIn * safeTarget + probeOut - 1n) / probeOut;
        calibratedIn = calibratedIn + (calibratedIn * 5n) / 10_000n + 1n;
      }
      finalQuote = await callFlexQuote(params.dry, calibratedIn);
    }
  } else if (!params.dry) {
    finalQuote = await callFlexQuote(false, estIn);
  }

  const depositAddress = finalQuote.depositAddress || "";
  if (!params.dry && !depositAddress) {
    throw new Error("NEAR Intents did not return a one-time Solana deposit address.");
  }
  const actualDeadlineIso = finalQuote.deadline || deadlineIso;
  const actualDeadlineUnix = Math.floor(Date.parse(actualDeadlineIso) / 1000) || deadlineUnix;
  return {
    inputAsset: params.inputAsset,
    chain: params.chain,
    depositAddress,
    amountInBaseUnits: BigInt(finalQuote.amountIn || estIn.toString()),
    amountInFormatted: finalQuote.amountInFormatted || "0",
    amountInUsd: Number(finalQuote.amountInUsd || "0"),
    amountOutUsdc: BigInt(finalQuote.amountOut || params.targetUsdcAmount.toString()),
    amountOutFormatted: finalQuote.amountOutFormatted || (Number(params.targetUsdcAmount) / 1e6).toFixed(2),
    timeEstimateSecs: Number(finalQuote.timeEstimate || 25),
    deadlineIso: actualDeadlineIso,
    deadlineUnix: actualDeadlineUnix,
  };
}

export interface NearIntentsAppFee {
  /** NEAR-compatible `intents.near` account ID (lowercase `0x...` EVM address, 64-hex implicit account, or `.near` account). */
  recipient: string;
  /** Fee in basis points (100 = 1.00%). */
  fee: number;
}

function normalizeNearIntentsFeeRecipient(raw: string): string {
  const s = raw.trim();
  if (!s) return "";
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) return s.toLowerCase();
  if (/^[0-9a-fA-F]{64}$/.test(s)) return s.toLowerCase();
  if (/^[a-z0-9._-]+\.near$/i.test(s)) return s.toLowerCase();
  return "";
}

/**
 * Builds NEAR Intents 1Click `appFees` entries from runtime config.
 * Uses lowercase `feeEvmAddress` (`0x...`) so accrued fees are directly claimable on `intents.near`
 * via the treasury EVM wallet. When `burnFeeRecipient` is set, splits fees 50/50 cleanly.
 */
export function buildNearIntentsAppFees(
  cfg: Pick<V2RuntimeConfig, "leg1AppFeeBps" | "feeEvmAddress" | "burnFeeRecipient">,
): NearIntentsAppFee[] {
  const totalBps = Math.max(0, Math.min(500, Math.floor(cfg.leg1AppFeeBps || 0)));
  if (totalBps <= 0) return [];
  const treasury = normalizeNearIntentsFeeRecipient(cfg.feeEvmAddress || "");
  const burn = normalizeNearIntentsFeeRecipient(cfg.burnFeeRecipient || "");
  if (treasury && burn && treasury !== burn) {
    const burnBps = Math.floor(totalBps / 2);
    const treasuryBps = totalBps - burnBps;
    const entries: NearIntentsAppFee[] = [];
    if (treasuryBps > 0) entries.push({ recipient: treasury, fee: treasuryBps });
    if (burnBps > 0) entries.push({ recipient: burn, fee: burnBps });
    return entries;
  }
  const single = treasury || burn;
  return single ? [{ recipient: single, fee: totalBps }] : [];
}

/**
 * Neat v2.4.0 "True Any-Amount" exact-input NEAR Intents 1Click `FLEX_INPUT` quote:
 * Quotes and mints a one-time Solana deposit address for the user's EXACT typed `amountBaseUnits`
 * (e.g. `40.0000 SOL` or `1234.00 USDC`) with zero bucket flooring.
 */
export async function fetchNearIntentsExactInputQuote(params: {
  dry: boolean;
  inputAsset: V2InputAsset;
  chain: V2ChainKey;
  amountBaseUnits: bigint;
  predictedForwarder: string;
  refundSolAddress: string;
  appFees?: readonly NearIntentsAppFee[];
  validitySecs?: number;
  fetchImpl?: typeof fetch;
}): Promise<NearIntentsDepositQuote> {
  const fetcher = params.fetchImpl ?? fetch;
  if (params.amountBaseUnits <= 0n) {
    throw new Error(`Enter a positive ${params.inputAsset} amount.`);
  }
  const originAsset =
    params.inputAsset === "USDC" ? NEAR_INTENTS_ASSET_IDS.solUsdc : NEAR_INTENTS_ASSET_IDS.sol;
  const destinationAsset =
    params.chain === "ethereum" ? NEAR_INTENTS_ASSET_IDS.ethUsdc : NEAR_INTENTS_ASSET_IDS.arbUsdc;
  const validity = Math.max(600, Math.min(86_400, params.validitySecs ?? V2_DEPOSIT_QUOTE_VALIDITY_SECS));
  const deadlineUnix = Math.floor(Date.now() / 1000) + validity;
  const deadlineIso = new Date(deadlineUnix * 1000).toISOString();
  const slippageTolerance = params.inputAsset === "USDC" ? 15 : 50;
  const validAppFees = (params.appFees ?? []).filter(
    (f) => f && f.recipient && Number.isInteger(f.fee) && f.fee > 0,
  );

  const reqBody: Record<string, unknown> = {
    dry: params.dry,
    swapType: "FLEX_INPUT",
    slippageTolerance,
    originAsset,
    depositType: "ORIGIN_CHAIN",
    destinationAsset,
    amount: params.amountBaseUnits.toString(),
    refundTo: params.refundSolAddress,
    refundType: "ORIGIN_CHAIN",
    recipient: params.predictedForwarder,
    recipientType: "DESTINATION_CHAIN",
    deadline: deadlineIso,
  };
  if (validAppFees.length > 0) {
    reqBody.appFees = validAppFees;
  }

  const res = await fetcher(`${NEAR_INTENTS_API_BASE}/v0/quote`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(reqBody),
  });
  const j = (await res.json()) as {
    message?: string;
    quote?: {
      depositAddress?: string;
      amountIn?: string;
      amountInFormatted?: string;
      amountInUsd?: string;
      amountOut?: string;
      amountOutFormatted?: string;
      timeEstimate?: number;
      deadline?: string;
    };
  };
  if (!res.ok || !j.quote?.amountIn || !j.quote?.amountOut) {
    throw new Error(j.message || `NEAR Intents quote failed (HTTP ${res.status})`);
  }
  const depositAddress = j.quote.depositAddress || "";
  if (!params.dry && !depositAddress) {
    throw new Error("NEAR Intents did not return a one-time Solana deposit address.");
  }
  const actualDeadlineIso = j.quote.deadline || deadlineIso;
  const actualDeadlineUnix = Math.floor(Date.parse(actualDeadlineIso) / 1000) || deadlineUnix;
  return {
    inputAsset: params.inputAsset,
    chain: params.chain,
    depositAddress,
    amountInBaseUnits: BigInt(j.quote.amountIn),
    amountInFormatted: j.quote.amountInFormatted || "0",
    amountInUsd: Number(j.quote.amountInUsd || "0"),
    amountOutUsdc: BigInt(j.quote.amountOut),
    amountOutFormatted: j.quote.amountOutFormatted || "0",
    timeEstimateSecs: Number(j.quote.timeEstimate || 25),
    deadlineIso: actualDeadlineIso,
    deadlineUnix: actualDeadlineUnix,
  };
}

/** Polls live NEAR Intents 1Click deposit settlement status for a one-time Solana deposit address. */
export async function pollNearIntentsDepositStatus(
  depositAddress: string,
  fetchImpl: typeof fetch = fetch,
): Promise<NearIntentsDepositStatus> {
  const url = `${NEAR_INTENTS_API_BASE}/v0/status?depositAddress=${encodeURIComponent(depositAddress)}`;
  const res = await fetchImpl(url, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`Deposit status HTTP ${res.status}`);
  }
  const j = (await res.json()) as {
    status?: string;
    swapDetails?: {
      originChainTxHashes?: Array<{ hash?: string }>;
      destinationChainTxHashes?: Array<{ hash?: string }>;
    };
  };
  return {
    status: String(j.status || "PENDING_DEPOSIT").toUpperCase(),
    originTxHash: j.swapDetails?.originChainTxHashes?.[0]?.hash,
    destinationTxHash: j.swapDetails?.destinationChainTxHashes?.[0]?.hash,
  };
}

const SOLANA_USDC_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

/**
 * Fast direct Solana RPC check (`confirmed` commitment) so the UI detects a user's
 * deposit in ~1-3s instead of waiting 15-45s for NEAR Intents finalization indexing.
 */
export async function checkSolanaDepositArrived(
  depositAddress: string,
  inputAsset: V2InputAsset = "SOL",
  rpcUrl = "https://solana-rpc.publicnode.com",
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  try {
    const body =
      inputAsset === "USDC"
        ? {
            jsonrpc: "2.0",
            id: 1,
            method: "getTokenAccountsByOwner",
            params: [
              depositAddress,
              { mint: SOLANA_USDC_MINT },
              { encoding: "jsonParsed", commitment: "confirmed" },
            ],
          }
        : {
            jsonrpc: "2.0",
            id: 1,
            method: "getBalance",
            params: [depositAddress, { commitment: "confirmed" }],
          };
    const res = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "omit",
      signal: AbortSignal.timeout(4_000),
    });
    if (!res.ok) return false;
    const j = (await res.json()) as {
      result?: {
        value?:
          | number
          | Array<{
              account?: {
                data?: { parsed?: { info?: { tokenAmount?: { amount?: string } } } };
              };
            }>;
      };
    };
    if (inputAsset === "USDC") {
      const accts = Array.isArray(j.result?.value) ? j.result.value : [];
      return accts.some((a) => BigInt(a.account?.data?.parsed?.info?.tokenAmount?.amount || "0") > 0n);
    }
    return typeof j.result?.value === "number" && j.result.value > 0;
  } catch {
    return false;
  }
}

/**
 * Fetches a live Leg 1 (`SOL` or `Solana USDC` -> Native Arbitrum/Ethereum USDC) quote.
 * - Preview mode (`!walletA || !predictedForwarder`): uses NEAR Intents 1Click `EXACT_OUTPUT`
 *   for bit-exact standardized tier targeting (falls back to LI.FI/deBridge if unavailable).
 * - Wallet Connect execution mode (`walletA && predictedForwarder`): races LI.FI (`denyBridges=mayan`)
 *   and deBridge DLN to return a directly signable Solana transaction.
 */
export async function fetchV2AllInQuote(params: {
  /** Base units of `inputAsset` (`9` decimals for SOL, `6` decimals for USDC). Legacy alias: `solLamports`. */
  solLamports: bigint;
  inputAsset?: V2InputAsset;
  recipientCount?: number;
  forcedTierUsd?: number;
  snapMode?: V2TrancheSnapMode;
  cfg: V2RuntimeConfig;
  walletA?: string;
  predictedForwarder?: string;
  fetchImpl?: typeof fetch;
}): Promise<V2AllInQuote> {
  const fetcher = params.fetchImpl ?? fetch;
  const inputAsset: V2InputAsset = params.inputAsset ?? "SOL";
  const recipientCount = Math.max(1, Math.min(100, Math.floor(params.recipientCount ?? 1)));
  const inputDecimals = inputAsset === "USDC" ? 6 : 9;
  const inputFloat = Number(params.solLamports) / 10 ** inputDecimals;
  if (
    params.forcedTierUsd === undefined &&
    (!Number.isFinite(inputFloat) || inputFloat <= 0)
  ) {
    throw new Error(`Enter a positive ${inputAsset} amount.`);
  }

  const isExecutionQuote = Boolean(params.walletA && params.predictedForwarder);
  const effectiveSnapMode: V2TrancheSnapMode =
    params.snapMode ?? (isExecutionQuote ? "floor" : "nearest");
  const fromAddr = params.walletA || "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
  const toAddr = params.predictedForwarder || "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4";
  const fromTokenMint = inputAsset === "USDC" ? SOL_USDC_MINT : SOL_NATIVE_MINT;
  const ethConfigured = Boolean(
    params.cfg.chains.ethereum.shieldFactoryAddress &&
      params.cfg.chains.ethereum.exitRouterAddress,
  );

  const buildBracketOptions = (
    selection: TrancheSelection,
    solUsdPrice: number,
    ethGwei?: number,
    spreadFactor = inputAsset === "USDC" ? 1.001 : 1.0035,
  ): V2BracketOption[] => {
    const rawTiers = [selection.lowerBracketUsd, selection.upperBracketUsd].filter(
      (t): t is number => typeof t === "number" && t >= 25,
    );
    const uniqueTiers = Array.from(new Set(rawTiers)).sort((a, b) => a - b);
    return uniqueTiers.map((tierUsd) => {
      const forceArb =
        recipientCount >= V2_HIGH_FANOUT_ARB_THRESHOLD &&
        !(
          tierUsd >= V2_HIGH_FANOUT_ETH_MIN_USD &&
          ethGwei !== undefined &&
          ethGwei > 0 &&
          ethGwei <= V2_HIGH_FANOUT_ETH_MAX_GWEI
        );
      const chain: V2ChainKey =
        !forceArb && ethConfigured && tierUsd >= V2_ETH_ROUTING_THRESHOLD_USD
          ? "ethereum"
          : "arbitrum";
      const { targetUsdc } = computeDepositTargetUsdc(tierUsd, chain, inputAsset);
      const targetUsd = (Number(targetUsdc) / 1e6) * spreadFactor;
      const estDepositFormatted =
        inputAsset === "USDC"
          ? targetUsd.toFixed(2)
          : solUsdPrice > 0
            ? (targetUsd / solUsdPrice).toFixed(2)
            : "0.00";
      return { tierUsd, chain, estDepositFormatted };
    });
  };

  // Neat v2.4.0 True Any-Amount Preview path via NEAR Intents 1Click exact-input `FLEX_INPUT`
  // Whatever the user types (e.g. `40 SOL` or `1234 USDC`) IS the exact deposit quoted — zero bucket flooring!
  if (!isExecutionQuote) {
    try {
      const [solUsdPrice, ethGwei] = await Promise.all([
        fetchNearIntentsSolUsdPrice(fetcher),
        fetchEthGasGwei(params.cfg.chains.ethereum.rpcUrls),
      ]);
      const effectiveBaseUnits =
        params.forcedTierUsd !== undefined && params.solLamports <= 0n
          ? inputAsset === "USDC"
            ? BigInt(Math.round(params.forcedTierUsd * 1e6))
            : BigInt(Math.max(1, Math.round((params.forcedTierUsd / solUsdPrice) * 1e9)))
          : params.solLamports;
      const effectiveFloat = Number(effectiveBaseUnits) / 10 ** inputDecimals;
      const approxInputUsd =
        inputAsset === "USDC" ? effectiveFloat : effectiveFloat * solUsdPrice;

      const selection = selectV2AnyAmountChain(
        approxInputUsd,
        ethGwei,
        ethConfigured,
        undefined,
        recipientCount,
      );
      if (!selection.ok) {
        throw new Error(selection.message);
      }

      const nearAppFees = buildNearIntentsAppFees(params.cfg);
      const niQuote = await fetchNearIntentsExactInputQuote({
        dry: true,
        inputAsset,
        chain: selection.chain,
        amountBaseUnits: effectiveBaseUnits,
        predictedForwarder: toAddr,
        refundSolAddress: fromAddr,
        appFees: nearAppFees,
        fetchImpl: fetcher,
      });

      const railgunFeeBps = V2_RAILGUN_SHIELD_FEE_BPS + V2_RAILGUN_UNSHIELD_FEE_BPS;
      const mayanSpreadBps = selection.chain === "ethereum" ? 15 : 20;
      const depositFloat = Number(niQuote.amountInFormatted) || effectiveFloat;
      const depositUsd =
        niQuote.amountInUsd > 0
          ? niQuote.amountInUsd
          : inputAsset === "USDC"
            ? depositFloat
            : depositFloat * solUsdPrice;
      const leg1FeeBps = nearAppFees.reduce((acc, f) => acc + f.fee, 0);
      const leg1TotalBps =
        depositUsd > 0 && niQuote.amountOutUsdc > 0n
          ? Math.max(
              0,
              Math.round(
                ((depositUsd - Number(niQuote.amountOutUsdc) / 1e6) / depositUsd) * 10_000,
              ),
            )
          : inputAsset === "USDC"
            ? 5 + leg1FeeBps
            : 30 + leg1FeeBps;
      const leg1SpreadBps = Math.max(0, leg1TotalBps - leg1FeeBps);

      // Exact v2.5.0 quantized whole-dollar unshield math ($2/$5/$25 total step; < step kept in private 0zk change!)
      const effectiveTip =
        selection.keeperTipUsdc < niQuote.amountOutUsdc / 20n
          ? selection.keeperTipUsdc
          : niQuote.amountOutUsdc / 20n;
      const preShield =
        niQuote.amountOutUsdc > effectiveTip ? niQuote.amountOutUsdc - effectiveTip : 0n;
      const shieldFee = (preShield * BigInt(V2_RAILGUN_SHIELD_FEE_BPS)) / 10_000n;
      const actualShieldedUsdc = preShield - shieldFee;
      const { quantizedTotalGrossUsdc, privateChangeUsdc } = quantizeTotalGrossUsdc(
        actualShieldedUsdc,
      );
      const effectiveGrossUsdc =
        quantizedTotalGrossUsdc > 0n ? quantizedTotalGrossUsdc : actualShieldedUsdc;
      const effectiveChangeUsdc = quantizedTotalGrossUsdc > 0n ? privateChangeUsdc : 0n;
      const unshieldFee = (effectiveGrossUsdc * BigInt(V2_RAILGUN_UNSHIELD_FEE_BPS)) / 10_000n;
      const actualNetUsdc = effectiveGrossUsdc - unshieldFee;

      // Account for 1->1 auto-staggered or 1->N exit keeper tips (deducted by NeatExitRouter per leg)
      const autoThreshUsd =
        selection.chain === "ethereum" ? V2_AUTO_STAGGER_ETH_MIN_USD : V2_AUTO_STAGGER_ARB_MIN_USD;
      const quantizedGrossUsd = Number(effectiveGrossUsdc) / 1e6;
      const autoStaggerEligible = recipientCount === 1 && quantizedGrossUsd >= autoThreshUsd;
      const estExitLegs = recipientCount > 1 ? recipientCount : autoStaggerEligible ? 2 : 1;
      const totalExitTipsUsdc = selection.keeperTipUsdc * BigInt(estExitLegs);
      const netSwappedUsdc =
        actualNetUsdc > totalExitTipsUsdc ? actualNetUsdc - totalExitTipsUsdc : 0n;
      const netUsdAfterMayan = (Number(netSwappedUsdc) / 1e6) * (1 - mayanSpreadBps / 10_000);
      const estimatedNetSolOut = solUsdPrice > 0 ? netUsdAfterMayan / solUsdPrice : 0;

      const calibratedSolLamports =
        inputAsset === "SOL"
          ? niQuote.amountInBaseUnits
          : BigInt(Math.max(1, Math.ceil((depositUsd / solUsdPrice) * 1e9)));

      const totalTipsUsd = (Number(effectiveTip + totalExitTipsUsdc) / 1e6);
      const keeperTipBps = depositUsd > 0 ? Math.round((totalTipsUsd / depositUsd) * 10_000) : 0;
      const privateBufferBps =
        depositUsd > 0
          ? Math.round(((Number(effectiveChangeUsdc) / 1e6) / depositUsd) * 10_000)
          : 0;
      const protocolFeesBps = leg1SpreadBps + leg1FeeBps + keeperTipBps + railgunFeeBps + mayanSpreadBps;
      // Headline % matches visible `(exactDeposit - estimatedReceived) / exactDeposit` to 2 decimal places!
      const totalEstimatedFeeBps =
        inputAsset === "SOL"
          ? computeDisplayedSpreadBps(depositFloat, estimatedNetSolOut)
          : computeDisplayedSpreadBps(depositFloat, estimatedNetSolOut * solUsdPrice);

      const exactNetUsd = Math.round((Number(actualNetUsdc) / 1e6) * 100) / 100;
      return {
        inputAsset,
        solLamports: effectiveBaseUnits,
        calibratedSolLamports,
        depositAmountFormatted: niQuote.amountInFormatted,
        depositAmountBaseUnits: niQuote.amountInBaseUnits,
        depositTimeEstimateSecs: niQuote.timeEstimateSecs,
        solUsdPrice,
        inputUsd: depositUsd || approxInputUsd,
        selection: {
          ...selection,
          trancheUsd: exactNetUsd,
          trancheUsdc: actualNetUsdc,
          recommendedLeg1Usdc: niQuote.amountOutUsdc,
          estimatedChangeUsdc: effectiveChangeUsdc,
          tierSizing: {
            ...selection.tierSizing,
            trancheUsd: exactNetUsd,
            trancheUsdc: actualNetUsdc,
            grossUnshieldUsdc: effectiveGrossUsdc,
            standardizedLeg1TargetUsdc: niQuote.amountOutUsdc,
            expectedPostShieldUsdc: actualShieldedUsdc,
            bandMinPostShieldUsdc: effectiveGrossUsdc,
            bandMaxPostShieldUsdc: actualShieldedUsdc,
          },
        },
        leg1BridgeLabel: `NEAR Intents 1Click (~${(leg1SpreadBps / 100).toFixed(2)}% spread · ${params.cfg.chains[selection.chain].label})`,
        leg1EstimatedUsdc: niQuote.amountOutUsdc,
        leg1SpreadBps,
        leg1FeeBps,
        keeperTipBps,
        railgunFeeBps,
        mayanSpreadBps,
        privateBufferBps,
        protocolFeesBps,
        totalEstimatedFeeBps,
        estimatedNetSolOut,
        autoStaggerEligible,
        bracketOptions: [],
      };
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.toLowerCase().includes("minimum")) {
        throw e;
      }
      // Fall through cleanly to LI.FI / deBridge preview if 1Click is temporarily unreachable
    }
  }

  async function quoteLifiToUsdc(
    chain: V2ChainKey,
    amountBaseUnits: bigint,
  ): Promise<{
    bridgeLabel: string;
    usdcOut: bigint;
    inputUsd: number;
    txBytes?: Uint8Array;
  }> {
    const c = params.cfg.chains[chain];
    const url = new URL("https://li.quest/v1/quote");
    url.searchParams.set("fromChain", "SOL");
    url.searchParams.set("toChain", String(c.chainId));
    url.searchParams.set("fromToken", fromTokenMint);
    url.searchParams.set("toToken", c.usdcAddress);
    url.searchParams.set("fromAmount", amountBaseUnits.toString());
    url.searchParams.set("fromAddress", fromAddr);
    url.searchParams.set("toAddress", toAddr);
    url.searchParams.set("denyBridges", "mayan");
    url.searchParams.set("integrator", "neat-cash");
    const res = await fetcher(url.toString(), { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`LI.FI HTTP ${res.status}`);
    const j = (await res.json()) as {
      toolDetails?: { name?: string };
      estimate?: { toAmount?: string; fromAmountUSD?: string };
      transactionRequest?: { data?: string };
    };
    const usdcOut = BigInt(j.estimate?.toAmount || "0");
    if (usdcOut <= 0n) throw new Error("LI.FI zero USDC output");
    const inputUsd = Number(j.estimate?.fromAmountUSD || "0") || Number(usdcOut) / 1e6;
    const rawData = j.transactionRequest?.data;
    const txBytes = rawData ? base64ToBytes(rawData) : undefined;
    return {
      bridgeLabel: `LI.FI (${j.toolDetails?.name || "Disjoint"} · ${c.label})`,
      usdcOut,
      inputUsd,
      txBytes,
    };
  }

  async function quoteDebridgeToUsdc(
    chain: V2ChainKey,
    amountBaseUnits: bigint,
  ): Promise<{
    bridgeLabel: string;
    usdcOut: bigint;
    inputUsd: number;
    txBytes?: Uint8Array;
  }> {
    const c = params.cfg.chains[chain];
    const endpoint = isExecutionQuote
      ? "https://dln.debridge.finance/v1.0/dln/order/create-tx"
      : "https://dln.debridge.finance/v1.0/dln/order/quote";
    const url = new URL(endpoint);
    url.searchParams.set("srcChainId", "7565164");
    url.searchParams.set("srcChainTokenIn", fromTokenMint);
    url.searchParams.set("srcChainTokenInAmount", amountBaseUnits.toString());
    url.searchParams.set("dstChainId", String(c.chainId));
    url.searchParams.set("dstChainTokenOut", c.usdcAddress);
    url.searchParams.set("prependOperatingExpenses", "true");
    if (isExecutionQuote) {
      url.searchParams.set("dstChainTokenOutRecipient", toAddr);
      url.searchParams.set("srcChainOrderAuthorityAddress", fromAddr);
      url.searchParams.set("dstChainOrderAuthorityAddress", toAddr);
      if (params.cfg.leg1AppFeeBps > 0 && params.cfg.feeSolAddress) {
        url.searchParams.set("affiliateFeePercent", (params.cfg.leg1AppFeeBps / 100).toFixed(2));
        url.searchParams.set("affiliateFeeRecipient", params.cfg.feeSolAddress);
      }
    } else if (params.cfg.leg1AppFeeBps > 0) {
      url.searchParams.set("affiliateFeePercent", (params.cfg.leg1AppFeeBps / 100).toFixed(2));
    }
    const res = await fetcher(url.toString(), { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`deBridge HTTP ${res.status}`);
    const j = (await res.json()) as {
      estimation?: {
        dstChainTokenOut?: { amount?: string; approximateUsdValue?: number };
        srcChainTokenIn?: { approximateUsdValue?: number };
      };
      tx?: { data?: string };
    };
    const usdcOut = BigInt(j.estimation?.dstChainTokenOut?.amount || "0");
    if (usdcOut <= 0n) throw new Error("deBridge zero USDC output");
    const inputUsd =
      Number(j.estimation?.srcChainTokenIn?.approximateUsdValue || 0) || Number(usdcOut) / 1e6;
    let txBytes: Uint8Array | undefined;
    if (j.tx?.data && j.tx.data.startsWith("0x")) {
      const hex = j.tx.data.slice(2);
      const out = new Uint8Array(hex.length / 2);
      for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      txBytes = out;
    }
    return {
      bridgeLabel: `deBridge DLN (${c.label})`,
      usdcOut,
      inputUsd,
      txBytes,
    };
  }

  // Race Arbitrum USDC quotes + check Eth L1 gas in parallel to determine USD size & target chain
  const [arbLifi, arbDln, ethGwei, liveSolPriceRes] = await Promise.allSettled([
    quoteLifiToUsdc("arbitrum", params.solLamports),
    quoteDebridgeToUsdc("arbitrum", params.solLamports),
    fetchEthGasGwei(params.cfg.chains.ethereum.rpcUrls),
    inputAsset === "USDC" ? fetchNearIntentsSolUsdPrice(fetcher) : Promise.resolve(0),
  ]);

  const arbCandidates = [arbLifi, arbDln]
    .filter(
      (r): r is PromiseFulfilledResult<{ bridgeLabel: string; usdcOut: bigint; inputUsd: number; txBytes?: Uint8Array }> =>
        r.status === "fulfilled",
    )
    .map((r) => r.value)
    .sort((a, b) => (b.usdcOut > a.usdcOut ? 1 : -1));

  if (!arbCandidates.length) {
    throw new Error("Live Leg 1 USDC bridge quotes temporarily unavailable — retry shortly.");
  }

  let best = arbCandidates[0];
  const solUsdPrice =
    inputAsset === "SOL"
      ? best.inputUsd / inputFloat
      : liveSolPriceRes.status === "fulfilled" && liveSolPriceRes.value > 0
        ? liveSolPriceRes.value
        : 0;
  const selection = selectV2TrancheAndChain(
    best.inputUsd,
    ethGwei.status === "fulfilled" ? ethGwei.value : undefined,
    ethConfigured,
    undefined,
    undefined,
    recipientCount,
    effectiveSnapMode,
    params.forcedTierUsd,
  );
  if (!selection.ok) {
    throw new Error(selection.message);
  }

  // Calibrate exact-in base units tightly to this tier's standardized pre-shield USDC target
  const calibratedBaseUnits = calibrateLeg1SolLamports(
    params.solLamports,
    best.usdcOut,
    selection.recommendedLeg1Usdc,
  );
  const deltaBps =
    params.solLamports > 0n
      ? Number(((params.solLamports - calibratedBaseUnits) * 10_000n) / params.solLamports)
      : 0;

  if (selection.chain === "ethereum" || deltaBps > 50) {
    const [calLifi, calDln] = await Promise.allSettled([
      quoteLifiToUsdc(selection.chain, calibratedBaseUnits),
      quoteDebridgeToUsdc(selection.chain, calibratedBaseUnits),
    ]);
    const calCandidates = [calLifi, calDln]
      .filter(
        (r): r is PromiseFulfilledResult<{ bridgeLabel: string; usdcOut: bigint; inputUsd: number; txBytes?: Uint8Array }> =>
          r.status === "fulfilled",
      )
      .map((r) => r.value)
      .sort((a, b) => (b.usdcOut > a.usdcOut ? 1 : -1));
    if (calCandidates.length) {
      best = calCandidates[0];
    }
  }

  const railgunFeeBps = V2_RAILGUN_SHIELD_FEE_BPS + V2_RAILGUN_UNSHIELD_FEE_BPS; // 50 bps
  const mayanSpreadBps = selection.chain === "ethereum" ? 15 : 20; // ~0.15%-0.20% SWIFT V2 USDC->SOL spread
  const leg1FeeBps = params.cfg.leg1AppFeeBps;
  const netTrancheUsdAfterMayan = selection.trancheUsd * (1 - mayanSpreadBps / 10_000);
  const estimatedNetSolOut = solUsdPrice > 0 ? netTrancheUsdAfterMayan / solUsdPrice : 0;
  const depositAmountFormatted = (
    Number(calibratedBaseUnits) / 10 ** inputDecimals
  ).toFixed(inputAsset === "USDC" ? 2 : 4);
  const depositFloat = Number(depositAmountFormatted) || 0;
  const depositUsd =
    best.inputUsd > 0
      ? best.inputUsd
      : inputAsset === "USDC"
        ? depositFloat
        : depositFloat * solUsdPrice;
  const leg1SpreadBps =
    depositUsd > 0 && best.usdcOut > 0n
      ? Math.max(0, Math.round(((depositUsd - Number(best.usdcOut) / 1e6) / depositUsd) * 10_000))
      : leg1FeeBps;
  const keeperTipBps =
    depositUsd > 0
      ? Math.round(((Number(selection.keeperTipUsdc) / 1e6) / depositUsd) * 10_000)
      : 0;
  const privateBufferBps =
    depositUsd > 0
      ? Math.round(((Number(selection.estimatedChangeUsdc) / 1e6) / depositUsd) * 10_000)
      : 0;
  const protocolFeesBps = leg1SpreadBps + keeperTipBps + railgunFeeBps + mayanSpreadBps;
  const totalEstimatedFeeBps =
    inputAsset === "SOL"
      ? computeDisplayedSpreadBps(depositFloat, estimatedNetSolOut)
      : computeDisplayedSpreadBps(depositFloat, estimatedNetSolOut * solUsdPrice);

  const autoStaggerEligible =
    recipientCount === 1 &&
    selection.trancheUsd >=
      (selection.chain === "ethereum" ? V2_AUTO_STAGGER_ETH_MIN_USD : V2_AUTO_STAGGER_ARB_MIN_USD);

  return {
    inputAsset,
    solLamports: params.solLamports,
    calibratedSolLamports: calibratedBaseUnits,
    depositAmountFormatted,
    depositAmountBaseUnits: calibratedBaseUnits,
    depositTimeEstimateSecs: 25,
    solUsdPrice,
    inputUsd: depositUsd,
    selection,
    leg1BridgeLabel: best.bridgeLabel,
    leg1EstimatedUsdc: best.usdcOut,
    leg1SpreadBps,
    leg1FeeBps,
    keeperTipBps,
    railgunFeeBps,
    mayanSpreadBps,
    privateBufferBps,
    protocolFeesBps,
    totalEstimatedFeeBps,
    estimatedNetSolOut,
    autoStaggerEligible,
    bracketOptions: buildBracketOptions(
      selection,
      solUsdPrice,
      ethGwei.status === "fulfilled" ? ethGwei.value : undefined,
    ),
    leg1SolanaTxBytes: best.txBytes,
  };
}

// --- Non-Secret Transfer History Persistence (Zero Private Keys Stored) ---

export function loadV2Transfers(): V2TransferRecord[] {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_V2_TRANSFERS);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as V2TransferRecord[]) : [];
  } catch {
    return [];
  }
}

export function upsertV2Transfer(rec: V2TransferRecord): V2TransferRecord[] {
  const list = loadV2Transfers().filter((r) => r.jobId !== rec.jobId);
  list.unshift(rec);
  const capped = list.slice(0, 50);
  try {
    localStorage.setItem(STORAGE_KEY_V2_TRANSFERS, JSON.stringify(capped));
  } catch {
    // ignore storage quota errors
  }
  return capped;
}

export function nextV2TransferIndex(): number {
  try {
    const raw = localStorage.getItem(STORAGE_KEY_V2_COUNTER);
    const cur = raw ? parseInt(raw, 10) : 0;
    const next = Number.isFinite(cur) && cur >= 0 ? cur : 0;
    localStorage.setItem(STORAGE_KEY_V2_COUNTER, String(next + 1));
    return next;
  } catch {
    return Math.floor(Date.now() / 1000) % 100_000;
  }
}
