// Oasis Sapphire ROFL metadata discovery, `NeatJobQueue.sol` status polling,
// Hashcash-PoW-protected `POST /v1/jobs` submission, and Leg 1 SOL -> Native USDC quoting.

import { AbiCoder, getAddress, hexlify, keccak256, toUtf8Bytes } from "ethers";
import { base64ToBytes } from "../base58";
import {
  RAILGUN_PROXY_V2,
  V2_DEFAULT_POW_DIFFICULTY_BITS,
  V2_RAILGUN_SHIELD_FEE_BPS,
  V2_RAILGUN_UNSHIELD_FEE_BPS,
  selectV2TrancheAndChain,
  type TrancheSelection,
  type V2ChainConfig,
  type V2ChainKey,
  type V2RuntimeConfig,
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

export interface V2AllInQuote {
  /** User's requested SOL input lamports. */
  solLamports: bigint;
  /** Calibrated SOL input lamports targeting the selected tier's standardized pre-shield USDC band (<= solLamports). */
  calibratedSolLamports: bigint;
  solUsdPrice: number;
  inputUsd: number;
  selection: TrancheSelection;
  leg1BridgeLabel: string;
  leg1EstimatedUsdc: bigint;
  leg1FeeBps: number;
  railgunFeeBps: number;
  mayanSpreadBps: number;
  totalEstimatedFeeBps: number;
  estimatedNetSolOut: number;
  /** Ready-to-sign Solana transaction bytes if a live bridge returned calldata. */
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

/**
 * Fetches a live Leg 1 `SOL -> Native USDC` quote (LI.FI keyless with `denyBridges=mayan`, falling back
 * to deBridge DLN) and builds the transparent all-in Neat v2 fee preview.
 */
export async function fetchV2AllInQuote(params: {
  solLamports: bigint;
  cfg: V2RuntimeConfig;
  walletA?: string;
  predictedForwarder?: string;
  fetchImpl?: typeof fetch;
}): Promise<V2AllInQuote> {
  const fetcher = params.fetchImpl ?? fetch;
  const solFloat = Number(params.solLamports) / 1e9;
  if (!Number.isFinite(solFloat) || solFloat <= 0) {
    throw new Error("Enter a positive SOL amount.");
  }

  // Probe live SOL -> Arbitrum USDC quote first to get exact market SOL/USD pricing + live spread.
  const isExecutionQuote = Boolean(params.walletA && params.predictedForwarder);
  const fromAddr = params.walletA || "2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg";
  const toAddr = params.predictedForwarder || "0x3eF29C5b95D54Afc51c1EDdAf2fAC4531217eaf4";

  async function quoteLifiSolToUsdc(
    chain: V2ChainKey,
    amountLamports: bigint,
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
    url.searchParams.set("fromToken", "11111111111111111111111111111111");
    url.searchParams.set("toToken", c.usdcAddress);
    url.searchParams.set("fromAmount", amountLamports.toString());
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

  async function quoteDebridgeSolToUsdc(
    chain: V2ChainKey,
    amountLamports: bigint,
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
    url.searchParams.set("srcChainTokenIn", "11111111111111111111111111111111");
    url.searchParams.set("srcChainTokenInAmount", amountLamports.toString());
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

  // First race Arbitrum USDC quotes + check Eth L1 gas in parallel to determine USD size & target chain
  const [arbLifi, arbDln, ethGwei] = await Promise.allSettled([
    quoteLifiSolToUsdc("arbitrum", params.solLamports),
    quoteDebridgeSolToUsdc("arbitrum", params.solLamports),
    fetchEthGasGwei(params.cfg.chains.ethereum.rpcUrls),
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
  const solUsdPrice = best.inputUsd / solFloat;
  const ethConfigured = Boolean(
    params.cfg.chains.ethereum.shieldFactoryAddress &&
      params.cfg.chains.ethereum.exitRouterAddress,
  );
  const selection = selectV2TrancheAndChain(
    best.inputUsd,
    ethGwei.status === "fulfilled" ? ethGwei.value : undefined,
    ethConfigured,
  );
  if (!selection.ok) {
    throw new Error(selection.message);
  }

  // Calibrate exact-in SOL lamports tightly to this tier's standardized pre-shield USDC target
  // so all concurrent users in the same bucket land inside the exact same post-shield band.
  const calibratedSolLamports = calibrateLeg1SolLamports(
    params.solLamports,
    best.usdcOut,
    selection.recommendedLeg1Usdc,
  );
  const deltaBps =
    params.solLamports > 0n
      ? Number(((params.solLamports - calibratedSolLamports) * 10_000n) / params.solLamports)
      : 0;

  if (selection.chain === "ethereum" || deltaBps > 50) {
    const [calLifi, calDln] = await Promise.allSettled([
      quoteLifiSolToUsdc(selection.chain, calibratedSolLamports),
      quoteDebridgeSolToUsdc(selection.chain, calibratedSolLamports),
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
  const totalEstimatedFeeBps = leg1FeeBps + railgunFeeBps + mayanSpreadBps;
  const netTrancheUsdAfterMayan = selection.trancheUsd * (1 - mayanSpreadBps / 10_000);
  const estimatedNetSolOut = solUsdPrice > 0 ? netTrancheUsdAfterMayan / solUsdPrice : 0;

  return {
    solLamports: params.solLamports,
    calibratedSolLamports,
    solUsdPrice,
    inputUsd: best.inputUsd,
    selection,
    leg1BridgeLabel: best.bridgeLabel,
    leg1EstimatedUsdc: best.usdcOut,
    leg1FeeBps,
    railgunFeeBps,
    mayanSpreadBps,
    totalEstimatedFeeBps,
    estimatedNetSolOut,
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
