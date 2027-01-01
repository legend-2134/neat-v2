/**
 * Neat v4.0 Zcash Ironwood (`NU8 / ZIP-326 / ZIP-320 TEX`) Oasis ROFL TDX Client.
 *
 * - Reuses `pq-seal.ts` (`ML-KEM-768 + X25519 + AES-256-GCM`, constant `4096B` padded envelopes)
 * - Verifies enclave PQ pubkey commitment across a 2-RPC Oasis Sapphire quorum
 * - Verifies Ed25519 `neat-zec-ingress-attest-v1` ingress address attestation
 * - Computes live Hybrid (`Jupiter SOL <-> Omni-ZEC` + `1Click 1:1 Omni Bridge`) quotes
 * - Decrypts self-custodial per-job Zcash Ironwood recovery WAL directly from Sapphire
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { keccak256 } from "ethers";
import { DEFAULT_SAPPHIRE_RPC_URL } from "./config";
import {
  generateHybridPqKeypair,
  openHybridPqBytes,
  sealHybridPqBytes,
  type HybridPqPublicKey,
} from "./pq-seal";
import { solveXmrHashcashPow } from "./xmr-rofl";

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0) throw new Error("Odd hex length");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export type ZecRouteMode = "sol_to_zec" | "sol_zec_sol";

export const NEAT_FEE_ROUTER_PROGRAM_ID = "4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY";
export const NEAT_ZEC_FEE_BPS = 50; // 0.25% Treasury + 0.25% $Neat Burn (immutable Solana SBF!)
export const OMNI_ZEC_SOL_MINT = "A7bdiYdS5GjqGFtxf17ppRHtDKPkkRqbKtR27dxvQXaS";
export const WSOL_MINT = "So11111111111111111111111111111111111111112";
export const ONE_CLICK_NATIVE_ZEC_ASSET = "nep141:zec.omft.near";
export const ONE_CLICK_OMNI_ZEC_SPL_ASSET = `1cs_v1:sol:spl:${OMNI_ZEC_SOL_MINT}`;

const ATTEST_DOMAIN_ZEC = new TextEncoder().encode("neat-zec-ingress-attest-v1");
const SEL_PQ_PUBKEY_COMMITMENT = "0xf7c3367b"; // keccak256("pqPubkeyCommitment()")[:4]
const SEL_GET_RECOVERY_TRANSCRIPT = "0x66e8c585"; // keccak256("getRecoveryTranscript(bytes32,uint64)")[:4]
const SAPPHIRE_BACKUP_RPCS = ["https://sapphire.oasis.io", "https://1rpc.io/oasis/sapphire"];

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

function base58Decode(str: string): Uint8Array {
  let n = 0n;
  for (const ch of str) {
    const idx = B58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("Invalid base58 character");
    n = n * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (n > 0n) {
    bytes.push(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const ch of str) {
    if (ch === "1") bytes.push(0);
    else break;
  }
  bytes.reverse();
  return Uint8Array.from(bytes);
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export interface ZecEnclaveHealth {
  relayUrl: string;
  version: string;
  pool: string;
  powDifficultyBits: number;
  enclavePqPublicKey: HybridPqPublicKey;
  attestEd25519PubkeyHex: string;
  pqPubkeyCommitmentHex: string;
  sapphireJobQueue: string;
  zingoReady: boolean;
  workerHealthy: boolean;
  supportedModes: ZecRouteMode[];
  feeBpsTotal: number;
  heliusRingExitEnabled: boolean;
  heliusRingTdxQuorum: boolean;
  onChainCommitmentVerified: boolean;
}

export interface ZecRecoveryKeyExport {
  version: 1;
  rail: "zcash-ironwood-v4";
  jobId: string;
  sapphireJobQueue: string;
  jobSolIngressAddr: string;
  mode: ZecRouteMode;
  createdAtIso: string;
  userRecoveryX25519PublicHex: string;
  userRecoveryX25519SecretHex: string;
  userRecoveryMlKem768PublicHex: string;
  userRecoveryMlKem768SecretHex: string;
}

export interface ZecSubmittedJob {
  jobId: string;
  jobSolIngressAddr: string;
  sapphirePersisted: boolean;
  recovery: ZecRecoveryKeyExport;
}

export interface ZecLiveQuote {
  mode: ZecRouteMode;
  inputSol: number;
  estimatedOutput: number; // ZEC for sol_to_zec, SOL for sol_zec_sol
  shieldedZats: number; // Live shielded ZEC zats entering Ironwood (post-SBF & 1Click inbound fee)
  outputSymbol: "ZEC" | "SOL";
  estimatedCostBps: number;
  estimatedMinutes: number;
  recommendedSplits: number;
  railLabel: string;
}

export function validateShieldedIronwoodU1Format(addr: string): boolean {
  const s = addr.trim();
  if (!s.startsWith("u1") || s.length < 90 || s.length > 300) return false;
  if (s !== s.toLowerCase()) return false;
  return /^u1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]+$/.test(s);
}

export function computeZecPqCommitment(pk: HybridPqPublicKey, attestEd25519Pubkey: Uint8Array): string {
  const preimage = concatBytes([pk.x25519PublicKey, pk.mlKem768PublicKey, attestEd25519Pubkey]);
  return keccak256(preimage).toLowerCase();
}

export function verifyZecIngressAttestation(params: {
  attestEd25519PubkeyHex: string;
  jobIdHex: string;
  jobSolIngressAddr: string;
  attestationSigHex: string;
}): boolean {
  try {
    const pk = hexToBytes(params.attestEd25519PubkeyHex);
    const jobId = hexToBytes(params.jobIdHex);
    const solPk = base58Decode(params.jobSolIngressAddr);
    const sig = hexToBytes(params.attestationSigHex);
    if (pk.length !== 32 || jobId.length !== 32 || solPk.length !== 32 || sig.length !== 64) {
      return false;
    }
    const msg = concatBytes([ATTEST_DOMAIN_ZEC, jobId, solPk]);
    return ed25519.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

async function fetchSapphireCommitment(
  rpcUrl: string,
  queueAddr: string,
  fetcher: typeof fetch,
): Promise<string | null> {
  try {
    const r = await fetcher(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_call",
        params: [{ to: queueAddr, data: SEL_PQ_PUBKEY_COMMITMENT }, "latest"],
      }),
      cache: "no-store",
      credentials: "omit",
      signal: AbortSignal.timeout(10_000),
    });
    if (!r.ok) return null;
    const j = (await r.json()) as { result?: string };
    const clean = (j.result || "").replace(/^0x/i, "");
    if (clean.length < 64) return null;
    return `0x${clean.slice(0, 64)}`.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Fetches `/v1/zec/health` and verifies its Hybrid PQ + Ed25519 commitment against a 2-RPC Oasis Sapphire quorum.
 */
export async function fetchAndVerifyZecEnclaveHealth(params: {
  relayUrl: string;
  sapphireRpcUrl: string;
  sapphireZecJobQueue: string;
  fetchImpl?: typeof fetch;
}): Promise<ZecEnclaveHealth> {
  const fetcher = params.fetchImpl ?? fetch;
  const base = params.relayUrl.replace(/\/+$/, "");
  const res = await fetcher(`${base}/v1/zec/health`, {
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(12_000),
  });
  if (!res.ok) throw new Error(`ZEC enclave health HTTP ${res.status}`);
  const h = (await res.json()) as {
    status: string;
    version: string;
    pool: string;
    pow_difficulty_bits: number;
    neat_x25519_pubkey: string;
    neat_mlkem768_pubkey: string;
    neat_attest_ed25519_pubkey: string;
    pq_pubkey_commitment: string;
    sapphire_job_queue?: string;
    zingo_ready: boolean;
    worker_healthy: boolean;
    supported_modes: ZecRouteMode[];
    fee_bps_total: number;
    helius_ring_exit_enabled?: boolean;
    helius_ring_tdx_quorum?: boolean;
  };

  const enclavePqPublicKey: HybridPqPublicKey = {
    x25519PublicKey: hexToBytes(h.neat_x25519_pubkey),
    mlKem768PublicKey: hexToBytes(h.neat_mlkem768_pubkey),
  };
  const attestPk = hexToBytes(h.neat_attest_ed25519_pubkey);
  const computedCommitment = computeZecPqCommitment(enclavePqPublicKey, attestPk);
  if (computedCommitment !== (h.pq_pubkey_commitment || "").toLowerCase()) {
    throw new Error("SECURITY ALERT: ZEC enclave PQ commitment self-check mismatch");
  }
  if (
    h.sapphire_job_queue &&
    h.sapphire_job_queue.trim().toLowerCase() !== params.sapphireZecJobQueue.trim().toLowerCase()
  ) {
    throw new Error("SECURITY ALERT: ZEC enclave reported unexpected Sapphire job queue address");
  }

  const rpcs = Array.from(new Set([params.sapphireRpcUrl, ...SAPPHIRE_BACKUP_RPCS])).slice(0, 2);
  const commitments = await Promise.all(
    rpcs.map((u) => fetchSapphireCommitment(u, params.sapphireZecJobQueue, fetcher)),
  );
  const matched = commitments.filter((c) => c === computedCommitment).length;
  if (matched < 2) {
    throw new Error(`SECURITY ALERT: Oasis Sapphire 2-RPC PQ commitment quorum failed (${matched}/2)`);
  }

  return {
    relayUrl: base,
    version: h.version,
    pool: h.pool,
    powDifficultyBits: h.pow_difficulty_bits,
    enclavePqPublicKey,
    attestEd25519PubkeyHex: h.neat_attest_ed25519_pubkey,
    pqPubkeyCommitmentHex: computedCommitment,
    sapphireJobQueue: params.sapphireZecJobQueue,
    zingoReady: Boolean(h.zingo_ready),
    workerHealthy: Boolean(h.worker_healthy),
    supportedModes: h.supported_modes || ["sol_to_zec", "sol_zec_sol"],
    feeBpsTotal: h.fee_bps_total ?? NEAT_ZEC_FEE_BPS,
    heliusRingExitEnabled: Boolean(h.helius_ring_exit_enabled),
    heliusRingTdxQuorum: Boolean(h.helius_ring_tdx_quorum),
    onChainCommitmentVerified: true,
  };
}

/**
 * Live quote estimator for the Hybrid `Jupiter <-> Omni-ZEC <-> 1Click 1:1 <-> Ironwood` rail.
 */
export async function fetchLiveZecHybridQuote(params: {
  mode: ZecRouteMode;
  amountSol: number;
  fetchImpl?: typeof fetch;
}): Promise<ZecLiveQuote> {
  const fetcher = params.fetchImpl ?? fetch;
  const lamports = Math.floor(params.amountSol * 1e9);
  const netLamports = Math.floor(lamports * 0.995); // 0.50% immutable SBF fee (0.25% Treasury + 0.25% Burn)

  const jupIn = (await fetcher(
    `https://lite-api.jup.ag/swap/v1/quote?inputMint=${WSOL_MINT}&outputMint=${OMNI_ZEC_SOL_MINT}&amount=${netLamports}&slippageBps=50`,
    { signal: AbortSignal.timeout(12_000) },
  ).then((r) => r.json())) as { outAmount?: string; swapUsdValue?: string };

  const inZats = Number(jupIn.outAmount || "0");
  const usdVal = Number(jupIn.swapUsdValue || "0");
  if (inZats <= 25_000) {
    throw new Error("Amount too small for Zcash Ironwood bridge minimum");
  }
  const shieldedZats = inZats - 25_000; // live-verified 1Click 1:1 Omni Bridge inbound fee

  if (params.mode === "sol_to_zec") {
    const outZec = shieldedZats / 1e8;
    const costBps = Math.round(((params.amountSol * 0.005 * (usdVal / Math.max(params.amountSol, 1e-6)) + 0.24) / Math.max(usdVal, 1)) * 10_000);
    return {
      mode: "sol_to_zec",
      inputSol: params.amountSol,
      estimatedOutput: outZec,
      shieldedZats,
      outputSymbol: "ZEC",
      estimatedCostBps: Math.max(50, costBps),
      estimatedMinutes: 3,
      recommendedSplits: 1,
      railLabel: "Immutable SBF (0.50%) + Jupiter + 1Click 1:1 → Ironwood u1",
    };
  }

  const splits = usdVal < 30 ? 1 : usdVal < 90 ? 2 : usdVal <= 190_000 ? 3 : Math.min(12, Math.ceil(usdVal / 95_000));
  const afterTexZats = Math.max(0, shieldedZats - splits * 6_100); // 5,000 ZIP-317 + 1,032 outbound 1Click fee
  const jupOut = (await fetcher(
    `https://lite-api.jup.ag/swap/v1/quote?inputMint=${OMNI_ZEC_SOL_MINT}&outputMint=${WSOL_MINT}&amount=${Math.floor(afterTexZats / splits)}&slippageBps=50`,
    { signal: AbortSignal.timeout(12_000) },
  ).then((r) => r.json())) as { outAmount?: string };
  const legOutSol = (Number(jupOut.outAmount || "0") / 1e9) * 0.9975; // ~25 bps direct 1Click ZEC->SOL spread
  const totalOutSol = legOutSol * splits;
  const totalCostBps = Math.max(50, Math.round(((params.amountSol - totalOutSol) / params.amountSol) * 10_000));

  return {
    mode: "sol_zec_sol",
    inputSol: params.amountSol,
    estimatedOutput: totalOutSol,
    shieldedZats,
    outputSymbol: "SOL",
    estimatedCostBps: totalCostBps,
    estimatedMinutes: splits === 1 ? 15 : 25 + splits * 6,
    recommendedSplits: splits,
    railLabel: `Ironwood $4.1B Pool (${splits}× Direct Native SOL exits)`,
  };
}

/**
 * Seals a ZEC job in Hybrid PQ (`ML-KEM-768 + X25519 + AES-256-GCM`), solves 22-bit PoW,
 * submits to `/v1/zec/jobs`, and cryptographically verifies the enclave's Ed25519 ingress attestation!
 */
export async function submitSealedZecSwapJob(params: {
  health: ZecEnclaveHealth;
  mode: ZecRouteMode;
  destZecU1Address?: string;
  destSolAddress?: string;
  /** Unlink + Shield: enclave resolves Helius UserRecord PDA via 2-RPC quorum inside TDX (zero browser IP leak). */
  exitToHeliusRing?: boolean;
  minZecOutZats?: bigint;
  minSolOutLamports?: bigint;
  maxExitLegs?: number;
  /** Optional extra dwell delay in seconds (for multi-wallet >=30m pacing or extended/deep dwell). */
  minDwellDelaySecs?: number;
  quoteExpiresUnix?: number;
  fetchImpl?: typeof fetch;
}): Promise<ZecSubmittedJob> {
  const fetcher = params.fetchImpl ?? fetch;
  if (!params.health.onChainCommitmentVerified) {
    throw new Error("ZEC enclave PQ commitment not verified on Oasis Sapphire");
  }
  if (params.mode === "sol_to_zec" && !validateShieldedIronwoodU1Format(params.destZecU1Address || "")) {
    throw new Error("Destination must be a shielded-only Zcash Ironwood Unified Address (u1...)");
  }
  if (params.mode === "sol_zec_sol" && !(params.destSolAddress && base58Decode(params.destSolAddress).length === 32)) {
    throw new Error("Destination must be a valid Solana base58 wallet address");
  }
  if (params.exitToHeliusRing) {
    if (params.mode !== "sol_zec_sol") {
      throw new Error("Helius Privacy Ring exit requires sol_zec_sol mode");
    }
    if (!params.health.heliusRingExitEnabled || !params.health.heliusRingTdxQuorum) {
      throw new Error("Enclave Helius Privacy Ring exit (v4.4.2+ TDX quorum) is not active on this replica — please retry shortly.");
    }
  }

  const jobIdBytes = new Uint8Array(32);
  crypto.getRandomValues(jobIdBytes);
  const jobIdHex = `0x${bytesToHex(jobIdBytes)}`;
  const userRecoveryKp = generateHybridPqKeypair();

  const payloadObj = {
    version: params.exitToHeliusRing ? 2 : 1,
    job_id_hex: jobIdHex,
    mode: params.mode,
    dest_zec_u1_address: params.mode === "sol_to_zec" ? params.destZecU1Address?.trim() : null,
    dest_sol_address: params.mode === "sol_zec_sol" ? params.destSolAddress?.trim() : null,
    exit_to_helius_ring: Boolean(params.exitToHeliusRing),
    user_recovery_x25519_pubkey_hex: `0x${bytesToHex(userRecoveryKp.publicKey.x25519PublicKey)}`,
    user_recovery_mlkem768_pubkey_hex: `0x${bytesToHex(userRecoveryKp.publicKey.mlKem768PublicKey)}`,
    min_zec_out_zats: Number(params.minZecOutZats ?? 0n),
    min_sol_out_lamports: Number(params.minSolOutLamports ?? 0n),
    max_exit_legs: params.maxExitLegs ?? null,
    min_dwell_delay_secs: Math.max(0, Math.min(604_800, Math.floor(params.minDwellDelaySecs ?? 0))),
    quote_expires_unix: params.quoteExpiresUnix ?? 0,
  };

  const plainBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
  const sealed = sealHybridPqBytes(params.health.enclavePqPublicKey, jobIdBytes, plainBytes, 4096, "job");
  const powNonce = await solveXmrHashcashPow(jobIdBytes, sealed, params.health.powDifficultyBits);

  const res = await fetcher(`${params.health.relayUrl}/v1/zec/jobs`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-neat-pow": String(powNonce),
    },
    body: JSON.stringify({
      job_id: jobIdHex,
      encrypted_payload_hex: `0x${bytesToHex(sealed)}`,
    }),
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(60_000),
  });
  const body = (await res.json()) as {
    job_id?: string;
    job_sol_ingress_addr?: string;
    ingress_attestation_sig_hex?: string;
    sapphire_persisted?: boolean;
    error?: string;
  };
  if (!res.ok || !body.job_sol_ingress_addr || !body.ingress_attestation_sig_hex) {
    if (body.error === "helius_recipient_not_registered") {
      throw new Error(
        "This Solana address has not registered a Helius Privacy Ring yet — register once at privacy.helius.dev, or use Zcash Private Send → standard SOL.",
      );
    }
    if (body.error === "helius_registry_syncing") {
      throw new Error("Enclave is syncing the Helius Privacy Ring registry snapshot — please retry in ~15 seconds.");
    }
    throw new Error(body.error || `ZEC job submit failed (HTTP ${res.status})`);
  }
  if (!body.sapphire_persisted) {
    throw new Error("SECURITY ALERT: ZEC enclave did not confirm Oasis Sapphire job persistence — refusing to show deposit address.");
  }

  const attestedOk = verifyZecIngressAttestation({
    attestEd25519PubkeyHex: params.health.attestEd25519PubkeyHex,
    jobIdHex,
    jobSolIngressAddr: body.job_sol_ingress_addr,
    attestationSigHex: body.ingress_attestation_sig_hex,
  });
  if (!attestedOk) {
    throw new Error("SECURITY ALERT: Enclave Ed25519 ingress address attestation signature INVALID!");
  }

  // Fail-closed: verify the submitted job is actually PENDING (status == 1) on Oasis Sapphire across RPC failover
  const cleanId = jobIdHex.replace(/^0x/i, "").padStart(64, "0");
  const statusRpcs = Array.from(new Set([DEFAULT_SAPPHIRE_RPC_URL, ...SAPPHIRE_BACKUP_RPCS]));
  let confirmedPending = false;
  let lastSeenStatus: number | null = null;
  for (const rpcUrl of statusRpcs) {
    try {
      const statusCall = await fetcher(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_call",
          params: [{ to: params.health.sapphireJobQueue, data: `0x2081f4c8${cleanId}` }, "latest"],
        }),
        cache: "no-store",
        credentials: "omit",
        signal: AbortSignal.timeout(15_000),
      });
      if (!statusCall.ok) continue;
      const sj = (await statusCall.json()) as { result?: string; error?: unknown };
      if (sj.error) continue;
      const hex = (sj.result || "").replace(/^0x/i, "");
      if (hex.length < 64) continue;
      const stNum = Number(BigInt(`0x${hex.slice(0, 64)}`));
      lastSeenStatus = stNum;
      if (stNum === 1) {
        confirmedPending = true;
        break;
      }
      if (stNum !== 0) {
        throw new Error(`SECURITY ALERT: Submitted ZEC job has unexpected Oasis Sapphire status=${stNum}.`);
      }
    } catch (e) {
      if (e instanceof Error && e.message.startsWith("SECURITY ALERT:")) throw e;
    }
  }
  if (!confirmedPending) {
    throw new Error(
      `SECURITY ALERT: Could not confirm submitted ZEC job is PENDING on Oasis Sapphire (lastStatus=${lastSeenStatus ?? "rpc_unavailable"}) — refusing to show deposit address.`,
    );
  }

  return {
    jobId: jobIdHex,
    jobSolIngressAddr: body.job_sol_ingress_addr,
    sapphirePersisted: Boolean(body.sapphire_persisted),
    recovery: {
      version: 1,
      rail: "zcash-ironwood-v4",
      jobId: jobIdHex,
      sapphireJobQueue: params.health.sapphireJobQueue,
      jobSolIngressAddr: body.job_sol_ingress_addr,
      mode: params.mode,
      createdAtIso: new Date().toISOString(),
      userRecoveryX25519PublicHex: `0x${bytesToHex(userRecoveryKp.publicKey.x25519PublicKey)}`,
      userRecoveryX25519SecretHex: `0x${bytesToHex(userRecoveryKp.secretKey.x25519SecretKey)}`,
      userRecoveryMlKem768PublicHex: `0x${bytesToHex(userRecoveryKp.publicKey.mlKem768PublicKey)}`,
      userRecoveryMlKem768SecretHex: `0x${bytesToHex(userRecoveryKp.secretKey.mlKem768SecretKey)}`,
    },
  };
}

/**
 * Fetches & decrypts the self-custodial per-job Zcash Ironwood wallet WAL directly from Oasis Sapphire.
 */
export async function fetchAndOpenZecWalRecovery(params: {
  sapphireRpcUrl: string;
  recovery: ZecRecoveryKeyExport;
  epoch?: number;
  fetchImpl?: typeof fetch;
}): Promise<{ status: number; resolvedEpoch: number; transcript: Record<string, unknown> | null }> {
  const fetcher = params.fetchImpl ?? fetch;
  const idClean = params.recovery.jobId.replace(/^0x/i, "").padStart(64, "0");
  const epochHex = BigInt(params.epoch ?? 0).toString(16).padStart(64, "0");
  const calldata = `${SEL_GET_RECOVERY_TRANSCRIPT}${idClean}${epochHex}`;

  const res = await fetcher(params.sapphireRpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_call",
      params: [{ to: params.recovery.sapphireJobQueue, data: calldata }, "latest"],
    }),
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) throw new Error("Sapphire RPC failed");
  const j = (await res.json()) as { result?: string };
  const rawHex = (j.result || "").replace(/^0x/i, "");
  if (rawHex.length < 320) return { status: 0, resolvedEpoch: 0, transcript: null };

  const status = Number(BigInt(`0x${rawHex.slice(0, 64)}`));
  const resolvedEpoch = Number(BigInt(`0x${rawHex.slice(64, 128)}`));
  const onChainHash = `0x${rawHex.slice(128, 192)}`.toLowerCase();
  const bytesOff = Number(BigInt(`0x${rawHex.slice(192, 256)}`)) * 2;
  if (!Number.isSafeInteger(bytesOff) || bytesOff < 256 || bytesOff + 64 > rawHex.length) {
    throw new Error("Malformed Sapphire recovery transcript ABI offset");
  }
  const bytesLen = Number(BigInt(`0x${rawHex.slice(bytesOff, bytesOff + 64)}`));
  if (bytesLen === 0) return { status, resolvedEpoch, transcript: null };
  if (!Number.isSafeInteger(bytesLen) || bytesLen > 16_384 || bytesOff + 64 + bytesLen * 2 > rawHex.length) {
    throw new Error("Malformed Sapphire recovery transcript length");
  }

  const ctBytes = hexToBytes(rawHex.slice(bytesOff + 64, bytesOff + 64 + bytesLen * 2));
  const plain = openHybridPqBytes(
    {
      x25519SecretKey: hexToBytes(params.recovery.userRecoveryX25519SecretHex),
      mlKem768SecretKey: hexToBytes(params.recovery.userRecoveryMlKem768SecretHex),
    },
    {
      x25519PublicKey: hexToBytes(params.recovery.userRecoveryX25519PublicHex),
      mlKem768PublicKey: hexToBytes(params.recovery.userRecoveryMlKem768PublicHex),
    },
    hexToBytes(params.recovery.jobId),
    ctBytes,
    "wal",
  );
  const expectedHash = keccak256(concatBytes([hexToBytes(keccak256(plain)), hexToBytes(keccak256(ctBytes))])).toLowerCase();
  if (expectedHash !== onChainHash) {
    throw new Error("SECURITY ALERT: Decrypted ZEC Ironwood WAL hash mismatch!");
  }
  const transcript = JSON.parse(new TextDecoder().decode(plain)) as Record<string, unknown>;
  return { status, resolvedEpoch, transcript };
}
