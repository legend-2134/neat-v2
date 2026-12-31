// Neat v3.3 Post-Quantum Native Monero (XMR) ROFL TDX Client
// - Verifies enclave Hybrid PQ public keys (`X25519` + `ML-KEM-768`) against on-chain Oasis Sapphire
//   `NeatXmrJobQueue.pqPubkeyCommitment()` before sealing any user destination address.
// - Seals `XmrJobPayload` strictly in browser RAM (`Envelope v2`, 4096-byte constant padding,
//   `"job"` domain separation) with a fresh client-held Hybrid PQ recovery keypair.
// - Solves stateless 20-bit SHA-256 Hashcash (`neat-xmr-rofl-pow-v3:`) and submits to `POST /v1/xmr/jobs`.
// - Polls opaque job status (`GET /v1/xmr/jobs/:job_id`) and supports self-custodial WAL transcript
//   recovery directly from Sapphire (`NeatXmrJobQueue.getRecoveryTranscript`).

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha256";
import { concat, keccak256, toUtf8Bytes } from "ethers";
import {
  generateHybridPqKeypair,
  openHybridPqBytes,
  sealHybridPqBytes,
  type HybridPqKeypair,
  type HybridPqPublicKey,
  MLKEM768_PUBLIC_KEY_BYTES,
} from "./pq-seal";
import type { XmrBridgeCoin, XmrSwapDirection } from "./xmr-vault";

export const XMR_POW_DOMAIN_PREFIX = toUtf8Bytes("neat-xmr-rofl-pow-v3:");
export const XMR_JOB_FIXED_PAD_BODY_BYTES = 4096;

/** `keccak256("pqPubkeyCommitment()")[..4]` on `NeatXmrJobQueue.sol`. */
const SEL_PQ_PUBKEY_COMMITMENT = keccak256(toUtf8Bytes("pqPubkeyCommitment()")).slice(0, 10);
/** `keccak256("getJobStatus(bytes32)")[..4]` on `NeatXmrJobQueue.sol`. */
const SEL_GET_JOB_STATUS = keccak256(toUtf8Bytes("getJobStatus(bytes32)")).slice(0, 10);
/** `keccak256("getRecoveryTranscript(bytes32,uint64)")[..4]` on `NeatXmrJobQueue.sol`. */
const SEL_GET_RECOVERY_TRANSCRIPT = keccak256(
  toUtf8Bytes("getRecoveryTranscript(bytes32,uint64)"),
).slice(0, 10);
const INGRESS_ATTEST_PREFIX = toUtf8Bytes("neat-xmr-ingress-v3:");

export interface XmrEnclaveHealth {
  relayUrl: string;
  version: string;
  pqKem: string;
  powDifficultyBits: number;
  x25519PubkeyHex: string;
  mlKem768PubkeyHex: string;
  attestEd25519PubkeyHex: string;
  pqPubkeyCommitmentHex: string;
  sapphireJobQueue: string | null;
  sapphireRpcUrl: string;
  basicswapReady: boolean;
  supportedModes: string[];
  quantumShieldEnabled: boolean;
  feeBpsTotal: number;
  onChainCommitmentVerified: boolean;
}

export interface XmrRecoveryKeyExport {
  version: "neat-xmr-recovery-v3.3";
  createdAt: string;
  jobId: string;
  mode: XmrSwapDirection;
  preferredBridgeCoin: XmrBridgeCoin;
  jobSolIngressAddr: string;
  sapphireJobQueue: string;
  userRecoveryX25519SecretHex: string;
  userRecoveryX25519PublicHex: string;
  userRecoveryMlKem768SecretHex: string;
  userRecoveryMlKem768PublicHex: string;
}

export interface SubmittedXmrSwapJob {
  jobId: string;
  jobSolIngressAddr: string;
  sapphirePersisted: boolean;
  recovery: XmrRecoveryKeyExport;
}

export interface XmrJobOpaqueStatus {
  jobId: string;
  status: string;
  stage: string;
  walEpoch: number;
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i].toString(16).padStart(2, "0");
  }
  return `0x${s}`;
}

export function computePqPubkeyCommitment(
  pub: HybridPqPublicKey,
  attestEd25519PublicKey?: Uint8Array,
): string {
  const extra = attestEd25519PublicKey ? attestEd25519PublicKey.length : 0;
  const combined = new Uint8Array(32 + MLKEM768_PUBLIC_KEY_BYTES + extra);
  combined.set(pub.x25519PublicKey, 0);
  combined.set(pub.mlKem768PublicKey, 32);
  if (attestEd25519PublicKey) {
    combined.set(attestEd25519PublicKey, 32 + MLKEM768_PUBLIC_KEY_BYTES);
  }
  return keccak256(combined).toLowerCase();
}

export function verifyEnclaveIngressAttestation(params: {
  attestEd25519PubkeyHex: string;
  jobIdBytes: Uint8Array;
  jobSolIngressAddr: string;
  signatureHex: string;
}): boolean {
  try {
    const pk = hexToBytes(params.attestEd25519PubkeyHex);
    const sig = hexToBytes(params.signatureHex);
    if (pk.length !== 32 || sig.length !== 64 || params.jobIdBytes.length !== 32) {
      return false;
    }
    const addrBytes = toUtf8Bytes(params.jobSolIngressAddr);
    const msg = new Uint8Array(INGRESS_ATTEST_PREFIX.length + 32 + addrBytes.length);
    msg.set(INGRESS_ATTEST_PREFIX, 0);
    msg.set(params.jobIdBytes, INGRESS_ATTEST_PREFIX.length);
    msg.set(addrBytes, INGRESS_ATTEST_PREFIX.length + 32);
    return ed25519.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

function leadingZeroBits(digest: Uint8Array): number {
  let bits = 0;
  for (let i = 0; i < digest.length; i++) {
    const b = digest[i];
    if (b === 0) {
      bits += 8;
    } else {
      bits += Math.clz32(b) - 24;
      break;
    }
  }
  return bits;
}

/**
 * Solves stateless Hashcash PoW matching `crates/neat-xmr-rofl/src/http.rs::verify_xmr_pow`:
 * `SHA256("neat-xmr-rofl-pow-v3:" || jobIdBytes[32] || SHA256(sealedPayload)[32] || nonceUtf8)`.
 * Runs off-main-thread in `pow.worker.ts` (cloned incremental SHA-256 state, ~150-500 ms in browser)
 * with a clean synchronous fallback for Node/Vitest environments without `Worker`.
 */
export async function solveXmrHashcashPow(
  jobIdBytes: Uint8Array,
  sealedPayload: Uint8Array,
  difficultyBits: number,
): Promise<string> {
  if (!Number.isInteger(difficultyBits) || difficultyBits < 0 || difficultyBits > 26) {
    throw new Error(`Unsafe XMR PoW difficulty: ${difficultyBits}`);
  }
  if (difficultyBits === 0) return "0";
  if (typeof Worker !== "undefined") {
    return await new Promise<string>((resolve, reject) => {
      const w = new Worker(new URL("./pow.worker.ts", import.meta.url), { type: "module" });
      const timer = setTimeout(() => {
        w.terminate();
        reject(new Error("XMR PoW worker timed out"));
      }, 30_000);
      w.onmessage = (ev: MessageEvent<{ nonce: string }>) => {
        clearTimeout(timer);
        w.terminate();
        resolve(ev.data.nonce);
      };
      w.onerror = (err) => {
        clearTimeout(timer);
        w.terminate();
        reject(new Error(err.message || "XMR PoW worker failed"));
      };
      w.postMessage({
        kind: "xmr",
        jobIdBytes,
        encryptedPayload: sealedPayload,
        difficultyBits,
      });
    });
  }

  const payloadHash = sha256(sealedPayload);
  const prefix = new Uint8Array(XMR_POW_DOMAIN_PREFIX.length + 32 + 32);
  prefix.set(XMR_POW_DOMAIN_PREFIX, 0);
  prefix.set(jobIdBytes, XMR_POW_DOMAIN_PREFIX.length);
  prefix.set(payloadHash, XMR_POW_DOMAIN_PREFIX.length + 32);
  const baseHasher = sha256.create().update(prefix);
  const enc = new TextEncoder();

  for (let counter = 0; ; counter++) {
    const nonce = counter.toString(16);
    const digest = baseHasher.clone().update(enc.encode(nonce)).digest();
    if (leadingZeroBits(digest) >= difficultyBits) {
      return nonce;
    }
  }
}

/**
 * Fetches live `/v1/xmr/health` from the attested TDX enclave AND independently verifies the
 * advertised `X25519 || ML-KEM-768` public key hash against Oasis Sapphire `NeatXmrJobQueue.pqPubkeyCommitment()`.
 */
export async function fetchAndVerifyXmrEnclaveHealth(params: {
  relayUrl: string;
  sapphireRpcUrl: string;
  sapphireXmrJobQueue: string;
  fetchImpl?: typeof fetch;
}): Promise<XmrEnclaveHealth> {
  const fetcher = params.fetchImpl ?? fetch;
  const base = params.relayUrl.replace(/\/+$/, "");
  const res = await fetcher(`${base}/v1/xmr/health`, {
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
  });
  if (!res.ok) {
    throw new Error(`XMR enclave unreachable (HTTP ${res.status})`);
  }
  const j = (await res.json()) as {
    status?: string;
    version?: string;
    pq_kem?: string;
    pow_difficulty_bits?: number;
    neat_x25519_pubkey?: string;
    neat_mlkem768_pubkey?: string;
    neat_attest_ed25519_pubkey?: string;
    pq_pubkey_commitment?: string;
    sapphire_job_queue?: string | null;
    basicswap_ready?: boolean;
    supported_modes?: string[];
    quantum_shield_enabled?: boolean;
    fee_bps_total?: number;
  };
  if (
    j.status !== "ok" ||
    !j.neat_x25519_pubkey ||
    !j.neat_mlkem768_pubkey ||
    !j.neat_attest_ed25519_pubkey
  ) {
    throw new Error("XMR enclave returned malformed health payload");
  }

  const xPub = hexToBytes(j.neat_x25519_pubkey);
  const mlPub = hexToBytes(j.neat_mlkem768_pubkey);
  const attestPub = hexToBytes(j.neat_attest_ed25519_pubkey);
  if (xPub.length !== 32 || mlPub.length !== MLKEM768_PUBLIC_KEY_BYTES || attestPub.length !== 32) {
    throw new Error("XMR enclave PQ/attestation public key length mismatch");
  }
  const derivedCommitment = computePqPubkeyCommitment(
    {
      x25519PublicKey: xPub,
      mlKem768PublicKey: mlPub,
    },
    attestPub,
  );
  if (
    j.pq_pubkey_commitment &&
    j.pq_pubkey_commitment.toLowerCase() !== derivedCommitment
  ) {
    throw new Error("XMR enclave PQ commitment self-check mismatch");
  }

  if (typeof j.pow_difficulty_bits === "number" && (j.pow_difficulty_bits < 0 || j.pow_difficulty_bits > 26)) {
    throw new Error("XMR enclave advertised unsafe PoW difficulty");
  }
  if (
    params.sapphireXmrJobQueue &&
    j.sapphire_job_queue &&
    j.sapphire_job_queue.toLowerCase() !== params.sapphireXmrJobQueue.toLowerCase()
  ) {
    throw new Error("SECURITY ALERT: XMR enclave sapphire_job_queue mismatch");
  }

  // Verify commitment directly against Oasis Sapphire NeatXmrJobQueue.pqPubkeyCommitment()
  // across >= 2 independent Sapphire RPCs in parallel (closes P1-6 single-RPC MITM!).
  let onChainCommitmentVerified = false;
  if (!params.sapphireXmrJobQueue || !/^0x[0-9a-fA-F]{40}$/.test(params.sapphireXmrJobQueue)) {
    throw new Error("Missing pinned Oasis Sapphire NeatXmrJobQueue contract address");
  }
  {
    const rpcUrls = Array.from(
      new Set([params.sapphireRpcUrl, "https://sapphire.oasis.io", "https://1rpc.io/oasis/sapphire"].filter(Boolean)),
    );
    const requiredQuorum = Math.min(2, rpcUrls.length);
    const results = await Promise.all(
      rpcUrls.map(async (rpcUrl): Promise<"match" | "skip"> => {
        try {
          const rpcRes = await fetcher(rpcUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "eth_call",
              params: [
                { to: params.sapphireXmrJobQueue, data: SEL_PQ_PUBKEY_COMMITMENT },
                "latest",
              ],
            }),
            cache: "no-store",
            credentials: "omit",
            signal: AbortSignal.timeout(10_000),
          });
          if (!rpcRes.ok) return "skip";
          const rpcJson = (await rpcRes.json()) as { result?: string };
          const onChain = (rpcJson.result || "").toLowerCase();
          if (!/^0x[0-9a-f]{64}$/.test(onChain) || onChain === `0x${"0".repeat(64)}`) {
            throw new Error("Sapphire NeatXmrJobQueue PQ commitment is not yet initialized");
          }
          if (onChain !== derivedCommitment) {
            throw new Error("SECURITY ALERT: Enclave PQ public key does not match Oasis Sapphire on-chain commitment!");
          }
          return "match";
        } catch (err) {
          if (err instanceof Error && err.message.startsWith("SECURITY ALERT")) throw err;
          if (err instanceof Error && err.message.includes("not yet initialized")) throw err;
          return "skip";
        }
      }),
    );
    const verifiedCount = results.filter((r) => r === "match").length;
    if (verifiedCount < requiredQuorum) {
      throw new Error("Unable to reach Oasis Sapphire RPC quorum for PQ enclave key verification");
    }
    onChainCommitmentVerified = true;
  }

  return {
    relayUrl: base,
    version: j.version || "v3.5",
    pqKem: j.pq_kem || "ML-KEM-768+X25519+AES-256-GCM",
    powDifficultyBits: typeof j.pow_difficulty_bits === "number" ? j.pow_difficulty_bits : 20,
    x25519PubkeyHex: j.neat_x25519_pubkey,
    mlKem768PubkeyHex: j.neat_mlkem768_pubkey,
    attestEd25519PubkeyHex: j.neat_attest_ed25519_pubkey,
    pqPubkeyCommitmentHex: derivedCommitment,
    sapphireJobQueue: params.sapphireXmrJobQueue,
    sapphireRpcUrl: params.sapphireRpcUrl,
    basicswapReady: Boolean(j.basicswap_ready),
    supportedModes: Array.isArray(j.supported_modes) ? j.supported_modes : ["sol_to_xmr"],
    quantumShieldEnabled: Boolean(j.quantum_shield_enabled),
    feeBpsTotal: typeof j.fee_bps_total === "number" ? j.fee_bps_total : 50,
    onChainCommitmentVerified,
  };
}

/**
 * Seals a Native Monero atomic swap job in-browser with Hybrid PQ (`ML-KEM-768 + X25519 + AES-256-GCM`,
 * fixed 4096B padding, `"job"` context), solves stateless Hashcash PoW, and submits to the attested ROFL enclave.
 */
export async function submitSealedXmrSwapJob(params: {
  health: XmrEnclaveHealth;
  mode: XmrSwapDirection;
  preferredBridgeCoin: XmrBridgeCoin;
  destXmrAddress?: string;
  destSolanaWallet?: string;
  quantumShielded?: boolean;
  /** Optional user-bound minimum net Monero output in piconero (fixes P1-4!). */
  minXmrOutPiconero?: bigint;
  /** Optional user-bound quote expiry unix timestamp (fixes P1-4!). */
  quoteExpiresUnix?: number;
  fetchImpl?: typeof fetch;
}): Promise<SubmittedXmrSwapJob> {
  const fetcher = params.fetchImpl ?? fetch;
  if (!params.health.onChainCommitmentVerified) {
    throw new Error("Refusing to seal job before Sapphire on-chain PQ key verification");
  }
  if (!params.health.basicswapReady) {
    throw new Error("Monero atomic-swap engine is syncing or offline — please wait before starting a swap");
  }
  if (!params.health.supportedModes.includes(params.mode)) {
    throw new Error(`Mode ${params.mode} is not yet enabled on the enclave`);
  }
  if (params.quantumShielded && !params.health.quantumShieldEnabled) {
    throw new Error("Quantum Shield barrier is not yet enabled on this XMR enclave");
  }

  const jobIdBytes = new Uint8Array(32);
  crypto.getRandomValues(jobIdBytes);
  const jobIdHex = bytesToHex(jobIdBytes);

  // Fresh client-held Hybrid PQ recovery keypair for self-custodial Sapphire WAL decryption
  const recoveryKp: HybridPqKeypair = generateHybridPqKeypair();

  const payloadObj = {
    job_id: jobIdHex,
    mode: params.mode,
    quantum_shielded_railgun: Boolean(params.quantumShielded),
    dest_xmr_address: params.destXmrAddress?.trim() || null,
    dest_solana_wallet: params.destSolanaWallet?.trim() || null,
    user_recovery_x25519_pub_hex: bytesToHex(recoveryKp.publicKey.x25519PublicKey),
    user_recovery_mlkem768_pub_hex: bytesToHex(recoveryKp.publicKey.mlKem768PublicKey),
    preferred_bridge_coin: params.preferredBridgeCoin,
    target_dwell_unix: Math.floor(Date.now() / 1000),
    min_xmr_out_piconero: params.minXmrOutPiconero ? Number(params.minXmrOutPiconero) : 0,
    quote_expires_unix: params.quoteExpiresUnix ?? 0,
  };

  const enclavePub: HybridPqPublicKey = {
    x25519PublicKey: hexToBytes(params.health.x25519PubkeyHex),
    mlKem768PublicKey: hexToBytes(params.health.mlKem768PubkeyHex),
  };

  const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));
  let sealed: Uint8Array;
  try {
    sealed = sealHybridPqBytes(
      enclavePub,
      jobIdBytes,
      plaintext,
      XMR_JOB_FIXED_PAD_BODY_BYTES,
      "job",
    );
  } finally {
    plaintext.fill(0);
  }

  const powNonce = await solveXmrHashcashPow(
    jobIdBytes,
    sealed,
    params.health.powDifficultyBits,
  );

  const res = await fetcher(`${params.health.relayUrl}/v1/xmr/jobs`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Neat-Pow": powNonce,
    },
    body: JSON.stringify({
      job_id: jobIdHex,
      encrypted_payload_hex: bytesToHex(sealed),
    }),
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(60_000),
  });

  const body = (await res.json()) as {
    status?: string;
    job_id?: string;
    job_sol_ingress_addr?: string;
    ingress_attestation_sig_hex?: string;
    sapphire_persisted?: boolean;
    error?: string;
  };
  if (!res.ok || !body.job_sol_ingress_addr) {
    throw new Error(body.error ? `Enclave rejected job: ${body.error}` : `HTTP ${res.status}`);
  }
  if (!body.sapphire_persisted) {
    throw new Error("Enclave did not confirm Oasis Sapphire job persistence");
  }
  // Cryptographically verify enclave Ed25519 signature over (job_id || job_sol_ingress_addr)
  // using the Sapphire-committed attestation key (defeats HTTPS relay / MITM deposit swap — HIGH-1 / H9!)
  if (
    !body.ingress_attestation_sig_hex ||
    !verifyEnclaveIngressAttestation({
      attestEd25519PubkeyHex: params.health.attestEd25519PubkeyHex,
      jobIdBytes,
      jobSolIngressAddr: body.job_sol_ingress_addr,
      signatureHex: body.ingress_attestation_sig_hex,
    })
  ) {
    throw new Error("SECURITY ALERT: Enclave deposit address attestation signature invalid!");
  }
  // Independently verify the job exists on Oasis Sapphire (`getJobStatus(jobId) == PENDING (1)`)
  if (params.health.sapphireJobQueue && params.health.sapphireRpcUrl) {
    const idWord = jobIdHex.replace(/^0x/i, "").padStart(64, "0");
    const statusCalldata = `${SEL_GET_JOB_STATUS}${idWord}`;
    const rpcUrls = Array.from(
      new Set(
        [
          params.health.sapphireRpcUrl,
          "https://sapphire.oasis.io",
          "https://1rpc.io/oasis/sapphire",
        ].filter(Boolean),
      ),
    );
    let confirmedPending = false;
    for (const rpcUrl of rpcUrls) {
      try {
        const sRes = await fetcher(rpcUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 2,
            method: "eth_call",
            params: [{ to: params.health.sapphireJobQueue, data: statusCalldata }, "latest"],
          }),
          cache: "no-store",
          credentials: "omit",
          signal: AbortSignal.timeout(8_000),
        });
        if (!sRes.ok) continue;
        const sJson = (await sRes.json()) as { result?: string };
        const raw = (sJson.result || "").replace(/^0x/i, "");
        if (raw.length >= 64 && Number(BigInt(`0x${raw.slice(0, 64)}`)) === 1) {
          confirmedPending = true;
          break;
        }
      } catch {
        // try next Sapphire RPC
      }
    }
    if (!confirmedPending) {
      throw new Error("SECURITY ALERT: Job not confirmed PENDING on Oasis Sapphire");
    }
  }

  return {
    jobId: jobIdHex,
    jobSolIngressAddr: body.job_sol_ingress_addr,
    sapphirePersisted: Boolean(body.sapphire_persisted),
    recovery: {
      version: "neat-xmr-recovery-v3.3",
      createdAt: new Date().toISOString(),
      jobId: jobIdHex,
      mode: params.mode,
      preferredBridgeCoin: params.preferredBridgeCoin,
      jobSolIngressAddr: body.job_sol_ingress_addr,
      sapphireJobQueue: params.health.sapphireJobQueue || "",
      userRecoveryX25519SecretHex: bytesToHex(recoveryKp.secretKey.x25519SecretKey),
      userRecoveryX25519PublicHex: bytesToHex(recoveryKp.publicKey.x25519PublicKey),
      userRecoveryMlKem768SecretHex: bytesToHex(recoveryKp.secretKey.mlKem768SecretKey),
      userRecoveryMlKem768PublicHex: bytesToHex(recoveryKp.publicKey.mlKem768PublicKey),
    },
  };
}

export async function pollXmrJobStatus(
  relayUrl: string,
  jobIdHex: string,
  fetchImpl: typeof fetch = fetch,
): Promise<XmrJobOpaqueStatus> {
  const base = relayUrl.replace(/\/+$/, "");
  const res = await fetchImpl(`${base}/v1/xmr/jobs/${encodeURIComponent(jobIdHex)}`, {
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(8_000),
  });
  if (!res.ok) {
    throw new Error(`Status poll failed (HTTP ${res.status})`);
  }
  const j = (await res.json()) as {
    job_id?: string;
    status?: string;
    stage?: string;
    wal_epoch?: number;
  };
  return {
    jobId: j.job_id || jobIdHex,
    status: j.status || "unknown",
    stage: j.stage || "awaiting_deposit",
    walEpoch: typeof j.wal_epoch === "number" ? j.wal_epoch : 0,
  };
}

/**
 * Fetches and decrypts a self-custodial pre-`Lock Tx A` WAL recovery transcript directly from
 * Oasis Sapphire `NeatXmrJobQueue.getRecoveryTranscript(jobId, epoch)` using the user's downloaded recovery key.
 */
export async function fetchAndOpenXmrWalRecovery(params: {
  sapphireRpcUrl: string;
  recovery: XmrRecoveryKeyExport;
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
  if (rawHex.length < 320) {
    return { status: 0, resolvedEpoch: 0, transcript: null };
  }
  const status = Number(BigInt(`0x${rawHex.slice(0, 64)}`));
  const resolvedEpoch = Number(BigInt(`0x${rawHex.slice(64, 128)}`));
  const onChainStateHash = `0x${rawHex.slice(128, 192)}`.toLowerCase();
  const bytesOff = Number(BigInt(`0x${rawHex.slice(192, 256)}`)) * 2;
  if (!Number.isSafeInteger(bytesOff) || bytesOff < 256 || bytesOff + 64 > rawHex.length) {
    throw new Error("Malformed Sapphire recovery transcript ABI offset");
  }
  const bytesLen = Number(BigInt(`0x${rawHex.slice(bytesOff, bytesOff + 64)}`));
  if (bytesLen === 0) {
    return { status, resolvedEpoch, transcript: null };
  }
  if (!Number.isSafeInteger(bytesLen) || bytesLen > 16_384 || bytesOff + 64 + bytesLen * 2 > rawHex.length) {
    throw new Error("Truncated or oversized Sapphire recovery transcript payload");
  }
  const ctHex = rawHex.slice(bytesOff + 64, bytesOff + 64 + bytesLen * 2);
  const ctBytes = hexToBytes(ctHex);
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
  // Verify on-chain Sapphire bound hash:
  // `NeatXmrJobQueue.checkpointTranscript` stores `keccak256(abi.encodePacked(stateHash, keccak256(encryptedTranscript)))`
  // where `stateHash = keccak256(plain)` (fixes MEDIUM-5 + verified on live Sapphire mainnet!).
  const expectedBoundHash = keccak256(concat([keccak256(plain), keccak256(ctBytes)])).toLowerCase();
  if (expectedBoundHash !== onChainStateHash) {
    throw new Error("SECURITY ALERT: Decrypted Sapphire WAL transcript hash mismatch!");
  }
  const transcript = JSON.parse(new TextDecoder().decode(plain)) as Record<string, unknown>;
  // Semantic schema validation (closes Codex P3 / P0-1!)
  if (
    !transcript ||
    typeof transcript !== "object" ||
    typeof transcript.job_id !== "string" ||
    transcript.job_id.toLowerCase() !== params.recovery.jobId.toLowerCase() ||
    typeof transcript.lock_a_txid_hex !== "string" ||
    transcript.lock_a_txid_hex.length < 64 ||
    typeof transcript.cosigned_lock_a_refund_tx_hex !== "string" ||
    transcript.cosigned_lock_a_refund_tx_hex.length < 120
  ) {
    throw new Error("Decrypted Sapphire WAL transcript is missing required recovery fields");
  }
  return { status, resolvedEpoch, transcript };
}

export function formatXmrStageLabel(stage: string): string {
  switch (stage) {
    case "awaiting_deposit":
      return "Awaiting SOL deposit";
    case "processing":
      return "Swap in progress (encrypted inside TDX)";
    case "leg1_bridging":
      return "0.30% split & Leg 1 bridging";
    case "wal_checkpointed":
      return "WAL backed up on Sapphire";
    case "atomic_swap_locked":
      return "BasicSwap atomic swap locked";
    case "monero_churning":
      return "Native Monero churn in progress";
    case "completed":
      return "Completed — Native XMR delivered";
    case "aborted_to_origin":
      return "Refunded to origin Solana wallet";
    default:
      return stage;
  }
}
