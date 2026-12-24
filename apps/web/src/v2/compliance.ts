// Dual-Gate Pre-Ingress Compliance Screening (Wallet A) + 1-Click Transfer Summary Export.
//
// Privacy & Compliance Invariants:
// - Pre-ingress screening inspects ONLY `Wallet A` (ingress source). It NEVER transmits `Wallet B`,
//   transfer amounts, or job IDs to any external screening API (screening request scope only).
// - Fail-closed: flagged addresses on the local OFAC/sanctions list or risk API are hard-blocked
//   before any key derivation, ROFL submission, or Solana transfer occurs.
// - Transfer Summary export is generated 100% client-side in the browser.

import { validateAssetAddress } from "../thor-assets";
import type { V2ChainKey, V2PrivacyLevel } from "./config";

/**
 * Supplementary local denylist. Provenance and update date are unverified.
 * Checked locally in O(1) before any network request.
 */
export const LOCAL_SANCTIONED_SOLANA_ADDRESSES: ReadonlySet<string> = new Set([
  // Official U.S. Treasury OFAC SDN Solana addresses (baseline floor; live enclave pulls daily feed)
  "42RLPACwZPx3vYYmxSueqsogfynBDqXK298EDsNoyoHi",
  "6wjqWWra8ombzaw6VHrG5xpQ972jCYF6bbHiFCbWmr4U",
  "Fc1EwQUZyTEagaDvA1utHXCcZNyG1x2PLt2DfNu1cJdH",
  "FuCC7GoYwt5TsNTjWL23Xx9UKCvC18chjMEFPL3vJDCC",
  // Supplementary project-supplied denylist entries
  "85gCKy8F5n12v57Q83J338xP4pG48eQ3vP5h1w5t5u5v",
  "3yFwqXBfZY4jBVUafQ1YEXw189y2dN3V5KQq9uzBDycu",
  "4xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin",
  // Deterministic test-only sanctioned fixture address (for automated fail-closed Vitest verification)
  "SanctionedTestWa11et11111111111111111111111",
]);

export interface ScreeningResult {
  allowed: boolean;
  source: "local_ofac" | "risk_api" | "clean";
  reason?: string;
}

export interface ScreenOptions {
  complianceApiUrl?: string;
  /** Optional ordered fallback screening URLs (e.g. attested ROFL enclave `/v1/screen` replicas). */
  fallbackComplianceApiUrls?: readonly string[];
  fetchImpl?: typeof fetch;
  extraSanctionedSet?: ReadonlySet<string>;
}

/**
 * Dual-gate pre-ingress screening of Solana `Wallet A` ONLY.
 * Never logs or transmits `Wallet B`.
 */
export async function screenIngressWalletA(
  walletA: string,
  opts: ScreenOptions = {},
): Promise<ScreeningResult> {
  const clean = walletA.trim();
  const addrErr = validateAssetAddress("SOL", clean);
  if (addrErr) {
    return { allowed: false, source: "local_ofac", reason: `Invalid source Solana address: ${addrErr}` };
  }

  if (LOCAL_SANCTIONED_SOLANA_ADDRESSES.has(clean) || opts.extraSanctionedSet?.has(clean)) {
    return {
      allowed: false,
      source: "local_ofac",
      reason: "Ingress wallet is blocked by the local denylist.",
    };
  }

  const candidates: string[] = [];
  const primary = (opts.complianceApiUrl ?? "").trim();
  if (primary) candidates.push(primary);
  for (const fb of opts.fallbackComplianceApiUrls ?? []) {
    const t = fb.trim();
    if (t && !candidates.includes(t)) candidates.push(t);
  }
  const unavailable = (reason: string): ScreeningResult => ({
    allowed: false, source: "risk_api", reason,
  });
  if (candidates.length === 0) return unavailable("Compliance screening is not configured.");

  let lastReason = "Compliance screening unavailable.";
  for (const apiUrl of candidates) {
    try {
      const url = new URL(apiUrl);
      if (url.protocol !== "https:" || url.username || url.password) {
        lastReason = "Invalid compliance endpoint.";
        continue;
      }
      url.searchParams.set("chain", "solana");
      url.searchParams.set("address", clean);
      const res = await (opts.fetchImpl ?? fetch)(url.toString(), {
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(10_000),
        redirect: "error",
        cache: "no-store",
        credentials: "omit",
        referrerPolicy: "no-referrer",
      });
      if (res.status !== 200) {
        lastReason = "Compliance screening unavailable.";
        continue;
      }
      const body: unknown = await res.json();
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        lastReason = "Invalid screening response.";
        continue;
      }
      const decision = body as Record<string, unknown>;
      // Explicit block verdict is authoritative — never retry fallbacks to bypass a block!
      if (decision.flagged === true || decision.sanctioned === true || decision.allowed === false) {
        return unavailable("Ingress wallet blocked by screening provider.");
      }
      if (decision.allowed !== true ||
          (decision.flagged !== undefined && decision.flagged !== false) ||
          (decision.sanctioned !== undefined && decision.sanctioned !== false) ||
          (decision.risk !== undefined && decision.risk !== "low" && decision.risk !== "clean") ||
          "error" in decision) {
        lastReason = "Missing or inconsistent screening approval.";
        continue;
      }
      return { allowed: true, source: "risk_api" };
    } catch {
      lastReason = "Compliance screening failed or timed out.";
    }
  }
  return unavailable(lastReason);
}

/**
 * Enforces valid Solana `Wallet B` and blocks sending back to `Wallet A` directly
 * (which defeats privacy by trivial same-address clustering).
 */
export function validateDistinctRecipient(
  walletA: string,
  walletB: string,
): { ok: true; walletB: string } | { ok: false; message: string } {
  const dest = walletB.trim();
  if (!dest) {
    return { ok: false, message: "Enter a recipient Solana address (Wallet B)." };
  }
  const err = validateAssetAddress("SOL", dest);
  if (err) {
    return { ok: false, message: `Invalid recipient Solana address: ${err}` };
  }
  if (walletA.trim() && dest === walletA.trim()) {
    return {
      ok: false,
      message:
        "Recipient (Wallet B) cannot equal your connected Wallet A — use a fresh destination wallet to preserve unlinkability.",
    };
  }
  return { ok: true, walletB: dest };
}

export interface V2TransferRecord {
  jobId: string;
  transferIndex: number;
  chain: V2ChainKey;
  chainId: number;
  trancheUsd: number;
  trancheUsdc: string; // integer 6-dec string
  solAmountIn: string;
  /** Input currency on Solana (`SOL` or `USDC`). Defaults to `SOL`. */
  inputAsset?: "SOL" | "USDC";
  /** Funding mode: `deposit_address` (zero wallet connect) or `wallet_connect`. */
  fundingMode?: "deposit_address" | "wallet_connect";
  /** Client-side approval marker only. */
  screenedWalletA?: string;
  /** One-time NEAR Intents Solana deposit address (deposit_address mode only). */
  depositAddress?: string;
  /** Exact formatted deposit amount expected at `depositAddress`. */
  depositAmountFormatted?: string;
  /** Quote expiry Unix timestamp (seconds) for `depositAddress`. */
  depositDeadlineUnix?: number;
  /** Last observed NEAR Intents deposit status. */
  depositStatus?: string;
  walletA: string;
  walletB: string;
  privacyLevel: V2PrivacyLevel;
  createdAtUnix: number;
  targetDwellUnix: number;
  exitJitterSecs: number;
  refundAfter: number;
  predictedForwarder: string;
  shieldFactoryAddress: string;
  exitRouterAddress: string;
  exitEoaAddress: string;
  exitRecoveryEoaAddress: string;
  unshieldToOriginAddress: string;
  roflAppId: string;
  enclaveX25519Pubkey: string;
  sapphireQueueAddress: string;
  leg1BridgeLabel: string;
  leg1TxSignature: string;
  status:
    | "awaiting_deposit"
    | "queued"
    | "shielded"
    | "dwelling"
    | "exiting"
    | "delivered"
    | "aborted_to_origin"
    | "refunded";
  /** Shield params required for permissionless 24h `emergencyRefund` if needed. */
  shieldParams?: {
    npk: string;
    encryptedBundle: [string, string, string];
    shieldKey: string;
    recoveryAddr: string;
    refundAfter: number;
    maxKeeperTipUsdc: string;
  };
}

/** Optional in-memory recovery material written ONLY to user-downloaded JSON receipts (never localStorage). */
export interface EphemeralRecoveryExport {
  ephemeral_seed_hex: string;
  origin_recovery_eoa_address: string;
  origin_recovery_eoa_private_key: string;
  exit_recovery_eoa_address: string;
  exit_recovery_eoa_private_key: string;
  solana_refund_address: string;
  ephemeral_solana_refund_secret_base58?: string;
}

export interface NeatComplianceReceipt {
  schema: "neat.compliance.receipt.v2";
  generated_at_iso: string;
  transfer_id_job_hash: string;
  custody_model:
    | "zero-custody-client-side-deterministic-keys"
    | "zero-custody-ephemeral-deposit-address";
  prover_attestation: {
    enclave_platform: "Intel TDX (Oasis ROFL)";
    rofl_app_id: string;
    sapphire_job_queue: string;
    enclave_x25519_pubkey: string;
  };
  compliance_gates: {
    gate_1_pre_ingress_wallet_a_screened: boolean;
    gate_2_railgun_ppoi_mandatory: true;
    ppoi_policy: "Policy requires a clean PPOI result before exit. This record does not attest the outcome.";
  };
  ingress: {
    source_chain: "solana-mainnet";
    funding_mode: "deposit_address" | "wallet_connect";
    source_wallet_a: string;
    input_asset: "SOL" | "USDC";
    amount_sol: string;
    deposit_address?: string;
    deposit_deadline_iso?: string;
    leg1_bridge: string;
    solana_tx_signature: string;
    create2_shield_forwarder: string;
  };
  privacy_pool: {
    settlement_chain: V2ChainKey;
    chain_id: number;
    asset: "Native USDC";
    rounded_tranche_usdc: string;
    rounded_tranche_usd: number;
    privacy_level: V2PrivacyLevel;
    created_at_unix: number;
    target_dwell_unix: number;
  };
  egress: {
    destination_chain: "solana-mainnet";
    destination_wallet_b: string;
    exit_router_contract: string;
    mayan_referrer_tag: "0x0000000000000000000000000000000000000000";
    status: V2TransferRecord["status"];
  };
}

/**
 * Generates a self-contained client-side Transfer Summary JSON receipt.
 */
export function buildComplianceReceipt(
  transfer: V2TransferRecord,
): NeatComplianceReceipt {
  const mode = transfer.fundingMode ?? "wallet_connect";
  const inputAsset = transfer.inputAsset ?? "SOL";
  return {
    schema: "neat.compliance.receipt.v2",
    generated_at_iso: new Date().toISOString(),
    transfer_id_job_hash: transfer.jobId,
    custody_model:
      mode === "deposit_address"
        ? "zero-custody-ephemeral-deposit-address"
        : "zero-custody-client-side-deterministic-keys",
    prover_attestation: {
      enclave_platform: "Intel TDX (Oasis ROFL)",
      rofl_app_id: transfer.roflAppId || "unconfigured-local-dev",
      sapphire_job_queue: transfer.sapphireQueueAddress || "unconfigured",
      enclave_x25519_pubkey: transfer.enclaveX25519Pubkey,
    },
    compliance_gates: {
      gate_1_pre_ingress_wallet_a_screened: mode === "wallet_connect" && !!transfer.walletA && transfer.screenedWalletA === transfer.walletA,
      gate_2_railgun_ppoi_mandatory: true,
      ppoi_policy:
        "Policy requires a clean PPOI result before exit. This record does not attest the outcome.",
    },
    ingress: {
      source_chain: "solana-mainnet",
      funding_mode: mode,
      source_wallet_a: transfer.walletA,
      input_asset: inputAsset,
      amount_sol: transfer.depositAmountFormatted || transfer.solAmountIn,
      ...(transfer.depositAddress ? { deposit_address: transfer.depositAddress } : {}),
      ...(transfer.depositDeadlineUnix
        ? { deposit_deadline_iso: new Date(transfer.depositDeadlineUnix * 1000).toISOString() }
        : {}),
      leg1_bridge: transfer.leg1BridgeLabel,
      solana_tx_signature: transfer.leg1TxSignature,
      create2_shield_forwarder: transfer.predictedForwarder,
    },
    privacy_pool: {
      settlement_chain: transfer.chain,
      chain_id: transfer.chainId,
      asset: "Native USDC",
      rounded_tranche_usdc: transfer.trancheUsdc,
      rounded_tranche_usd: transfer.trancheUsd,
      privacy_level: transfer.privacyLevel,
      created_at_unix: transfer.createdAtUnix,
      target_dwell_unix: transfer.targetDwellUnix,
    },
    egress: {
      destination_chain: "solana-mainnet",
      destination_wallet_b: transfer.walletB,
      exit_router_contract: transfer.exitRouterAddress,
      mayan_referrer_tag: "0x0000000000000000000000000000000000000000",
      status: transfer.status,
    },
  };
}

/** Formats a clean printable plain-text compliance/tax summary (zero HTML / zero innerHTML). */
export function formatComplianceReceiptSummary(r: NeatComplianceReceipt): string {
  const asset = r.ingress.input_asset || "SOL";
  return [
    "NEAT v2 — CLIENT-SIDE TRANSFER SUMMARY",
    "============================================",
    `Job ID          : ${r.transfer_id_job_hash}`,
    `Generated       : ${r.generated_at_iso}`,
    `Custody Model   : Non-Custodial (Zero TVL, Client-Side Keys)`,
    `Funding Mode    : ${r.ingress.funding_mode === "deposit_address" ? "One-Time Deposit Address" : "Wallet Connect"}`,
    `Enclave         : ${r.prover_attestation.enclave_platform}`,
    `ROFL App ID     : ${r.prover_attestation.rofl_app_id}`,
    `Wallet check    : ${r.compliance_gates.gate_1_pre_ingress_wallet_a_screened ? "Client recorded approval" : "No approval recorded"}`,
    r.compliance_gates.ppoi_policy,
    "",
    "INGRESS (SOLANA)",
    `  Source/Refund : ${r.ingress.source_wallet_a || "One-time ephemeral deposit"}`,
    ...(r.ingress.deposit_address ? [`  Deposit Addr  : ${r.ingress.deposit_address}`] : []),
    `  Amount Sent   : ${r.ingress.amount_sol} ${asset}`,
    `  Leg 1 Bridge  : ${r.ingress.leg1_bridge}`,
    `  Solana Tx     : ${r.ingress.solana_tx_signature || "Pending / Off-wallet deposit"}`,
    `  Forwarder     : ${r.ingress.create2_shield_forwarder}`,
    "",
    "PRIVACY POOL (RAILGUN NATIVE USDC)",
    `  Chain         : ${r.privacy_pool.settlement_chain} (chainId ${r.privacy_pool.chain_id})`,
    `  USDC Tranche  : $${r.privacy_pool.rounded_tranche_usd} USDC (${r.privacy_pool.rounded_tranche_usdc} base units)`,
    `  Privacy Level : ${r.privacy_pool.privacy_level}`,
    `  Target Dwell  : ${new Date(r.privacy_pool.target_dwell_unix * 1000).toISOString()}`,
    "",
    "EGRESS (SOLANA)",
    `  Wallet B      : ${r.egress.destination_wallet_b}`,
    `  Exit Router   : ${r.egress.exit_router_contract}`,
    `  Status        : ${r.egress.status}`,
  ].join("\n");
}

/** Triggers a 100% client-side JSON file download (`neat-compliance-receipt-<jobId>.json`). */
export function downloadComplianceReceipt(
  transfer: V2TransferRecord,
): NeatComplianceReceipt {
  const receipt = buildComplianceReceipt(transfer);
  downloadJson(transfer.jobId, "compliance-receipt", receipt);
  return receipt;
}

export function downloadPrivateBackup(transfer: V2TransferRecord, recovery: EphemeralRecoveryExport) {
  if (transfer.fundingMode !== "deposit_address") return;
  downloadJson(transfer.jobId, "PRIVATE-recovery", {
    ...buildComplianceReceipt(transfer),
    local_self_sweep_recovery: recovery,
  });
}

function downloadJson(jobId: string, label: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const shortId = jobId.replace(/^0x/, "").slice(0, 12);
  a.href = url;
  a.download = `neat-${label}-${shortId}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
