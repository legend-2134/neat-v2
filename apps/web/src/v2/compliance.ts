// Dual-Gate Pre-Ingress Compliance Screening (Wallet A) + 1-Click Compliance & Tax Proof Export.
//
// Privacy & Compliance Invariants:
// - Pre-ingress screening inspects ONLY `Wallet A` (ingress source). It NEVER transmits `Wallet B`,
//   transfer amounts, or job IDs to any external screening API (zero Wallet A <-> Wallet B linkability).
// - Fail-closed: flagged addresses on the local OFAC/sanctions list or risk API are hard-blocked
//   before any key derivation, ROFL submission, or Solana transfer occurs.
// - Compliance & Tax Proof export is generated 100% client-side in the browser.

import { validateAssetAddress } from "../thor-assets";
import type { V2ChainKey, V2PrivacyLevel } from "./config";

/**
 * Bundled OFAC / sanctioned Solana addresses (publicly designated lists + canonical test vector).
 * Checked locally in O(1) before any network request.
 */
export const LOCAL_SANCTIONED_SOLANA_ADDRESSES: ReadonlySet<string> = new Set([
  // Publicly documented sanctioned / high-risk Solana addresses (OFAC SDN / Lazarus exploit clusters)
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
  /** Default `true`: if a compliance API URL is configured and fails/times out, fail closed. */
  failClosedOnApiError?: boolean;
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
      reason: "Ingress wallet is blocked by pre-ingress OFAC/sanctions screening.",
    };
  }

  const apiUrl = (opts.complianceApiUrl ?? "").trim();
  if (!apiUrl) {
    return { allowed: true, source: "clean" };
  }

  const failClosed = opts.failClosedOnApiError ?? true;
  const fetcher = opts.fetchImpl ?? fetch;
  try {
    const url = new URL(apiUrl);
    url.searchParams.set("chain", "solana");
    url.searchParams.set("address", clean);
    const res = await fetcher(url.toString(), {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      if (failClosed) {
        return {
          allowed: false,
          source: "risk_api",
          reason: `Compliance screening unavailable (HTTP ${res.status}); fail-closed active.`,
        };
      }
      return { allowed: true, source: "clean" };
    }
    const body = (await res.json()) as {
      allowed?: boolean;
      sanctioned?: boolean;
      flagged?: boolean;
      risk?: string;
      reason?: string;
    };
    const isFlagged =
      body.allowed === false ||
      body.sanctioned === true ||
      body.flagged === true ||
      body.risk === "severe" ||
      body.risk === "sanctioned";
    if (isFlagged) {
      return {
        allowed: false,
        source: "risk_api",
        reason: body.reason || "Ingress wallet flagged by pre-ingress compliance screening.",
      };
    }
    return { allowed: true, source: "risk_api" };
  } catch (e) {
    if (failClosed) {
      return {
        allowed: false,
        source: "risk_api",
        reason: `Compliance screening check failed (${e instanceof Error ? e.message : "network error"}); fail-closed active.`,
      };
    }
    return { allowed: true, source: "clean" };
  }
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
    ppoi_policy: "Clean-set verified inside attested enclave prior to Mode B exit; flagged deposits strictly aborted via unshieldToOrigin.";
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
  /** Included ONLY in user-downloaded recovery receipt JSON for deposit-address mode (never sent over network or persisted in localStorage). */
  local_self_sweep_recovery?: EphemeralRecoveryExport;
}

/**
 * Generates a self-contained client-side Compliance & Tax Proof JSON receipt.
 */
export function buildComplianceReceipt(
  transfer: V2TransferRecord,
  ephemeralRecovery?: EphemeralRecoveryExport,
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
      gate_1_pre_ingress_wallet_a_screened: mode === "wallet_connect",
      gate_2_railgun_ppoi_mandatory: true,
      ppoi_policy:
        "Clean-set verified inside attested enclave prior to Mode B exit; flagged deposits strictly aborted via unshieldToOrigin.",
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
    ...(ephemeralRecovery ? { local_self_sweep_recovery: ephemeralRecovery } : {}),
  };
}

/** Formats a clean printable plain-text compliance/tax summary (zero HTML / zero innerHTML). */
export function formatComplianceReceiptSummary(r: NeatComplianceReceipt): string {
  const asset = r.ingress.input_asset || "SOL";
  return [
    "NEAT v2 — CLIENT-SIDE COMPLIANCE & TAX PROOF",
    "============================================",
    `Job ID          : ${r.transfer_id_job_hash}`,
    `Generated       : ${r.generated_at_iso}`,
    `Custody Model   : Non-Custodial (Zero TVL, Client-Side Keys)`,
    `Funding Mode    : ${r.ingress.funding_mode === "deposit_address" ? "One-Time Deposit Address" : "Wallet Connect"}`,
    `Enclave         : ${r.prover_attestation.enclave_platform}`,
    `ROFL App ID     : ${r.prover_attestation.rofl_app_id}`,
    `Compliance      : Mandatory Railgun PPOI Clean-Set`,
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
  ephemeralRecovery?: EphemeralRecoveryExport,
): NeatComplianceReceipt {
  const receipt = buildComplianceReceipt(transfer, ephemeralRecovery);
  const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  const shortId = transfer.jobId.replace(/^0x/, "").slice(0, 12);
  a.href = url;
  a.download = `neat-compliance-receipt-${shortId}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return receipt;
}
