// Strictly XMR-only 2-leg self-custodial Private Route state machine & crash-safe persistence.
// Stores ONLY public route checkpoints (zero PINs, zero keys, zero secrets).
// Every Private Route hops exclusively through native Monero (XMR) via the user's local
// zero-network monero-oxide WASM XMR Vault — never ZEC or any transparent intermediate asset.
// Fee tier: 20 bps per leg (0.40% total to neat), undercutting 1% custodial/transparent routers.

import { ASSETS, validateAssetAddress, type AssetSymbol } from "./thor-assets";

export type RouteRailKind = "thorchain_xmr" | "otc_ptlc" | "unavailable";

export const PRIVATE_ROUTE_AFFILIATE_BPS_PER_LEG = 20;
export const PRIVATE_ROUTE_TOTAL_AFFILIATE_BPS = 40;
export const PRIVATE_ROUTE_FEE_LABEL = "20 bps/leg (0.40% total)";
export const PRIVATE_ROUTE_WAITING_MESSAGE =
  "XMR-Only Private Route · THORChain XMR pool pending (HALTXMRCHAIN=1) & 0 live OTC makers";

export interface RouteRecipientDraft {
  address: string;
  percent: number;
}

export interface RouteDraftInput {
  source: AssetSymbol;
  target: AssetSymbol;
  amount: string;
  delay: string;
  holdMinutes: number;
  recipients: RouteRecipientDraft[];
}

export interface RouteRecipientSplit {
  address: string;
  percent: number;
  amountUnits: string;
  status: "pending" | "registered" | "broadcast" | "settled" | "failed";
  registrationHash?: string;
  xmrTxHash?: string;
  solOrDestTx?: string;
  note?: string;
}

export type RouteStage =
  | "leg1_pending"
  | "leg1_sent"
  | "vault_confirmed"
  | "holding"
  | "leg2_sweeping"
  | "settled"
  | "failed";

export interface RouteRecord {
  id: string;
  createdAtUnix: number;
  source: AssetSymbol;
  target: AssetSymbol;
  amountDisplay: string;
  amountNative: string;
  rail: RouteRailKind;
  railLabel: string;
  affiliate: string;
  affiliateBpsPerLeg: number;
  holdMinutes: number;
  holdUntilUnix: number;
  stage: RouteStage;
  leg1TxId?: string;
  leg1InboundVault?: string;
  leg1Memo?: string;
  vaultXmrAddress?: string;
  vaultConfirmedPiconeros?: string;
  recipients: RouteRecipientSplit[];
  lastError?: string;
}

export const ROUTES_STORAGE_KEY = "neat-private-routes-v1";

/** Maps a route stage to the 3-step visual progress bar (`0` = hidden/complete, `1..3` = active step). */
export function routeVisualStep(stage: RouteStage): 0 | 1 | 2 | 3 {
  switch (stage) {
    case "leg1_pending":
    case "leg1_sent":
      return 1;
    case "vault_confirmed":
    case "holding":
      return 2;
    case "leg2_sweeping":
      return 3;
    case "settled":
    case "failed":
      return 0;
  }
}

/** Integer split of `total` across 1–4 recipients summing to 100%, assigning rounding dust to the last recipient. */
export function computeRecipientSplits(total: bigint, recipients: RouteRecipientDraft[]): bigint[] {
  if (recipients.length < 1 || recipients.length > 4) throw new Error("Private Route requires 1–4 recipients.");
  const sumPct = recipients.reduce((acc, r) => acc + r.percent, 0);
  if (sumPct !== 100 || recipients.some((r) => !Number.isInteger(r.percent) || r.percent < 1)) {
    throw new Error("Recipient percentages must be whole numbers totaling 100%.");
  }
  const out: bigint[] = [];
  let allocated = 0n;
  for (let i = 0; i < recipients.length; i++) {
    if (i === recipients.length - 1) {
      out.push(total - allocated);
    } else {
      const share = (total * BigInt(recipients[i].percent)) / 100n;
      allocated += share;
      out.push(share);
    }
  }
  return out;
}

/** Validates a Private Route draft (amount, recipients, chain addresses, split sum, hold delay). */
export function validateRouteDraft(
  draft: RouteDraftInput,
  validateXmr?: (addr: string) => void,
): string | null {
  if (!/^\d+(\.\d+)?$/.test(draft.amount) || !/[1-9]/.test(draft.amount)) {
    return "Enter a positive amount.";
  }
  if (draft.recipients.length < 1 || draft.recipients.length > 4) {
    return "Add between 1 and 4 recipients.";
  }
  const sum = draft.recipients.reduce((v, r) => v + r.percent, 0);
  if (draft.recipients.some((r) => !Number.isInteger(r.percent) || r.percent < 1) || sum !== 100) {
    return "Use whole percentages totaling 100%.";
  }
  for (let i = 0; i < draft.recipients.length; i++) {
    const err = validateAssetAddress(draft.target, draft.recipients[i].address, validateXmr);
    if (err) return `Recipient ${i + 1}: ${err}`;
  }
  if (draft.holdMinutes < 0 || !Number.isFinite(draft.holdMinutes)) {
    return "Hold delay must be zero or positive minutes.";
  }
  return null;
}

/**
 * Strictly XMR-only rail priority for Private Route:
 *   1. THORChain Native (XMR.XMR) when HALTXMRCHAIN == 0 and XMR.XMR pool is LIVE.
 *   2. P2P OTC (xmr-ptlc on Solana Mainnet) while HALTXMRCHAIN == 1 and live signed offers exist.
 *   3. Honest waiting state when HALTXMRCHAIN == 1 and 0 live OTC makers exist (never falls back to transparent assets).
 */
export function selectPrivateRail(opts: {
  xmrPoolStatus: "LIVE" | "PAUSED" | "PENDING_LAUNCH" | "OFFLINE";
  haltXmrChain: number | null;
  liveOtcOfferCount: number;
}): { rail: RouteRailKind; label: string; etaBase: string; availableNow: boolean; note: string } {
  if (opts.xmrPoolStatus === "LIVE" && opts.haltXmrChain !== 1) {
    return {
      rail: "thorchain_xmr",
      label: "THORChain Native (XMR.XMR)",
      etaBase: "~15–25 min",
      availableNow: true,
      note: "XMR-only 2-leg route via your local zero-network WASM XMR Vault: 20 bps/leg (0.40% total to neat).",
    };
  }
  if (opts.liveOtcOfferCount > 0) {
    return {
      rail: "otc_ptlc",
      label: `P2P OTC (xmr-ptlc · ${opts.liveOtcOfferCount} live)`,
      etaBase: "~20–30 min",
      availableNow: true,
      note: "THORChain XMR.XMR is pending (HALTXMRCHAIN=1). Routing XMR leg via live signed P2P OTC makers on xmr-ptlc (69SqWp...LK8c).",
    };
  }
  return {
    rail: "unavailable",
    label: "XMR-Only · Waiting for Rail",
    etaBase: "Pending XMR rail",
    availableNow: false,
    note: PRIVATE_ROUTE_WAITING_MESSAGE,
  };
}

export function loadRoutes(storage: Pick<Storage, "getItem">): RouteRecord[] {
  try {
    const raw = storage.getItem(ROUTES_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as RouteRecord[]) : [];
  } catch {
    return [];
  }
}

export function saveRoutes(storage: Pick<Storage, "setItem">, routes: RouteRecord[]): void {
  try {
    storage.setItem(ROUTES_STORAGE_KEY, JSON.stringify(routes));
  } catch {
    /* private mode */
  }
}

export function upsertRoute(storage: Pick<Storage, "getItem" | "setItem">, rec: RouteRecord): RouteRecord[] {
  const all = loadRoutes(storage);
  const idx = all.findIndex((r) => r.id === rec.id);
  if (idx >= 0) all[idx] = rec;
  else all.unshift(rec);
  const trimmed = all.slice(0, 20);
  saveRoutes(storage, trimmed);
  return trimmed;
}

export function activeRoutes(routes: RouteRecord[]): RouteRecord[] {
  return routes.filter((r) => r.stage !== "settled" && r.stage !== "failed");
}

export function formatRouteEntryLabel(r: RouteRecord): string {
  const stageText: Record<RouteStage, string> = {
    leg1_pending: "Leg 1 pending",
    leg1_sent: "Leg 1 confirming",
    vault_confirmed: "Vault confirmed",
    holding: "Hold delay",
    leg2_sweeping: "Leg 2 sweeping",
    settled: "Settled",
    failed: "Failed",
  };
  return `${r.amountDisplay} ${r.source} → XMR → ${r.target} (${r.recipients.length} dest) · ${stageText[r.stage]} · ${ASSETS[r.source].symbol}`;
}
