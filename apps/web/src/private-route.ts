// Strictly XMR-only 2-leg self-custodial Private Route state machine & crash-safe persistence.
// Stores ONLY public route checkpoints (zero PINs, zero keys, zero secrets).
// Every Private Route hops exclusively through native Monero (XMR) via the user's local
// zero-network monero-oxide WASM XMR Vault — never ZEC or any transparent intermediate asset.
//
// Asymmetric Fee & Fingerprint Structure:
//   - Leg 1 (Source -> XMR) & Standard Swap: affiliate=neat, affiliate_bps=30 (blends with normal 1-way XMR buyers)
//   - Leg 2 (XMR -> SOL) & Vault Unlinked Exit: COMPLETELY UNTAGGED (no affiliate, 0 bps) + THORChain Streaming (1/0)
//     OR disjoint P2P xmr-ptlc solver exit.

import { ASSETS, validateAssetAddress, type AssetSymbol } from "./thor-assets";
import {
  verifyMemolessRegistrationZeroTrust,
  type RelayRegistrationResponse,
  type VerifiedMemolessDeposit,
} from "./relay-guard";
import type { ExitPolicy, ExitRailKind } from "./exit-rail";

export type RouteRailKind = "thorchain_xmr" | "otc_ptlc" | "unavailable";
export type DelayPreset = "instant" | "short" | "medium" | "long" | "custom" | "park";
export type ReleasePolicy = "confirm" | "auto";

/** Entry leg affiliate fee (30 bps, identical to normal 1-way SOL -> XMR swaps to prevent double-tagging). */
export const PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS = 30;
/** Exit leg affiliate fee (0 bps / untagged — affiliate & bps omitted completely from THORChain memo). */
export const PRIVATE_ROUTE_EXIT_AFFILIATE_BPS = 0;
export const PRIVATE_ROUTE_FEE_LABEL = "0.30% Entry · 0% Untagged Exit";
export const PRIVATE_ROUTE_WAITING_MESSAGE =
  "XMR-Only Private Route · THORChain XMR pool pending (HALTXMRCHAIN=1) & 0 live OTC makers";

/** THORChain streaming swap parameters verified against live Liquify /thorchain/quote/swap (0/1/0 = optimal auto quantity at 1-block interval). */
export const STREAMING_SWAP_INTERVAL = 1;
export const STREAMING_SWAP_QUANTITY = 0;

/** Minimum XMR per Leg 2 split enforced by neat-memoless-relay (0.05 XMR). */
export const MIN_LEG_XMR_PICONEROS = 50_000_000_000n;
/** Monero transaction fee safety margin per split leg (0.0001 XMR, matching sendXmr). */
export const MONERO_FEE_BUFFER_PICONEROS = 100_000_000n;
/** Monero transaction fee safety margin for optional 1-hop local XMR subaddress churn (0.0001 XMR). */
export const CHURN_TX_FEE_BUFFER_PICONEROS = 100_000_000n;
/** Conservative THORChain outbound dust / fee cushion (0.001 XMR) when live quote dust is absent. */
export const DEFAULT_THOR_OUTBOUND_DUST_PICONEROS = 1_000_000_000n;
/** Monero standard 10-block unlock maturity for vault receipt, 1-hop churn, and prior change outputs. */
export const REQUIRED_XMR_CONFIRMATIONS = 10;
/** Minimum spacing between adjacent staggered multi-recipient payouts (25 minutes = 1500 seconds). */
export const MIN_STAGGER_SPACING_SECS = 1500;
/** Default maximum total quote slippage (bps) allowed for unattended auto-release. */
export const DEFAULT_MAX_AUTO_SLIPPAGE_BPS = 150;
/** Default maximum downward deviation (bps) from reference expected output for unattended auto-release. */
export const DEFAULT_MAX_RATE_DEVIATION_BPS = 200;
/** Cross-tab storage lease TTL (ms) fallback when Web Locks API is unavailable. */
export const LEG_LEASE_TTL_MS = 120_000;

export interface RouteRecipientDraft {
  address: string;
  percent: number;
}

export interface FundingWindow {
  earliest: number;
  latest: number;
}

export interface FundingPlanInput {
  preset: DelayPreset;
  minMinutes: number | null;
  maxMinutes: number | null;
  stagger: boolean;
  release: ReleasePolicy;
  windows: readonly FundingWindow[];
  error: string;
  delay: string;
}

export interface RouteDraftInput {
  source: AssetSymbol;
  target: AssetSymbol;
  amount: string;
  delay: string;
  holdMinutes: number;
  recipients: RouteRecipientDraft[];
  funding?: FundingPlanInput;
}

export interface RouteRecipientSplit {
  legId?: string;
  address: string;
  percent: number;
  /** Exact share in basis points (`1..10000`, summing to `10_000` when uneven split jitter is enabled). */
  shareBps?: number;
  amountUnits: string;
  amountXmrPiconeros?: string;
  /** Assigned exit venue recorded in the route checkpoint (`"ptlc" | "thor"`). */
  exitRail?: "ptlc" | "thor";
  /** Detailed pluggable exit rail kind (`"ptlc-solver" | "thorchain-untagged"`). */
  exitRailKind?: ExitRailKind;
  /** Optional assigned verified OTC offer ID when exiting via `ptlc-solver`. */
  solverOfferId?: string;
  releaseAtUnix?: number | null;
  manual?: boolean;
  paused?: boolean;
  referenceExpectedOut1e8?: string;
  status: "pending" | "paused" | "registered" | "broadcast" | "settled" | "failed" | "cancelled";
  registrationHash?: string;
  xmrTxHash?: string;
  solOrDestTx?: string;
  note?: string;
}

export type RouteStage =
  | "leg1_pending"
  | "leg1_sent"
  | "vault_confirmed"
  | "churning"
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
  /** Entry leg affiliate bps (30 for tagged entry, 0 for unlinked vault exit). */
  affiliateBpsEntry?: number;
  /** Exit leg affiliate bps (always 0 for untagged exit). */
  affiliateBpsExit?: number;
  /** Legacy field preserved for backward compatibility with older persisted records. */
  affiliateBpsPerLeg: number;
  /** True when created directly from the Vault Drawer ("Withdraw to SOL (Unlinked Exit)"). */
  unlinkedVaultExit?: boolean;
  exitPolicy?: ExitPolicy;
  residualHoldPercent?: number;
  residualHoldPiconeros?: string;
  jitterEnabled?: boolean;
  chunkSol?: number | null;
  churnEnabled?: boolean;
  churnSubaddressIndex?: number;
  churnSubaddress?: string;
  churnTxHash?: string;
  churnKeyImage?: string;
  churnConfs?: number;
  churnConfirmed?: boolean;
  holdMinutes: number;
  holdUntilUnix: number;
  delayPreset?: DelayPreset;
  releasePolicy?: ReleasePolicy;
  stagger?: boolean;
  backupVerified?: boolean;
  expectedXmrPiconeros?: string;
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
const LEG_LEASE_PREFIX = "neat-leg2-lease:";

/** Rejection-sampled uniform integer in `[0, maxExclusive)` using `crypto.getRandomValues` (zero modulo bias). */
export function csprngUniformInt(
  maxExclusive: number,
  getRandomValues: (arr: Uint32Array<ArrayBuffer>) => unknown = (a) => crypto.getRandomValues(a),
): number {
  if (!Number.isSafeInteger(maxExclusive) || maxExclusive <= 0) {
    throw new Error("maxExclusive must be a positive safe integer");
  }
  if (maxExclusive === 1) return 0;
  if (maxExclusive > 0x1_0000_0000) {
    throw new Error("maxExclusive exceeds uint32 range");
  }
  const limit = Math.floor(0x1_0000_0000 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  for (;;) {
    getRandomValues(buf);
    const v = buf[0];
    if (v < limit) return v % maxExclusive;
  }
}

/** CSPRNG hex identifier derived strictly from `crypto.getRandomValues`. */
export function csprngHexId(
  byteLength = 8,
  getRandomValues: (arr: Uint8Array<ArrayBuffer>) => unknown = (a) => crypto.getRandomValues(a),
): string {
  const bytes = new Uint8Array(byteLength);
  getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Maps a route stage to the 3-step visual progress bar (`0` = hidden/complete, `1..3` = active step). */
export function routeVisualStep(stage: RouteStage): 0 | 1 | 2 | 3 {
  switch (stage) {
    case "leg1_pending":
    case "leg1_sent":
      return 1;
    case "vault_confirmed":
    case "churning":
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

/** Exact integer split of `total` across 1–4 recipients using basis points summing to 10,000. */
export function computeSplitsFromBps(total: bigint, shareBps: readonly number[]): bigint[] {
  if (shareBps.length < 1 || shareBps.length > 4) throw new Error("Private Route requires 1–4 recipients.");
  const sumBps = shareBps.reduce((acc, b) => acc + b, 0);
  if (sumBps !== 10_000 || shareBps.some((b) => !Number.isInteger(b) || b < 1)) {
    throw new Error("Recipient basis points must be positive integers summing to 10,000.");
  }
  const out: bigint[] = [];
  let allocated = 0n;
  for (let i = 0; i < shareBps.length; i++) {
    if (i === shareBps.length - 1) {
      out.push(total - allocated);
    } else {
      const share = (total * BigInt(shareBps[i])) / 10_000n;
      allocated += share;
      out.push(share);
    }
  }
  return out;
}

/**
 * Computes residual XMR held back in the user's local vault (`0..15%`) and the remaining exitable XMR.
 */
export function computeResidualHold(
  totalXmrPiconeros: bigint,
  holdPercent: number,
): { exitableXmr: bigint; residualXmr: bigint } {
  if (!Number.isInteger(holdPercent) || holdPercent < 0 || holdPercent > 15) {
    throw new Error("Residual XMR hold must be an integer percentage between 0 and 15.");
  }
  if (totalXmrPiconeros <= 0n) {
    return { exitableXmr: 0n, residualXmr: 0n };
  }
  const residualXmr = (totalXmrPiconeros * BigInt(holdPercent)) / 100n;
  return { exitableXmr: totalXmrPiconeros - residualXmr, residualXmr };
}

/**
 * Samples a CSPRNG residual hold percentage in `[5, 15]` (rejection-sampled, zero modulo bias).
 */
export function sampleRandomHoldPercent(
  getRandomValues: (arr: Uint32Array<ArrayBuffer>) => unknown = (a) => crypto.getRandomValues(a),
): number {
  return 5 + csprngUniformInt(11, getRandomValues);
}

/**
 * Generates uneven split shares in basis points (10,000 total) from base whole percentages
 * strictly via rejection-sampled CSPRNG, breaking round `50/50` / equal splits while preserving
 * exact conservation and keeping every share >= 100 bps (1%).
 */
export function computeUnevenSplitBps(
  basePercents: readonly number[],
  getRandomValues: (arr: Uint32Array<ArrayBuffer>) => unknown = (a) => crypto.getRandomValues(a),
): number[] {
  const shares = basePercents.map((p) => p * 100);
  if (shares.length < 2 || shares.reduce((a, b) => a + b, 0) !== 10_000) return shares;
  const start = csprngUniformInt(shares.length, getRandomValues);
  for (let k = 0; k < shares.length - 1; k++) {
    const i = (start + k) % shares.length;
    const j = (i + 1) % shares.length;
    const maxShift = Math.max(10, Math.floor(Math.min(shares[i], shares[j]) * 0.25));
    // Shift in 10-bps (0.1%) increments so the result stays crisp and non-round.
    const steps = Math.max(1, Math.floor(maxShift / 10));
    const delta = (1 + csprngUniformInt(steps, getRandomValues)) * 10;
    if (shares[i] - delta >= 100) {
      shares[i] -= delta;
      shares[j] += delta;
    }
  }
  return shares;
}

/**
 * Floors each leg's SOL payout to a whole multiple of `chunkSol` (`5 | 10 | 25` SOL) and computes
 * the exact XMR needed per leg plus leftover XMR retained safely in the user's local vault.
 * Rate is expressed as exact rational `lamportsPerXmrNum / lamportsPerXmrDen` (no floats).
 */
export function applyRoundSolDenomination(
  legXmrPiconeros: readonly bigint[],
  lamportsPerXmrNum: bigint,
  lamportsPerXmrDen: bigint,
  chunkSol: number,
): {
  roundedLegXmr: bigint[];
  roundedLegLamports: bigint[];
  leftoverXmrPiconeros: bigint;
} {
  if (![5, 10, 25].includes(chunkSol)) throw new Error("Chunk size must be 5, 10, or 25 SOL.");
  if (lamportsPerXmrNum <= 0n || lamportsPerXmrDen <= 0n) {
    throw new Error("Exchange rate must be positive.");
  }
  const chunkLamports = BigInt(chunkSol) * 1_000_000_000n;
  const roundedLegXmr: bigint[] = [];
  const roundedLegLamports: bigint[] = [];
  let leftover = 0n;
  for (const xmr of legXmrPiconeros) {
    const estLamports = (xmr * lamportsPerXmrNum) / lamportsPerXmrDen;
    const flooredLamports = (estLamports / chunkLamports) * chunkLamports;
    if (flooredLamports === 0n) {
      roundedLegLamports.push(0n);
      roundedLegXmr.push(0n);
      leftover += xmr;
    } else {
      // Exact ceiling XMR needed to deliver `flooredLamports`, capped at `xmr`.
      const neededXmr = (flooredLamports * lamportsPerXmrDen + lamportsPerXmrNum - 1n) / lamportsPerXmrNum;
      const usedXmr = neededXmr <= xmr ? neededXmr : xmr;
      roundedLegLamports.push(flooredLamports);
      roundedLegXmr.push(usedXmr);
      leftover += xmr - usedXmr;
    }
  }
  return { roundedLegXmr, roundedLegLamports, leftoverXmrPiconeros: leftover };
}

/**
 * Validates BEFORE Leg 1 starts that after deducting:
 *   1. Residual XMR hold (`holdPercent`, 0..15%)
 *   2. Optional 1-hop local XMR churn tx fee (`CHURN_TX_FEE_BUFFER_PICONEROS`)
 * EVERY individual split leg clears:
 *   `max(MIN_LEG_XMR_PICONEROS (0.05 XMR), solverMinXmrPiconeros) + feeBufferPiconeros + outboundDustPiconeros`
 * so no split leg can ever get trapped in the vault.
 */
export function validatePerLegMinimums(
  totalXmrPiconeros: bigint,
  recipients: RouteRecipientDraft[],
  opts: {
    holdPercent?: number;
    churnEnabled?: boolean;
    shareBps?: readonly number[];
    feeBufferPiconeros?: bigint;
    outboundDustPiconeros?: bigint;
    solverMinXmrPiconeros?: bigint;
  } = {},
): {
  ok: boolean;
  minRequiredPerLeg: bigint;
  residualXmrPiconeros: bigint;
  churnFeePiconeros: bigint;
  exitableXmrPiconeros: bigint;
  legAmounts: bigint[];
  below: boolean[];
  error: string | null;
} {
  const holdPercent = opts.holdPercent ?? 0;
  const churnFeePiconeros = opts.churnEnabled ? CHURN_TX_FEE_BUFFER_PICONEROS : 0n;
  const feeBuffer = opts.feeBufferPiconeros ?? MONERO_FEE_BUFFER_PICONEROS;
  const outboundDust = opts.outboundDustPiconeros ?? DEFAULT_THOR_OUTBOUND_DUST_PICONEROS;
  const baseFloor =
    opts.solverMinXmrPiconeros && opts.solverMinXmrPiconeros > MIN_LEG_XMR_PICONEROS
      ? opts.solverMinXmrPiconeros
      : MIN_LEG_XMR_PICONEROS;
  const minRequiredPerLeg = baseFloor + feeBuffer + outboundDust;

  const { exitableXmr, residualXmr } = computeResidualHold(totalXmrPiconeros, holdPercent);
  const netAfterChurn = exitableXmr > churnFeePiconeros ? exitableXmr - churnFeePiconeros : 0n;
  const legAmounts =
    opts.shareBps && opts.shareBps.length === recipients.length
      ? computeSplitsFromBps(netAfterChurn, opts.shareBps)
      : computeRecipientSplits(netAfterChurn, recipients);
  const below = legAmounts.map((amt) => amt < minRequiredPerLeg);
  const failedIndices = below
    .map((isBelow, i) => (isBelow ? i + 1 : -1))
    .filter((idx) => idx > 0);
  const ok = failedIndices.length === 0;
  const error = ok
    ? null
    : `Recipient ${failedIndices.join(", ")} below minimum after ${holdPercent}% hold${opts.churnEnabled ? " + 1-hop churn fee" : ""} (each leg must clear 0.05 XMR + Monero fee buffer + outbound dust).`;
  return {
    ok,
    minRequiredPerLeg,
    residualXmrPiconeros: residualXmr,
    churnFeePiconeros,
    exitableXmrPiconeros: netAfterChurn,
    legAmounts,
    below,
    error,
  };
}

/**
 * Samples per-leg release timestamps strictly via CSPRNG (`crypto.getRandomValues`).
 * - For `park`: returns `manual: true` and `null` timestamps (indefinite vault hold until explicit Release Now).
 * - For staggered multi-recipient payouts: enforces strictly ascending `releaseAtUnix` with
 *   `>= 1500` seconds (25 minutes) spacing between adjacent legs.
 */
export function sampleDelaySchedule(
  plan: Pick<FundingPlanInput, "preset" | "stagger" | "windows">,
  baseUnix: number,
  getRandomValues: (arr: Uint32Array<ArrayBuffer>) => unknown = (a) => crypto.getRandomValues(a),
): { releaseAtUnix: (number | null)[]; manual: boolean } {
  const count = plan.windows.length;
  if (count < 1) throw new Error("Funding schedule requires at least 1 recipient window.");
  if (plan.preset === "park") {
    return { manual: true, releaseAtUnix: Array.from({ length: count }, () => null) };
  }
  const releaseAtUnix: number[] = [];
  for (let i = 0; i < count; i++) {
    const w = plan.windows[i];
    let lo = baseUnix + Math.max(0, Math.floor(w.earliest * 60));
    let hi = baseUnix + Math.max(0, Math.floor(w.latest * 60));
    if (i > 0 && plan.stagger) {
      const floor = releaseAtUnix[i - 1] + MIN_STAGGER_SPACING_SECS;
      if (lo < floor) lo = floor;
      if (hi < lo) hi = lo;
    } else if (hi < lo) {
      hi = lo;
    }
    const span = hi - lo;
    const jitter = span > 0 ? csprngUniformInt(span + 1, getRandomValues) : 0;
    releaseAtUnix.push(lo + jitter);
  }
  if (plan.stagger && count > 1) {
    for (let i = 1; i < count; i++) {
      if (releaseAtUnix[i] - releaseAtUnix[i - 1] < MIN_STAGGER_SPACING_SECS) {
        releaseAtUnix[i] = releaseAtUnix[i - 1] + MIN_STAGGER_SPACING_SECS;
      }
    }
  }
  return { manual: false, releaseAtUnix };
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
  if (draft.funding?.error) {
    return draft.funding.error;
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
      note: "XMR-only 2-leg route via your local zero-network WASM XMR Vault: 0.30% Entry · 0% Untagged Exit.",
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

export interface LockManagerLike {
  request<T>(
    name: string,
    options: { ifAvailable?: boolean },
    callback: (lock: unknown | null) => Promise<T> | T,
  ): Promise<T>;
}

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem?(key: string): void;
}

const inProcessLegLocks = new Set<string>();

/**
 * Cross-tab exclusive lock wrapping any Leg 2 release or 1-hop churn (`neat-leg2-<legId>`).
 * Uses `navigator.locks.request(..., { ifAvailable: true })` when available, backed by an
 * atomic storage lease + in-process mutex so two open tabs or concurrent ticks can NEVER double-fire.
 */
export async function acquireLegExecutionLock<T>(
  legId: string,
  fn: () => Promise<T>,
  opts: {
    locks?: LockManagerLike | null;
    storage?: StorageLike | null;
    nowMs?: () => number;
    ttlMs?: number;
  } = {},
): Promise<{ acquired: boolean; result?: T }> {
  const lockName = `neat-leg2-${legId}`;
  const nowMs = opts.nowMs ?? (() => Date.now());
  const ttlMs = opts.ttlMs ?? LEG_LEASE_TTL_MS;
  const leaseKey = LEG_LEASE_PREFIX + legId;
  const locks =
    opts.locks !== undefined
      ? opts.locks
      : typeof navigator !== "undefined" && "locks" in navigator
        ? ((navigator as unknown as { locks?: LockManagerLike }).locks ?? null)
        : null;
  const storage =
    opts.storage !== undefined
      ? opts.storage
      : typeof localStorage !== "undefined"
        ? localStorage
        : null;

  const runWithLease = async (): Promise<{ acquired: boolean; result?: T }> => {
    if (inProcessLegLocks.has(lockName)) return { acquired: false };
    inProcessLegLocks.add(lockName);
    const owner = csprngHexId(8);
    let leaseHeld = false;
    try {
      if (storage) {
        const now = nowMs();
        const existingRaw = storage.getItem(leaseKey);
        if (existingRaw) {
          try {
            const parsed = JSON.parse(existingRaw) as { owner?: string; expiresAt?: number };
            if (typeof parsed.expiresAt === "number" && parsed.expiresAt > now) {
              return { acquired: false };
            }
          } catch {
            /* overwrite corrupt lease */
          }
        }
        const token = JSON.stringify({ owner, expiresAt: now + ttlMs });
        storage.setItem(leaseKey, token);
        if (storage.getItem(leaseKey) !== token) {
          return { acquired: false };
        }
        leaseHeld = true;
      }
      const result = await fn();
      return { acquired: true, result };
    } finally {
      if (leaseHeld && storage) {
        try {
          const cur = storage.getItem(leaseKey);
          if (cur && JSON.parse(cur).owner === owner) {
            if (storage.removeItem) storage.removeItem(leaseKey);
            else storage.setItem(leaseKey, JSON.stringify({ owner, expiresAt: 0 }));
          }
        } catch {
          /* ignore cleanup errors */
        }
      }
      inProcessLegLocks.delete(lockName);
    }
  };

  if (locks && typeof locks.request === "function") {
    return locks.request(lockName, { ifAvailable: true }, async (lock) => {
      if (!lock) return { acquired: false };
      return runWithLease();
    });
  }
  return runWithLease();
}

/** Evaluates live Leg 2 quote slippage and reference-rate deviation before unattended auto-release. */
export function evaluateAutoSlippageGuard(opts: {
  liveSlippageBps: number;
  liveExpectedOut1e8: bigint;
  referenceExpectedOut1e8?: bigint;
  maxSlippageBps?: number;
  maxRateDeviationBps?: number;
}): { allowed: boolean; reason?: string } {
  const maxSlippage = opts.maxSlippageBps ?? DEFAULT_MAX_AUTO_SLIPPAGE_BPS;
  const maxDev = opts.maxRateDeviationBps ?? DEFAULT_MAX_RATE_DEVIATION_BPS;
  if (!Number.isFinite(opts.liveSlippageBps) || opts.liveSlippageBps < 0) {
    return { allowed: false, reason: "Invalid live quote slippage." };
  }
  if (opts.liveSlippageBps > maxSlippage) {
    return {
      allowed: false,
      reason: `Live quote slippage ${opts.liveSlippageBps} bps exceeds ${maxSlippage} bps auto-release ceiling.`,
    };
  }
  if (opts.liveExpectedOut1e8 <= 0n) {
    return { allowed: false, reason: "Live quote returned zero expected output." };
  }
  if (opts.referenceExpectedOut1e8 && opts.referenceExpectedOut1e8 > 0n) {
    if (opts.liveExpectedOut1e8 < opts.referenceExpectedOut1e8) {
      const dropBps =
        ((opts.referenceExpectedOut1e8 - opts.liveExpectedOut1e8) * 10_000n) / opts.referenceExpectedOut1e8;
      if (dropBps > BigInt(maxDev)) {
        return {
          allowed: false,
          reason: `Live output dropped ${dropBps} bps below reference quote (max ${maxDev} bps).`,
        };
      }
    }
  }
  return { allowed: true };
}

export type LocalChurnOutcome =
  | { status: "not_enabled" }
  | { status: "waiting_leg1_confirmations"; confirmations: number }
  | { status: "waiting_churn_confirmations"; txHash: string; confirmations: number }
  | { status: "churn_broadcast"; txHash: string; subaddress: string; subaddressIndex: number; recoveredFromSpentKeyImage?: boolean }
  | { status: "churn_confirmed"; txHash: string; confirmations: number }
  | { status: "locked_by_other_tab" };

export interface ExecuteLocalChurnOptions {
  routeId: string;
  storage: StorageLike;
  locks?: LockManagerLike | null;
  nowUnix?: () => number;
  /** Checks vault UTXO confirmations from Leg 1 (must be >= 10 before churning). */
  getVaultConfirmations: () => Promise<number>;
  /** Checks confirmations on an already-broadcast churn tx hash. */
  getTxConfirmations: (txHash: string) => Promise<number>;
  /** Allocates the next fresh account-0 subaddress `(0, index >= 1)` from the WASM vault + journal. */
  allocateSubaddress: () => { index: number; address: string };
  /** Builds, signs (in zero-network WASM worker), journals, and broadcasts the 1-hop churn tx with `is_key_image_spent` recovery. */
  signAndBroadcastChurn: (args: {
    subaddress: string;
    subaddressIndex: number;
    amountPiconeros: bigint;
  }) => Promise<{ tx_hash: string; key_images: string[]; alreadySpentOnChain?: boolean }>;
  /** Optional callback to re-sample per-leg release timestamps starting from churn confirmation time. */
  onChurnConfirmedSchedule?: (rec: RouteRecord, confirmedUnix: number) => void;
}

/**
 * 1-Hop Local XMR Subaddress Churn state machine:
 *   1. Waits for Leg 1 vault receipt to reach `>= 10` Monero confirmations.
 *   2. Under cross-tab lock `neat-leg2-churn-<routeId>`, allocates a fresh deterministic account-0
 *      subaddress `(0, index >= 1)`, signs & broadcasts a local self-transfer inside the zero-network
 *      WASM worker (with `is_key_image_spent` crash recovery), and persists `churnTxHash`.
 *   3. Polls `churnTxHash` until `>= 10` Monero confirmations before unlocking Leg 2 release timing.
 */
export async function executeLocalChurn(opts: ExecuteLocalChurnOptions): Promise<LocalChurnOutcome> {
  const loadRec = () => loadRoutes(opts.storage).find((r) => r.id === opts.routeId);
  const initial = loadRec();
  if (!initial) throw new Error(`Private route ${opts.routeId} not found.`);
  if (!initial.churnEnabled) return { status: "not_enabled" };
  if (initial.churnConfirmed && initial.churnTxHash) {
    return { status: "churn_confirmed", txHash: initial.churnTxHash, confirmations: initial.churnConfs ?? REQUIRED_XMR_CONFIRMATIONS };
  }

  // If churn tx already broadcast (or recovered after reload), poll its confirmations directly.
  if (initial.churnTxHash) {
    const confs = await opts.getTxConfirmations(initial.churnTxHash);
    initial.churnConfs = confs;
    if (confs >= REQUIRED_XMR_CONFIRMATIONS) {
      initial.churnConfirmed = true;
      const nowSec = (opts.nowUnix ?? (() => Math.floor(Date.now() / 1000)))();
      opts.onChurnConfirmedSchedule?.(initial, nowSec);
      initial.stage = initial.holdUntilUnix > nowSec || initial.delayPreset === "park" ? "holding" : "vault_confirmed";
      upsertRoute(opts.storage, initial);
      return { status: "churn_confirmed", txHash: initial.churnTxHash, confirmations: confs };
    }
    initial.stage = "churning";
    upsertRoute(opts.storage, initial);
    return { status: "waiting_churn_confirmations", txHash: initial.churnTxHash, confirmations: confs };
  }

  const leg1Confs = await opts.getVaultConfirmations();
  if (leg1Confs < REQUIRED_XMR_CONFIRMATIONS) {
    return { status: "waiting_leg1_confirmations", confirmations: leg1Confs };
  }

  const locked = await acquireLegExecutionLock(
    `churn-${opts.routeId}`,
    async (): Promise<LocalChurnOutcome> => {
      const rec = loadRec();
      if (!rec) throw new Error(`Private route ${opts.routeId} disappeared.`);
      if (rec.churnTxHash) {
        const confs = await opts.getTxConfirmations(rec.churnTxHash);
        rec.churnConfs = confs;
        upsertRoute(opts.storage, rec);
        return confs >= REQUIRED_XMR_CONFIRMATIONS
          ? { status: "churn_confirmed", txHash: rec.churnTxHash, confirmations: confs }
          : { status: "waiting_churn_confirmations", txHash: rec.churnTxHash, confirmations: confs };
      }

      const sub =
        rec.churnSubaddress && rec.churnSubaddressIndex
          ? { index: rec.churnSubaddressIndex, address: rec.churnSubaddress }
          : opts.allocateSubaddress();
      if (sub.index < 1) throw new Error("Local churn subaddress index must be >= 1.");

      const totalExitXmr = rec.recipients.reduce((s, r) => s + BigInt(r.amountXmrPiconeros ?? "0"), 0n);
      const churnAmount =
        totalExitXmr > 0n
          ? totalExitXmr + BigInt(rec.recipients.length) * MONERO_FEE_BUFFER_PICONEROS
          : BigInt(rec.vaultConfirmedPiconeros ?? rec.expectedXmrPiconeros ?? "0") - CHURN_TX_FEE_BUFFER_PICONEROS;
      if (churnAmount <= 0n) throw new Error("Insufficient confirmed XMR balance for 1-hop local churn.");

      rec.churnSubaddressIndex = sub.index;
      rec.churnSubaddress = sub.address;
      rec.stage = "churning";
      rec.churnConfs = 0;
      upsertRoute(opts.storage, rec);

      const signed = await opts.signAndBroadcastChurn({
        subaddress: sub.address,
        subaddressIndex: sub.index,
        amountPiconeros: churnAmount,
      });
      rec.churnTxHash = signed.tx_hash;
      rec.churnKeyImage = signed.key_images[0];
      rec.churnConfs = signed.alreadySpentOnChain ? 1 : 0;
      upsertRoute(opts.storage, rec);
      return {
        status: "churn_broadcast",
        txHash: signed.tx_hash,
        subaddress: sub.address,
        subaddressIndex: sub.index,
        recoveredFromSpentKeyImage: signed.alreadySpentOnChain,
      };
    },
    { locks: opts.locks, storage: opts.storage },
  );

  if (!locked.acquired) return { status: "locked_by_other_tab" };
  return locked.result!;
}

export interface LiveLeg2Quote {
  slippageBps: number;
  expectedOut1e8: bigint;
}

export type DeferredLeg2Outcome =
  | { status: "already_done" }
  | { status: "blocked_unverified_backup" }
  | { status: "awaiting_confirm" }
  | { status: "waiting_churn"; churnConfirmations: number }
  | { status: "waiting_timer"; remainingSecs: number }
  | { status: "waiting_confirmations"; confirmations: number; priorChangeConfirmations?: number }
  | { status: "locked_by_other_tab" }
  | { status: "paused_review_quote"; reason: string }
  | { status: "broadcast"; txHash: string; rail: ExitRailKind; verified?: VerifiedMemolessDeposit };

export interface ExecuteDeferredLeg2Options {
  routeId: string;
  legIndex: number;
  storage: StorageLike;
  /** True only when user explicitly clicks "Release Now" / "Approve & Release". */
  manualOverride?: boolean;
  /** Active vault's Monero refund address. */
  refundAddress: string;
  /** Optional clock override (unix seconds). */
  nowUnix?: () => number;
  /** Cross-tab Web Locks override (for testing). */
  locks?: LockManagerLike | null;
  /** Maximum auto-release slippage/deviation ceilings. */
  maxAutoSlippageBps?: number;
  maxRateDeviationBps?: number;
  /** Checks current vault UTXO confirmations (must be >= 10 before quoting/signing). */
  getVaultConfirmations: () => Promise<number>;
  /** Checks prior leg's Monero change output (or 1-hop churn tx) confirmations (must be >= 10). */
  getTxConfirmations: (txHash: string) => Promise<number>;
  /** Fetches a live Leg 2 quote ONLY after churn + timer + 10-conf gates pass. */
  fetchLiveLeg2Quote: (leg: RouteRecipientSplit, amountPiconeros: bigint) => Promise<LiveLeg2Quote>;
  /** Registers an UNTAGGED Memoless streaming reference (affiliate_bps=0, interval=1, qty=0) with apps/memoless-relay. */
  registerMemoless: (leg: RouteRecipientSplit, amountPiconeros: bigint) => Promise<RelayRegistrationResponse>;
  /** Optional pluggable PTLC solver exit handler when leg.exitRailKind === "ptlc-solver". */
  executePtlcSolverExit?: (leg: RouteRecipientSplit, amountPiconeros: bigint) => Promise<{ tx_hash: string }>;
  /** Dual-THORNode endpoints + fetch for independent zero-trust verification. */
  thorNodes?: readonly string[];
  fetchImpl?: typeof fetch;
  /** Optional extra WASM memolessPreflight + journal-before-broadcast hook. */
  onVerifiedBeforeSign?: (verified: VerifiedMemolessDeposit, reg: RelayRegistrationResponse) => Promise<void>;
  /** Zero-network WASM signer + broadcast; NEVER invoked unless ALL gates + dual-THORNode checks pass. */
  signAndBroadcastXmr: (verified: VerifiedMemolessDeposit, reg: RelayRegistrationResponse) => Promise<{ tx_hash: string }>;
}

/**
 * Deferred, zero-trust, cross-tab-locked Leg 2 execution engine.
 * Guarantees:
 *   1. If 1-hop local churn is enabled, ZERO Leg 2 quote/relay/WASM calls until churn tx reaches `>= 10` confs.
 *   2. ZERO quote/relay/WASM calls before `nowUnix >= leg.releaseAtUnix` (unless explicit `manualOverride`).
 *   3. ZERO quote/relay/WASM calls before BOTH vault receipt AND prior leg change output have `>= 10` Monero confs.
 *   4. Cross-tab lock (`neat-leg2-<legId>`) prevents duplicate firing across open tabs.
 *   5. Auto-release checks live quote slippage & reference-rate deviation; halts to `Paused: Review Quote` if exceeded.
 *   6. For THORChain Streaming exits: independent dual-THORNode consensus verification (`requireUntagged: true`,
 *      `expectedStreamingInterval: 1`) hard-aborts with ZERO WASM calls if a compromised relay injects `:neat:30`
 *      or swaps addresses/amounts!
 */
export async function executeDeferredLeg2(opts: ExecuteDeferredLeg2Options): Promise<DeferredLeg2Outcome> {
  const nowSec = (opts.nowUnix ?? (() => Math.floor(Date.now() / 1000)))();
  const loadRec = () => loadRoutes(opts.storage).find((r) => r.id === opts.routeId);
  const initialRec = loadRec();
  if (!initialRec) throw new Error(`Private route ${opts.routeId} not found.`);
  const initialLeg = initialRec.recipients[opts.legIndex];
  if (!initialLeg) throw new Error(`Leg ${opts.legIndex + 1} not found on route ${opts.routeId}.`);

  if (initialRec.backupVerified === false) {
    return { status: "blocked_unverified_backup" };
  }
  if (initialLeg.status === "broadcast" || initialLeg.status === "settled" || initialLeg.status === "cancelled") {
    return { status: "already_done" };
  }

  // Gate 0: 1-Hop Local XMR Churn maturity (>= 10 confirmations on churn tx before ANY Leg 2 activity).
  if (initialRec.churnEnabled && !initialRec.churnConfirmed) {
    if (!initialRec.churnTxHash) {
      return { status: "waiting_churn", churnConfirmations: 0 };
    }
    const churnConfs = await opts.getTxConfirmations(initialRec.churnTxHash);
    initialRec.churnConfs = churnConfs;
    if (churnConfs < REQUIRED_XMR_CONFIRMATIONS) {
      upsertRoute(opts.storage, initialRec);
      return { status: "waiting_churn", churnConfirmations: churnConfs };
    }
    initialRec.churnConfirmed = true;
    upsertRoute(opts.storage, initialRec);
  }

  // Gate A: Release policy & countdown timer (deferred execution ONLY — zero early quote/relay/WASM calls).
  if (!opts.manualOverride) {
    if (initialLeg.manual || initialRec.delayPreset === "park" || (initialRec.releasePolicy ?? "confirm") === "confirm") {
      return { status: "awaiting_confirm" };
    }
    if (initialLeg.paused || initialLeg.status === "paused") {
      return { status: "paused_review_quote", reason: initialLeg.note ?? "Paused: Review Quote" };
    }
    const targetUnix = initialLeg.releaseAtUnix ?? initialRec.holdUntilUnix ?? 0;
    if (targetUnix > 0 && nowSec < targetUnix) {
      return { status: "waiting_timer", remainingSecs: targetUnix - nowSec };
    }
  }

  // Gate B: 10 Monero confirmations on vault UTXO AND prior leg change output (for staggered multi-recipient legs).
  const vaultConfs = await opts.getVaultConfirmations();
  if (vaultConfs < REQUIRED_XMR_CONFIRMATIONS) {
    return { status: "waiting_confirmations", confirmations: vaultConfs };
  }
  if (opts.legIndex > 0) {
    const prevLeg = initialRec.recipients[opts.legIndex - 1];
    if (!prevLeg || !prevLeg.xmrTxHash || (prevLeg.status !== "broadcast" && prevLeg.status !== "settled")) {
      return { status: "waiting_confirmations", confirmations: vaultConfs, priorChangeConfirmations: 0 };
    }
    const prevConfs = await opts.getTxConfirmations(prevLeg.xmrTxHash);
    if (prevConfs < REQUIRED_XMR_CONFIRMATIONS) {
      return { status: "waiting_confirmations", confirmations: vaultConfs, priorChangeConfirmations: prevConfs };
    }
  }

  const legId = initialLeg.legId ?? `${opts.routeId}-leg-${opts.legIndex}`;
  const locked = await acquireLegExecutionLock(
    legId,
    async (): Promise<DeferredLeg2Outcome> => {
      const rec = loadRec();
      if (!rec) throw new Error(`Private route ${opts.routeId} disappeared.`);
      const leg = rec.recipients[opts.legIndex];
      if (!leg || leg.status === "broadcast" || leg.status === "settled" || leg.status === "cancelled") {
        return { status: "already_done" };
      }

      const amountPiconeros = BigInt(leg.amountXmrPiconeros ?? "0");
      if (amountPiconeros < MIN_LEG_XMR_PICONEROS) {
        throw new Error(`Leg ${opts.legIndex + 1} amount (${amountPiconeros}) is below the 0.05 XMR dust floor.`);
      }

      const exitRailKind: ExitRailKind =
        leg.exitRailKind ?? (leg.exitRail === "ptlc" ? "ptlc-solver" : "thorchain-untagged");

      // Pluggable ExitRail Path 1: Disjoint xmr-ptlc Solver Exit
      if (exitRailKind === "ptlc-solver") {
        if (!opts.executePtlcSolverExit) {
          throw new Error("PTLC solver exit executor not configured.");
        }
        const res = await opts.executePtlcSolverExit(leg, amountPiconeros);
        leg.xmrTxHash = res.tx_hash;
        leg.status = "broadcast";
        leg.paused = false;
        leg.note = undefined;
        rec.stage = rec.recipients.every((r) => r.status === "broadcast" || r.status === "settled" || r.status === "cancelled")
          ? "settled"
          : "leg2_sweeping";
        upsertRoute(opts.storage, rec);
        return { status: "broadcast", txHash: res.tx_hash, rail: "ptlc-solver" };
      }

      // Pluggable ExitRail Path 2: Untagged THORChain Streaming Exit
      // Gate C: Deferred live quote + slippage ceiling (only in unattended auto-release mode).
      const liveQuote = await opts.fetchLiveLeg2Quote(leg, amountPiconeros);
      if (!opts.manualOverride) {
        const refOut = leg.referenceExpectedOut1e8 ? BigInt(leg.referenceExpectedOut1e8) : undefined;
        const verdict = evaluateAutoSlippageGuard({
          liveSlippageBps: liveQuote.slippageBps,
          liveExpectedOut1e8: liveQuote.expectedOut1e8,
          referenceExpectedOut1e8: refOut,
          maxSlippageBps: opts.maxAutoSlippageBps,
          maxRateDeviationBps: opts.maxRateDeviationBps,
        });
        if (!verdict.allowed) {
          leg.paused = true;
          leg.status = "paused";
          leg.note = `Paused: Review Quote (${verdict.reason})`;
          upsertRoute(opts.storage, rec);
          return { status: "paused_review_quote", reason: verdict.reason ?? "Slippage ceiling exceeded" };
        }
      }

      // Gate D: Register UNTAGGED streaming swap with memoless-relay, then INDEPENDENTLY verify via dual THORNodes
      // asserting ZERO affiliate/bps tags (blocks any relay fingerprint injection) + streaming interval before WASM signing.
      const reg = await opts.registerMemoless(leg, amountPiconeros);
      const verified = await verifyMemolessRegistrationZeroTrust({
        relay: reg,
        expectedToAsset: ASSETS[rec.target].thorAsset,
        expectedDestination: leg.address,
        expectedRefundAddress: opts.refundAddress,
        intendedPiconeros: amountPiconeros,
        requireUntagged: true,
        expectedStreamingInterval: STREAMING_SWAP_INTERVAL,
        thorNodes: opts.thorNodes,
        fetchImpl: opts.fetchImpl,
      });

      leg.registrationHash = reg.registration_hash;
      leg.status = "registered";
      leg.paused = false;
      upsertRoute(opts.storage, rec);

      if (opts.onVerifiedBeforeSign) {
        await opts.onVerifiedBeforeSign(verified, reg);
      }

      // Gate E: Invoke zero-network WASM signer & broadcast ONLY after ALL zero-trust checks pass.
      const signed = await opts.signAndBroadcastXmr(verified, reg);
      leg.xmrTxHash = signed.tx_hash;
      leg.status = "broadcast";
      leg.paused = false;
      leg.note = undefined;
      if (rec.recipients.every((r) => r.status === "broadcast" || r.status === "settled" || r.status === "cancelled")) {
        rec.stage = "settled";
      } else {
        rec.stage = "leg2_sweeping";
      }
      upsertRoute(opts.storage, rec);
      return { status: "broadcast", txHash: signed.tx_hash, rail: "thorchain-untagged", verified };
    },
    { locks: opts.locks, storage: opts.storage },
  );

  if (!locked.acquired) return { status: "locked_by_other_tab" };
  return locked.result!;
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
    churning: "1-Hop XMR churn",
    holding: "Hold delay",
    leg2_sweeping: "Leg 2 sweeping",
    settled: "Settled",
    failed: "Failed",
  };
  const prefix = r.unlinkedVaultExit ? "Vault Exit" : `${r.amountDisplay} ${r.source}`;
  return `${prefix} → XMR → ${r.target} (${r.recipients.length} dest) · ${stageText[r.stage]}`;
}
