// Strictly XMR-only 2-leg self-custodial Private Route state machine & crash-safe persistence.
// Stores ONLY public route checkpoints (zero PINs, zero keys, zero secrets).
// Every Private Route hops exclusively through native Monero (XMR) via the user's local
// zero-network monero-oxide WASM XMR Vault — never ZEC or any transparent intermediate asset.
// Fee tier: 20 bps per leg (0.40% total to neat), undercutting 1% custodial/transparent routers.

import { ASSETS, validateAssetAddress, type AssetSymbol } from "./thor-assets";
import {
  verifyMemolessRegistrationZeroTrust,
  type RelayRegistrationResponse,
  type VerifiedMemolessDeposit,
} from "./relay-guard";

export type RouteRailKind = "thorchain_xmr" | "otc_ptlc" | "unavailable";
export type DelayPreset = "instant" | "short" | "medium" | "long" | "custom" | "park";
export type ReleasePolicy = "confirm" | "auto";

export const PRIVATE_ROUTE_AFFILIATE_BPS_PER_LEG = 20;
export const PRIVATE_ROUTE_TOTAL_AFFILIATE_BPS = 40;
export const PRIVATE_ROUTE_FEE_LABEL = "20 bps/leg (0.40% total)";
export const PRIVATE_ROUTE_WAITING_MESSAGE =
  "XMR-Only Private Route · THORChain XMR pool pending (HALTXMRCHAIN=1) & 0 live OTC makers";

/** Minimum XMR per Leg 2 split enforced by neat-memoless-relay (0.05 XMR). */
export const MIN_LEG_XMR_PICONEROS = 50_000_000_000n;
/** Monero transaction fee safety margin per split leg (0.0001 XMR, matching sendXmr). */
export const MONERO_FEE_BUFFER_PICONEROS = 100_000_000n;
/** Conservative THORChain outbound dust / fee cushion (0.001 XMR) when live quote dust is absent. */
export const DEFAULT_THOR_OUTBOUND_DUST_PICONEROS = 1_000_000_000n;
/** Monero standard 10-block unlock maturity for both vault receipt and prior change outputs. */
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
  amountUnits: string;
  amountXmrPiconeros?: string;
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

/**
 * Validates that EVERY individual split leg clears:
 *   `MIN_LEG_XMR_PICONEROS (0.05 XMR) + feeBufferPiconeros + outboundDustPiconeros`
 * so no split leg can ever get trapped in the vault below relay or THORChain dust limits.
 */
export function validatePerLegMinimums(
  totalXmrPiconeros: bigint,
  recipients: RouteRecipientDraft[],
  opts: { feeBufferPiconeros?: bigint; outboundDustPiconeros?: bigint } = {},
): {
  ok: boolean;
  minRequiredPerLeg: bigint;
  legAmounts: bigint[];
  below: boolean[];
  error: string | null;
} {
  const feeBuffer = opts.feeBufferPiconeros ?? MONERO_FEE_BUFFER_PICONEROS;
  const outboundDust = opts.outboundDustPiconeros ?? DEFAULT_THOR_OUTBOUND_DUST_PICONEROS;
  const minRequiredPerLeg = MIN_LEG_XMR_PICONEROS + feeBuffer + outboundDust;
  const legAmounts = computeRecipientSplits(totalXmrPiconeros, recipients);
  const below = legAmounts.map((amt) => amt < minRequiredPerLeg);
  const failedIndices = below
    .map((isBelow, i) => (isBelow ? i + 1 : -1))
    .filter((idx) => idx > 0);
  const ok = failedIndices.length === 0;
  const error = ok
    ? null
    : `Recipient ${failedIndices.join(", ")} below minimum (each split leg must clear 0.05 XMR + Monero fee buffer + THORChain outbound dust).`;
  return { ok, minRequiredPerLeg, legAmounts, below, error };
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
  // Defense-in-depth postcondition for staggered payouts.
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
 * Cross-tab exclusive lock wrapping any Leg 2 release/broadcast (`neat-leg2-<legId>`).
 * Uses `navigator.locks.request(..., { ifAvailable: true })` when available, backed by an
 * atomic storage lease + in-process mutex so two open tabs or concurrent ticks can NEVER double-fire a leg.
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
        // Verify ownership immediately after write to detect same-tick race.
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

export interface LiveLeg2Quote {
  slippageBps: number;
  expectedOut1e8: bigint;
}

export type DeferredLeg2Outcome =
  | { status: "already_done" }
  | { status: "blocked_unverified_backup" }
  | { status: "awaiting_confirm" }
  | { status: "waiting_timer"; remainingSecs: number }
  | { status: "waiting_confirmations"; confirmations: number; priorChangeConfirmations?: number }
  | { status: "locked_by_other_tab" }
  | { status: "paused_review_quote"; reason: string }
  | { status: "broadcast"; txHash: string; verified: VerifiedMemolessDeposit };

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
  /** Checks prior leg's Monero change output confirmations (must be >= 10 when legIndex > 0). */
  getTxConfirmations: (txHash: string) => Promise<number>;
  /** Fetches a live Leg 2 quote ONLY after timer + 10-conf gates pass. */
  fetchLiveLeg2Quote: (leg: RouteRecipientSplit, amountPiconeros: bigint) => Promise<LiveLeg2Quote>;
  /** Registers a Memoless reference with apps/memoless-relay ONLY after quote/slippage passes. */
  registerMemoless: (leg: RouteRecipientSplit, amountPiconeros: bigint) => Promise<RelayRegistrationResponse>;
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
 *   1. ZERO quote/relay/WASM calls before `nowUnix >= leg.releaseAtUnix` (unless explicit `manualOverride`).
 *   2. ZERO quote/relay/WASM calls before BOTH vault receipt AND prior leg change output have `>= 10` Monero confs.
 *   3. Cross-tab lock (`neat-leg2-<legId>`) prevents duplicate firing across open tabs.
 *   4. Auto-release checks live quote slippage & reference-rate deviation; halts to `Paused: Review Quote` if exceeded.
 *   5. Independent dual-THORNode consensus verification (`verifyMemolessRegistrationZeroTrust`) hard-aborts before WASM signing on any relay hijack.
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
      // Re-read fresh checkpoint inside lock to guarantee idempotency across tab races.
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

      // Gate D: Register with memoless-relay, then INDEPENDENTLY verify via dual THORNodes before WASM signing.
      const reg = await opts.registerMemoless(leg, amountPiconeros);
      const verified = await verifyMemolessRegistrationZeroTrust({
        relay: reg,
        expectedToAsset: ASSETS[rec.target].thorAsset,
        expectedDestination: leg.address,
        expectedRefundAddress: opts.refundAddress,
        intendedPiconeros: amountPiconeros,
        expectedAffiliate: rec.affiliate || undefined,
        expectedAffiliateBps: rec.affiliate ? rec.affiliateBpsPerLeg : undefined,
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
      return { status: "broadcast", txHash: signed.tx_hash, verified };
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
    holding: "Hold delay",
    leg2_sweeping: "Leg 2 sweeping",
    settled: "Settled",
    failed: "Failed",
  };
  return `${r.amountDisplay} ${r.source} → XMR → ${r.target} (${r.recipients.length} dest) · ${stageText[r.stage]} · ${ASSETS[r.source].symbol}`;
}
