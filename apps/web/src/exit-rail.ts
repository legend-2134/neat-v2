// Pluggable Asymmetric ExitRail Router for Neat Private Route Leg 2 & Vault Unlinked Exit.
// Enforces venue separation (THORChain-in -> PTLC-out, PTLC-in -> Untagged THORChain Streaming-out,
// or Mixed Venues across 2-4 recipients) and NEVER silently downgrades privacy without explicit approval.

import { rankFills, type OfferView } from "./otc";
import type { AssetSymbol } from "./thor-assets";

export type ExitRailKind = "ptlc-solver" | "thorchain-untagged";
export type ExitPolicy = "auto" | "ptlc" | "mixed";
export type EntryVenue = "thorchain" | "ptlc-solver";

export interface ExitLegAssignment {
  legIndex: number;
  rail: ExitRailKind;
  uiRail: "ptlc" | "thor";
  disjointFromEntry: boolean;
  solverOfferId?: string;
  solverMakerPubkey?: string;
  solverRateXmrPerSol?: string;
}

export interface ExitDowngradePrompt {
  reason: string;
  waitOption: string;
  allowSameVenueOption: string;
}

export interface ExitPlanResolution {
  ok: boolean;
  disjoint: boolean;
  assignments: ExitLegAssignment[];
  downgradeRequired?: ExitDowngradePrompt;
  error?: string;
}

/** Converts an ExitRailKind to the compact UI badge rail key (`"ptlc" | "thor"`). */
export function toUiRail(rail: ExitRailKind): "ptlc" | "thor" {
  return rail === "ptlc-solver" ? "ptlc" : "thor";
}

/** Checks whether a verified signed XMR_TO_SOL OTC offer can fill `amountPiconeros`. */
export function offerMatchesXmrLeg(offer: OfferView, amountPiconeros: bigint, nowUnix: number): boolean {
  return rankFills([offer], amountPiconeros, nowUnix).length > 0;
}

/** Picks the best matching offer for a leg, preferring a maker not yet used by earlier legs. */
function pickSolverOffer(
  offers: readonly OfferView[],
  amountPiconeros: bigint,
  usedMakers: Set<string>,
  nowUnix: number,
): OfferView | null {
  const fills = rankFills([...offers], amountPiconeros, nowUnix);
  if (!fills.length) return null;
  // Prefer distinct makers across legs for better venue/counterparty separation, preserving rankFills order within tier.
  const unused = fills.find((f) => !usedMakers.has(f.offer.maker_sol_pubkey));
  return (unused ?? fills[0])?.offer ?? null;
}

/**
 * Resolves exit venues for 1–4 legs according to the selected asymmetric privacy policy:
 * - `auto`: THORChain-in -> `ptlc-solver` out; PTLC-in -> `thorchain-untagged` out.
 *   Never silently downgrades when the disjoint rail lacks liquidity — surfaces explicit choice.
 * - `ptlc`: All legs exit via verified `xmr-ptlc` solvers (SOL destination only).
 * - `mixed`: For 2–4 SOL recipients, assigns alternating disjoint rails across legs
 *   (e.g. Solver A, Untagged THORChain Streaming, Solver B, ...).
 */
export function resolveAsymmetricExitPlan(opts: {
  entryVenue: EntryVenue;
  policy: ExitPolicy;
  targetAsset: AssetSymbol;
  legAmountsXmr: readonly bigint[];
  liveOffers: readonly OfferView[];
  xmrPoolLive: boolean;
  haltXmrChain: number | null;
  /** Must be explicitly opted in by the user after seeing `downgradeRequired`; defaults to false. */
  allowSameVenueFallback?: boolean;
  nowUnix?: number;
}): ExitPlanResolution {
  const nowUnix = opts.nowUnix ?? Math.floor(Date.now() / 1000);
  const thorExitAvailable = opts.xmrPoolLive && opts.haltXmrChain !== 1;
  const count = opts.legAmountsXmr.length;
  if (count < 1 || count > 4) {
    return { ok: false, disjoint: false, assignments: [], error: "Exit plan requires 1–4 recipients." };
  }

  const usedMakers = new Set<string>();
  const makeSolverAssignment = (legIndex: number, offer: OfferView): ExitLegAssignment => {
    usedMakers.add(offer.maker_sol_pubkey);
    return {
      legIndex,
      rail: "ptlc-solver",
      uiRail: "ptlc",
      disjointFromEntry: opts.entryVenue !== "ptlc-solver",
      solverOfferId: offer.offer_id,
      solverMakerPubkey: offer.maker_sol_pubkey,
    };
  };
  const makeThorAssignment = (legIndex: number): ExitLegAssignment => ({
    legIndex,
    rail: "thorchain-untagged",
    uiRail: "thor",
    disjointFromEntry: opts.entryVenue !== "thorchain",
  });

  // Policy 1: PTLC Solvers Only
  if (opts.policy === "ptlc") {
    if (opts.targetAsset !== "SOL") {
      return {
        ok: false,
        disjoint: false,
        assignments: [],
        error: "PTLC solvers settle SOL only. Select SOL as destination or switch exit policy.",
      };
    }
    const assignments: ExitLegAssignment[] = [];
    for (let i = 0; i < count; i++) {
      const offer = pickSolverOffer(opts.liveOffers, opts.legAmountsXmr[i], usedMakers, nowUnix);
      if (!offer) {
        return {
          ok: false,
          disjoint: false,
          assignments: [],
          downgradeRequired: thorExitAvailable
            ? {
                reason: `No live signed PTLC solver covers Recipient ${i + 1}'s XMR leg.`,
                waitOption: "Wait for PTLC Solver",
                allowSameVenueOption: "Explicitly allow untagged THORChain streaming",
              }
            : undefined,
          error: `No live signed PTLC solver covers Recipient ${i + 1}'s XMR leg.`,
        };
      }
      assignments.push(makeSolverAssignment(i, offer));
    }
    return {
      ok: true,
      disjoint: assignments.every((a) => a.disjointFromEntry),
      assignments,
    };
  }

  // Policy 2: Mixed Venues (2-4 SOL recipients split across PTLC solvers + Untagged THORChain Streaming)
  if (opts.policy === "mixed") {
    if (count < 2) {
      return { ok: false, disjoint: false, assignments: [], error: "Mixed Venues requires 2–4 recipients." };
    }
    if (opts.targetAsset !== "SOL") {
      return { ok: false, disjoint: false, assignments: [], error: "Mixed Venues requires SOL destination." };
    }
    const assignments: ExitLegAssignment[] = [];
    for (let i = 0; i < count; i++) {
      const wantPtlc = i % 2 === 0;
      if (wantPtlc) {
        const offer = pickSolverOffer(opts.liveOffers, opts.legAmountsXmr[i], usedMakers, nowUnix);
        if (!offer) {
          return {
            ok: false,
            disjoint: false,
            assignments: [],
            downgradeRequired: thorExitAvailable
              ? {
                  reason: `Mixed Venues requires a live PTLC solver for Recipient ${i + 1}.`,
                  waitOption: "Wait for PTLC Solver",
                  allowSameVenueOption: "Explicitly allow same-venue untagged streaming",
                }
              : undefined,
            error: `Mixed Venues: no live PTLC solver matches Recipient ${i + 1}.`,
          };
        }
        assignments.push(makeSolverAssignment(i, offer));
      } else {
        if (!thorExitAvailable) {
          return {
            ok: false,
            disjoint: false,
            assignments: [],
            error: "Mixed Venues requires THORChain XMR.XMR to be live (HALTXMRCHAIN=0) for streaming legs.",
          };
        }
        assignments.push(makeThorAssignment(i));
      }
    }
    return {
      ok: true,
      disjoint: assignments.some((a) => a.disjointFromEntry),
      assignments,
    };
  }

  // Policy 3: Auto Asymmetric (entry != exit; NEVER silently downgrade on missing liquidity)
  const preferredExit: ExitRailKind = opts.entryVenue === "thorchain" ? "ptlc-solver" : "thorchain-untagged";

  if (preferredExit === "ptlc-solver") {
    if (opts.targetAsset === "SOL") {
      const solverAssignments: ExitLegAssignment[] = [];
      let allMatched = true;
      for (let i = 0; i < count; i++) {
        const offer = pickSolverOffer(opts.liveOffers, opts.legAmountsXmr[i], usedMakers, nowUnix);
        if (!offer) {
          allMatched = false;
          break;
        }
        solverAssignments.push(makeSolverAssignment(i, offer));
      }
      if (allMatched) {
        return { ok: true, disjoint: true, assignments: solverAssignments };
      }
    }
    // Disjoint PTLC rail unavailable: refuse silent downgrade unless user explicitly opted in!
    if (!opts.allowSameVenueFallback) {
      return {
        ok: false,
        disjoint: false,
        assignments: [],
        downgradeRequired: {
          reason:
            opts.targetAsset !== "SOL"
              ? `PTLC solvers only settle SOL; ${opts.targetAsset} requires same-venue untagged THORChain streaming.`
              : "No live signed xmr-ptlc solver covers all exit legs right now.",
          waitOption: "Wait for PTLC Solver",
          allowSameVenueOption: "Explicitly allow same-venue untagged streaming",
        },
        error: "Disjoint PTLC solver liquidity unavailable — choose Wait for PTLC Solver or explicitly allow same-venue untagged streaming.",
      };
    }
    if (!thorExitAvailable) {
      return {
        ok: false,
        disjoint: false,
        assignments: [],
        error: "THORChain XMR.XMR exit is currently unavailable (HALTXMRCHAIN=1).",
      };
    }
    return {
      ok: true,
      disjoint: false,
      assignments: opts.legAmountsXmr.map((_, i) => makeThorAssignment(i)),
    };
  }

  // Entry was PTLC -> preferred exit is untagged THORChain Streaming
  if (thorExitAvailable) {
    return {
      ok: true,
      disjoint: true,
      assignments: opts.legAmountsXmr.map((_, i) => makeThorAssignment(i)),
    };
  }
  if (!opts.allowSameVenueFallback) {
    return {
      ok: false,
      disjoint: false,
      assignments: [],
      downgradeRequired: {
        reason: "THORChain XMR.XMR pool is pending (HALTXMRCHAIN=1) for asymmetric exit.",
        waitOption: "Wait for THORChain XMR.XMR",
        allowSameVenueOption: "Explicitly allow same-venue PTLC solver exit",
      },
      error: "Disjoint THORChain XMR.XMR exit unavailable (HALTXMRCHAIN=1).",
    };
  }
  const fallbackAssignments: ExitLegAssignment[] = [];
  for (let i = 0; i < count; i++) {
    const offer = pickSolverOffer(opts.liveOffers, opts.legAmountsXmr[i], usedMakers, nowUnix);
    if (!offer) {
      return { ok: false, disjoint: false, assignments: [], error: `No live PTLC solver matches Recipient ${i + 1}.` };
    }
    fallbackAssignments.push(makeSolverAssignment(i, offer));
  }
  return { ok: true, disjoint: false, assignments: fallbackAssignments };
}
