// Crash recovery for in-flight OTC swaps (taker = Alice, XMR_TO_SOL).
//
// On vault unlock the app lists journal entries that are still Prepared / Broadcast, reads
// each escrow PDA and the current slot, and picks ONE next action per swap from the escrow
// state and the journaled step. Every action re-checks the chain before it broadcasts and
// journals its step first, so a second crash mid-action resumes from the right place again.
// s_a never reaches JS except inside the finalize_claim bytes (the session is rebuilt from the
// journal inside wasm), and the refund sweep recovers x = s_a + s_b inside the signer worker.

import { base58Encode, base64ToBytes, bytesToBase64 } from "./base58";
import {
  ESCROW_STATE, parseTx, resumeTaker, TakerAbort,
  type EscrowJson, type JournalRecorder, type TakerConfig, type TakerCore, type TakerCoreWasm, type TakerDeps, type TakerResult,
} from "./otc";
import type { LockOutputRecord } from "./xmr-send";

/** A pending `ptlc` entry as `vault.journalPending()` reports it (secrets redacted). */
export interface PendingPtlc {
  kind: "ptlc"; swap_id: string; role: string; pda: string; counterparty_sol: string;
  t1_cancel_start: number; t1_claim_reveal_end: number; t2_slash_start: number; status: string;
  local_sol: string; counterparty_spend_pub: string; p_swap: string; shared_address: string; program_id: string;
  amount_piconeros: string; amount_lamports: string; required_xmr_confs: number; step: string;
  xmr_lock_tx_hash: string; lock_output: LockOutputRecord | null; sweep_tx_hash?: string; has_counterparty_view: boolean; has_revealed_secret: boolean;
}

export type ResumeAction =
  | "continue_or_abort" // escrow Open and verified, XMR not sent, before t1c
  | "abort"             // nothing of ours at risk and the swap cannot usefully continue
  | "cosign"            // XMR locked, escrow Open before t1c: wait for the maker's co-signed lock_claim
  | "finalize"          // ClaimLocked for us, slot < t1r - guard
  | "slash"             // any non-terminal state at slot >= t2: slash_grief, then close_escrow
  | "sweep"             // Refunded: read s_b, sweep the XMR lock to the vault, then close_escrow
  | "close"             // Slashed (or Refunded with nothing to sweep): close_escrow for the rent
  | "settle"            // Claimed / escrow closed: just close the journal entry
  | "wait"              // the counterparty must act (or the reveal guard passed): countdown
  | "error";            // the chain disagrees with the journal: no automatic action

export interface ResumePlan {
  swapId: string;
  escrowState: string;
  slot: bigint;
  action: ResumeAction;
  label: string;
  note: string;
  /** Slots until slash_grief becomes available (t2 - slot) when waiting. */
  slotsToT2?: bigint;
  /** Final journal status for `settle` / `abort`. */
  settleStatus?: "Settled" | "Failed";
}

/** Wasm helpers the resume driver needs on top of the live taker's. */
export interface ResumeWasm extends TakerCoreWasm {
  /** `PtlcSession.fromJournal(vault, swapId).finalizeClaimTx(...)` (session rebuilt inside wasm). */
  finalizeClaimTx(swapId: string, programId: string, alice: string, escrow: string, recentBlockhash: string): string;
  slashGriefTx(programId: string, alice: string, escrow: string, recentBlockhash: string): string;
  closeEscrowTx(programId: string, closer: string, escrow: string, recentBlockhash: string): string;
}

export interface SweepRequest {
  swapId: string;
  /** s_b as read from the escrow (hex), or "" when only the journal still has it. */
  sB: string;
  lockTxHash: string;
  lockOutput: LockOutputRecord;
  /** Runs after signing, BEFORE the XMR broadcast. */
  onSigned(txHash: string): void;
}

export interface ResumeDeps extends TakerCore {
  wasm: ResumeWasm;
  /** Current pending entries (`JSON.parse(vault.journalPending())`). */
  pending(): PendingPtlc[] | unknown[];
  /** `vault.journalUpdate(swapId, patch)` + persist the sealed blob; synchronous, before each broadcast. */
  journalUpdate(swapId: string, patch: Record<string, unknown>): void;
  /** `refundSweep` (xmr-send.ts) wired to the signer worker, the user's monerod and the current journal blob. */
  refundSweep(req: SweepRequest): Promise<{ tx_hash: string; alreadySpentOnChain?: boolean }>;
  /** Needed only for `continue_or_abort` → continue. */
  lockXmr?: TakerDeps["lockXmr"];
}

export interface ResumeOutcome { swapId: string; action: ResumeAction; note: string; result?: TakerResult; sigs: string[]; xmrSweepTx?: string }

const STATE_NAMES = ["Open", "ClaimLocked", "CancelLocked", "Claimed", "Refunded", "Slashed"];
// "sweep_signed" is NOT final: the broadcast may not have happened. Re-sweeping is safe:
// same key image, so if a prior broadcast already landed on-chain, the duplicate is rejected as
// a double spend, `refundSweep` confirms `is_key_image_spent` == 1, and resume proceeds to close.
const SWEPT_STEPS = new Set(["sweep_sent", "sweep_recovered", "close_sent", "closed"]);

/** Pending Alice-side ptlc entries from the journal's pending list. */
export function resumableSwaps(pending: unknown[]): PendingPtlc[] {
  return pending.filter((p): p is PendingPtlc => {
    const e = p as Partial<PendingPtlc>;
    return e.kind === "ptlc" && e.role === "alice" && (e.status === "Prepared" || e.status === "Broadcast");
  });
}

const xmrLocked = (e: PendingPtlc) => e.xmr_lock_tx_hash !== "";

/** Pure decision: next action for one swap from the journal entry, the escrow (null = account gone) and the slot. */
export function planResume(e: PendingPtlc, escrow: EscrowJson | null, slot: bigint, revealGuardSlots: number): ResumePlan {
  const t1c = BigInt(e.t1_cancel_start), t1r = BigInt(e.t1_claim_reveal_end), t2 = BigInt(e.t2_slash_start);
  const base = { swapId: e.swap_id, slot, escrowState: escrow ? STATE_NAMES[escrow.state] ?? "Unknown" : "closed" };
  const plan = (action: ResumeAction, label: string, note: string, extra: Partial<ResumePlan> = {}): ResumePlan => ({ ...base, action, label, note, ...extra });
  const swept = SWEPT_STEPS.has(e.step);
  const waitT2 = (why: string) => plan("wait", "Waiting", `${why}; slash_grief opens at slot ${t2} (${t2 - slot} slots)`, { slotsToT2: t2 - slot });

  if (!escrow) {
    if (xmrLocked(e) && e.has_revealed_secret && !swept) {
      return plan("sweep", "Sweep XMR back", "escrow already closed, s_b is journaled: sweep the XMR lock to your vault");
    }
    if (!xmrLocked(e) && (e.step === "taken" || e.step === "" || e.t1_cancel_start === 0)) {
      return plan("settle", "Close entry", "the maker never funded an escrow and no XMR left your vault", { settleStatus: "Failed" });
    }
    return plan("settle", "Mark settled", "the escrow account is closed (claimed and closed by the maker, or already closed by you)", { settleStatus: "Settled" });
  }
  if (escrow.swap_id !== e.swap_id || escrow.alice !== e.local_sol || escrow.bob !== e.counterparty_sol
    || (e.t1_cancel_start !== 0 && escrow.t1_cancel_start !== String(e.t1_cancel_start))) {
    return plan("error", "Mismatch", "the on-chain escrow does not match the journaled swap; not acting automatically");
  }
  switch (escrow.state) {
    case ESCROW_STATE.Claimed:
      return plan("settle", "Mark settled", "finalize_claim landed: the SOL is yours", { settleStatus: "Settled" });
    case ESCROW_STATE.Slashed:
      return plan("close", "Close escrow", "slashed: close_escrow recovers the rent");
    case ESCROW_STATE.Refunded:
      return xmrLocked(e) && !swept
        ? plan("sweep", "Sweep XMR back", "the maker refunded (s_b revealed): sweep the XMR lock to your vault, then close the escrow")
        : plan("close", "Close escrow", "refunded with nothing left to sweep: close_escrow recovers the rent");
  }
  if (slot >= t2) return plan("slash", "Slash + close", `slot ${slot} >= t2 ${t2}: slash_grief pays you the escrowed SOL, then close_escrow`);
  if (escrow.state === ESCROW_STATE.ClaimLocked) {
    return slot < t1r - BigInt(revealGuardSlots)
      ? plan("finalize", "Finalize claim", `ClaimLocked for you: finalize_claim before slot ${t1r - BigInt(revealGuardSlots)}`)
      : waitT2("past the reveal guard: s_a is NOT revealed; the maker may expire + refund (reveals s_b)");
  }
  if (escrow.state === ESCROW_STATE.CancelLocked) return waitT2("the maker is cancelling: execute_refund will reveal s_b");
  // Open
  if (slot >= t1c) {
    return xmrLocked(e)
      ? waitT2("past t1_cancel_start without a co-signed lock_claim: the maker should refund (reveals s_b)")
      : plan("abort", "Close entry", "past t1_cancel_start and no XMR sent: nothing at risk; the maker refunds himself", { settleStatus: "Failed" });
  }
  if (xmrLocked(e)) return plan("cosign", "Continue", "XMR locked: waiting for the maker's co-signed lock_claim");
  if (e.step === "escrow_verified" && e.has_counterparty_view && e.shared_address) {
    return plan("continue_or_abort", "Continue or abort", "escrow verified, no XMR sent yet: continue (lock XMR now) or abort (nothing at risk)");
  }
  return plan("abort", "Close entry", "interrupted before the escrow was verified: nothing at risk", { settleStatus: "Failed" });
}

/** Reads the escrow + slot and plans. Owner must be the program; an undecodable account is an error plan. */
export async function inspectSwap(deps: Pick<ResumeDeps, "solana" | "wasm">, e: PendingPtlc, revealGuardSlots: number): Promise<{ plan: ResumePlan; escrow: EscrowJson | null }> {
  const [acct, slotN] = await Promise.all([deps.solana.getAccountInfo(e.pda, "confirmed"), deps.solana.getSlot()]);
  const slot = BigInt(slotN);
  let escrow: EscrowJson | null = null;
  if (acct && acct.lamports > 0) {
    if (acct.owner !== e.program_id) {
      return { escrow: null, plan: { swapId: e.swap_id, slot, escrowState: "foreign", action: "error", label: "Mismatch", note: "escrow address is not owned by the xmr-ptlc program" } };
    }
    try { escrow = JSON.parse(deps.wasm.decodeEscrow(acct.dataBase64)); } catch (err) {
      return { escrow: null, plan: { swapId: e.swap_id, slot, escrowState: "undecodable", action: "error", label: "Mismatch", note: `escrow does not decode: ${(err as Error).message}` } };
    }
  }
  return { plan: planResume(e, escrow, slot, revealGuardSlots), escrow };
}

/** Executes one planned action. `choice` answers `continue_or_abort`. */
export async function executeResume(
  deps: ResumeDeps, cfg: TakerConfig, e: PendingPtlc, plan: ResumePlan, choice?: "continue" | "abort",
): Promise<ResumeOutcome> {
  const c: TakerConfig = { ...cfg, programId: e.program_id || cfg.programId };
  const me = deps.signer.address;
  if (me !== e.local_sol) throw new TakerAbort("take", "wrong_wallet", `connect ${e.local_sol} (the swap's Alice) to resume it`);
  const id = e.swap_id;
  const out: ResumeOutcome = { swapId: id, action: plan.action, note: plan.note, sigs: [] };
  const rec: JournalRecorder = (status, step, extra = {}) => deps.journalUpdate(id, { status, step, ...extra });
  const swap = {
    swapId: id, maker: e.counterparty_sol, escrow: e.pda,
    t1c: BigInt(e.t1_cancel_start), t1r: BigInt(e.t1_claim_reveal_end), t2: BigInt(e.t2_slash_start),
    requiredConfs: e.required_xmr_confs, xmrPiconeros: BigInt(e.amount_piconeros), solLamports: BigInt(e.amount_lamports),
    xmrTxHash: e.xmr_lock_tx_hash, sharedAddress: e.shared_address,
    finalizeClaimTx: (pid: string, alice: string, escrow: string, bh: string) => deps.wasm.finalizeClaimTx(id, pid, alice, escrow, bh),
    record: rec,
  };

  switch (plan.action) {
    case "settle":
    case "abort":
      rec(plan.settleStatus ?? "Failed", plan.settleStatus === "Settled" ? "settled" : "aborted");
      return out;
    case "continue_or_abort":
      if (choice === "abort") { rec("Failed", "aborted"); return { ...out, note: "aborted: nothing was sent from your vault" }; }
      if (choice !== "continue") return { ...out, note: "choose continue or abort" };
      out.result = await resumeTaker(deps, c, swap, "lock");
      return out;
    case "cosign":
      out.result = await resumeTaker(deps, c, swap, "cosign");
      return out;
    case "finalize":
      out.result = await resumeTaker(deps, c, swap, "finalize");
      return out;
    case "slash": {
      const slot = BigInt(await deps.solana.getSlot());
      if (slot < swap.t2) throw new TakerAbort("finalize", "too_early", `slash_grief needs slot >= ${swap.t2} (now ${slot})`, true);
      rec("Broadcast", "slash_sent");
      out.sigs.push(await sendSingle(deps, c, (bh) => deps.wasm.slashGriefTx(c.programId, me, e.pda, bh), "slash_grief"));
      await expectState(deps, c, e.pda, ESCROW_STATE.Slashed, "slash_grief");
      rec("Broadcast", "slashed");
      out.sigs.push(await closeEscrow(deps, c, e, rec));
      return out;
    }
    case "close":
      out.sigs.push(await closeEscrow(deps, c, e, rec));
      return out;
    case "sweep": {
      if (!e.lock_output) throw new TakerAbort("lock_xmr", "no_lock_output", "the XMR lock output was not journaled; sweep it with a wallet restored from the swap keys", true);
      let sB = "";
      const acct = await deps.solana.getAccountInfo(e.pda, "finalized");
      if (acct && acct.lamports > 0) {
        const esc: EscrowJson = JSON.parse(deps.wasm.decodeEscrow(acct.dataBase64));
        if (esc.state !== ESCROW_STATE.Refunded) throw new TakerAbort("lock_xmr", "not_refunded", `escrow is ${esc.state_name} at FINALIZED, not Refunded`, true);
        sB = esc.revealed_secret;
        // Journal s_b BEFORE close_escrow can wipe it (wasm checks s_b·G == S_b first).
        rec("Broadcast", "refund_secret_read", { revealed_secret: sB });
      } else if (!e.has_revealed_secret) {
        throw new TakerAbort("lock_xmr", "no_secret", "escrow closed and s_b was never journaled", true);
      }
      const priorSweepHash = e.sweep_tx_hash;
      const swept = await deps.refundSweep({
        swapId: id, sB, lockTxHash: e.xmr_lock_tx_hash, lockOutput: e.lock_output,
        onSigned: (h) => rec("Broadcast", "sweep_signed", { sweep_tx_hash: h }),
      });
      if (swept.alreadySpentOnChain) {
        out.xmrSweepTx = priorSweepHash || swept.tx_hash;
        out.note = "XMR sweep key image already spent on-chain; closing escrow";
        rec("Broadcast", "sweep_recovered", priorSweepHash ? { sweep_tx_hash: priorSweepHash } : {});
      } else {
        out.xmrSweepTx = swept.tx_hash;
        rec("Broadcast", "sweep_sent");
      }
      if (acct && acct.lamports > 0) out.sigs.push(await closeEscrow(deps, c, e, rec));
      else rec("Settled", "settled");
      return out;
    }
    case "wait":
    case "error":
      return out;
  }
}

/**
 * Plans and executes until the swap leaves the pending list, needs the counterparty (`wait`),
 * needs a user choice, or the chain disagrees (`error`). Returns every outcome.
 */
export async function driveResume(
  deps: ResumeDeps, cfg: TakerConfig, swapId: string, choose?: (p: ResumePlan) => "continue" | "abort" | undefined,
): Promise<ResumeOutcome[]> {
  const outcomes: ResumeOutcome[] = [];
  for (let i = 0; i < 4; i++) {
    const e = resumableSwaps(deps.pending() as unknown[]).find((p) => p.swap_id === swapId);
    if (!e) break;
    const { plan } = await inspectSwap(deps, e, cfg.revealGuardSlots);
    if (plan.action === "wait" || plan.action === "error") { outcomes.push({ swapId, action: plan.action, note: plan.note, sigs: [] }); break; }
    const choice = plan.action === "continue_or_abort" ? choose?.(plan) : undefined;
    if (plan.action === "continue_or_abort" && !choice) { outcomes.push({ swapId, action: plan.action, note: plan.note, sigs: [] }); break; }
    outcomes.push(await executeResume(deps, cfg, e, plan, choice));
  }
  return outcomes;
}

// ---------------------------------------------------------------- single-signer escrow ops

async function closeEscrow(deps: ResumeDeps, cfg: TakerConfig, e: PendingPtlc, rec: JournalRecorder): Promise<string> {
  rec("Broadcast", "close_sent");
  const sig = await sendSingle(deps, cfg, (bh) => deps.wasm.closeEscrowTx(cfg.programId, deps.signer.address, e.pda, bh), "close_escrow");
  rec("Settled", "closed");
  return sig;
}

/** Builds (wasm), wallet-signs, checks the wallet returned the same message with a valid signature, sends, waits confirmed. */
async function sendSingle(deps: ResumeDeps, cfg: TakerConfig, build: (bh: string) => string, what: string): Promise<string> {
  const bh = await deps.solana.latestBlockhash();
  const unsigned = base64ToBytes(build(bh));
  const signed = await deps.signTransaction(unsigned);
  const pu = parseTx(unsigned), ps = parseTx(signed);
  if (ps.signatures.length !== 1 || pu.message.length !== ps.message.length || pu.message.some((b, i) => b !== ps.message[i])) {
    throw new TakerAbort("finalize", "wallet_tx", `wallet modified the ${what} transaction`, true);
  }
  if (!(await deps.verify(deps.signer.address, ps.message, base58Encode(ps.signatures[0])))) {
    throw new TakerAbort("finalize", "wallet_tx", `wallet's ${what} signature does not verify`, true);
  }
  const sig = await deps.solana.sendTransaction(bytesToBase64(signed));
  for (let i = 0; i < cfg.maxStatusPolls; i++) {
    const s = await deps.solana.signatureStatus(sig);
    if (s?.err) throw new TakerAbort("finalize", "tx_failed", `${what} failed on chain: ${JSON.stringify(s.err)}`, true);
    if (s && (s.confirmationStatus === "confirmed" || s.confirmationStatus === "finalized")) return sig;
    await deps.sleep(cfg.pollMs);
  }
  throw new TakerAbort("finalize", "timeout", `${what} not confirmed in time`, true);
}

async function expectState(deps: ResumeDeps, cfg: TakerConfig, pda: string, state: number, what: string): Promise<void> {
  const acct = await deps.solana.getAccountInfo(pda, "confirmed");
  const esc: EscrowJson | null = acct && acct.owner === cfg.programId ? JSON.parse(deps.wasm.decodeEscrow(acct.dataBase64)) : null;
  if (!esc || esc.state !== state) throw new TakerAbort("finalize", "state", `escrow is ${esc?.state_name ?? "missing"} after ${what}`, true);
}
