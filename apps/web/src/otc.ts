// Live P2P OTC rail: typed client for apps/otc-board, offer selection, and the guided
// TAKER state machine for XMR_TO_SOL offers (maker = Bob funds the SOL escrow, taker =
// Alice sells XMR from the embedded vault).
//
// The board is untrusted. Every counterparty message is re-verified against the maker's
// key, room terms are re-derived from the maker's signed offer, the escrow is checked on
// chain before any XMR moves, and s_a is revealed (finalize_claim) only after our
// lock_claim is FINALIZED and outside the reveal guard. Every external dependency is
// injected so the whole flow runs under unit tests with fakes.

import { base58Decode, base58Encode, base64ToBytes, bytesToBase64 } from "./base58";

// ---------------------------------------------------------------- wire encodings (apps/otc-board/src/wire.rs)

export const DOMAIN = {
  offer: "xmr-sol-ptlc/otc/offer/v1",
  cancel: "xmr-sol-ptlc/otc/cancel/v1",
  take: "xmr-sol-ptlc/otc/take/v1",
  msg: "xmr-sol-ptlc/otc/msg/v1",
  read: "xmr-sol-ptlc/otc/read/v1",
} as const;

export const ROUND = { announce: 1, handshake: 2, coordination: 3 } as const;
export const KIND = {
  announce: "announce", handshake: "handshake", escrowInit: "escrow_init", xmrLock: "xmr_lock",
  lockClaimPartial: "lock_claim_partial", finalizeNotice: "finalize_notice", closeNotice: "close_notice",
} as const;

export const LAMPORTS_PER_SOL = 1_000_000_000n;
/** Escrow program minimums (programs/xmr-ptlc: CLAIM_WINDOW_MIN / SLASH_GAP_MIN). */
export const CLAIM_WINDOW_MIN = 1_500n;
export const SLASH_GAP_MIN = 18_000n;
const U64_MAX = (1n << 64n) - 1n;

export type Side = "XMR_TO_SOL" | "SOL_TO_XMR";

export interface Offer {
  offer_id: string;
  maker_sol_pubkey: string;
  side: Side;
  min_sol_lamports: number;
  max_sol_lamports: number;
  rate_piconeros_per_sol: number;
  required_xmr_confs: number;
  t1_window_slots: number;
  t2_window_slots: number;
  expires_at_unix: number;
  signature: string;
}
export interface OfferView extends Offer { created_at_unix: number }

export interface TakeRequest { swap_id: string; offer_id: string; taker_sol_pubkey: string; sol_lamports: number; timestamp: number; signature: string }
export interface CancelRequest { timestamp: number; signature: string }

export interface RoomView {
  swap_id: string; offer_id: string; side: Side;
  maker_sol_pubkey: string; taker_sol_pubkey: string; alice_sol_pubkey: string; bob_sol_pubkey: string;
  sol_lamports: number; xmr_piconeros: number; required_xmr_confs: number;
  t1_window_slots: number; t2_window_slots: number;
  created_at_unix: number; expires_at_unix: number; status: string;
  escrow_pda: string | null; t2_slash_start: number | null;
}

export interface PostMessage { sender_sol_pubkey: string; round: number; kind: string; body: string; timestamp: number; signature: string }
export interface MessageView extends PostMessage { seq: number; swap_id: string; received_at_unix: number }
export interface MessagesResponse { messages: MessageView[]; next_since: number }
export interface ReadAuth { pubkey: string; timestamp: number; signature: string }
export interface Health { ok: boolean; program_id: string; schema_version: number; now_unix: number }

const te = new TextEncoder();

export function hexToBytes(h: string, len?: number): Uint8Array {
  if (!/^([0-9a-fA-F]{2})*$/.test(h)) throw new Error("invalid hex");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  if (len !== undefined && out.length !== len) throw new Error(`expected ${len} bytes of hex`);
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function toBig(v: bigint | number, what: string): bigint {
  if (typeof v === "number" && !Number.isSafeInteger(v)) throw new Error(`${what}: not a safe integer`);
  return BigInt(v);
}

export function u64le(v: bigint | number, what = "u64"): Uint8Array {
  const b = toBig(v, what);
  if (b < 0n || b > U64_MAX) throw new Error(`${what}: out of u64 range`);
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, b, true);
  return out;
}

export function u32le(v: number, what = "u32"): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff_ffff) throw new Error(`${what}: out of u32 range`);
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, v, true);
  return out;
}

export function pubkeyBytes(b58: string): Uint8Array {
  const b = base58Decode(b58);
  if (b.length !== 32) throw new Error("expected a 32-byte base58 Solana public key");
  return b;
}

const sideByte = (s: Side) => (s === "XMR_TO_SOL" ? 0 : s === "SOL_TO_XMR" ? 1 : (() => { throw new Error("bad side"); })());

/** `OFFER_DOMAIN || offer_id(16) || maker(32) || side(u8) || min || max || rate || confs(u32) || t1 || t2 || expires` (126 bytes). */
export function offerSigningBytes(o: Omit<Offer, "signature">): Uint8Array {
  return concat(
    te.encode(DOMAIN.offer), hexToBytes(o.offer_id, 16), pubkeyBytes(o.maker_sol_pubkey), Uint8Array.of(sideByte(o.side)),
    u64le(o.min_sol_lamports), u64le(o.max_sol_lamports), u64le(o.rate_piconeros_per_sol), u32le(o.required_xmr_confs),
    u64le(o.t1_window_slots), u64le(o.t2_window_slots), u64le(o.expires_at_unix),
  );
}

/** `CANCEL_DOMAIN || offer_id(16) || timestamp(u64)`. */
export function cancelSigningBytes(offerIdHex: string, timestamp: number): Uint8Array {
  return concat(te.encode(DOMAIN.cancel), hexToBytes(offerIdHex, 16), u64le(timestamp));
}

/** `TAKE_DOMAIN || swap_id(32) || offer_id(16) || taker(32) || sol_lamports(u64) || timestamp(u64)`. */
export function takeSigningBytes(swapIdHex: string, offerIdHex: string, taker: string, solLamports: bigint | number, timestamp: number): Uint8Array {
  return concat(te.encode(DOMAIN.take), hexToBytes(swapIdHex, 32), hexToBytes(offerIdHex, 16), pubkeyBytes(taker), u64le(solLamports), u64le(timestamp));
}

export async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
}

/** `MSG_DOMAIN || swap_id(32) || sender(32) || round(u8) || len(kind)(u8) || kind || timestamp(u64) || sha256(body)`. */
export async function msgSigningBytes(swapIdHex: string, sender: string, round: number, kind: string, body: string, timestamp: number): Promise<Uint8Array> {
  const k = te.encode(kind);
  if (k.length > 255 || round < 0 || round > 255) throw new Error("bad round / kind");
  return concat(te.encode(DOMAIN.msg), hexToBytes(swapIdHex, 32), pubkeyBytes(sender), Uint8Array.of(round, k.length), k, u64le(timestamp), await sha256(te.encode(body)));
}

/** `READ_DOMAIN || swap_id(32) || reader(32) || timestamp(u64)`. */
export function readSigningBytes(swapIdHex: string, reader: string, timestamp: number): Uint8Array {
  return concat(te.encode(DOMAIN.read), hexToBytes(swapIdHex, 32), pubkeyBytes(reader), u64le(timestamp));
}

/** XMR for `solLamports` at `rate` piconeros/SOL (floor), exactly like `wire::xmr_for`. */
export function xmrFor(rate: bigint, solLamports: bigint): bigint {
  return (rate * solLamports) / LAMPORTS_PER_SOL;
}

// ---------------------------------------------------------------- signing (Wallet Standard signMessage behind an interface)

export interface MsgSigner {
  /** Base58 Solana address. */
  address: string;
  /** Raw Ed25519 signature (64 bytes) over exactly `message`. */
  signMessage(message: Uint8Array): Promise<Uint8Array>;
}

/** Strict Ed25519 verification (wasm `ed25519Verify` in the app, WebCrypto in tests). */
export type VerifyFn = (pubkeyB58: string, message: Uint8Array, signatureB58: string) => boolean | Promise<boolean>;

export async function signTake(s: MsgSigner, swapIdHex: string, offerIdHex: string, solLamports: bigint, timestamp: number): Promise<TakeRequest> {
  const sig = await s.signMessage(takeSigningBytes(swapIdHex, offerIdHex, s.address, solLamports, timestamp));
  return { swap_id: swapIdHex, offer_id: offerIdHex, taker_sol_pubkey: s.address, sol_lamports: safeNum(solLamports, "sol_lamports"), timestamp, signature: base58Encode(sig) };
}

export async function signPost(s: MsgSigner, swapIdHex: string, round: number, kind: string, body: string, timestamp: number): Promise<PostMessage> {
  const sig = await s.signMessage(await msgSigningBytes(swapIdHex, s.address, round, kind, body, timestamp));
  return { sender_sol_pubkey: s.address, round, kind, body, timestamp, signature: base58Encode(sig) };
}

export async function signRead(s: MsgSigner, swapIdHex: string, timestamp: number): Promise<ReadAuth> {
  return { pubkey: s.address, timestamp, signature: base58Encode(await s.signMessage(readSigningBytes(swapIdHex, s.address, timestamp))) };
}

export async function signCancel(s: MsgSigner, offerIdHex: string, timestamp: number): Promise<CancelRequest> {
  return { timestamp, signature: base58Encode(await s.signMessage(cancelSigningBytes(offerIdHex, timestamp))) };
}

export async function signOffer(s: MsgSigner, terms: Omit<Offer, "signature" | "maker_sol_pubkey">): Promise<Offer> {
  const unsigned = { ...terms, maker_sol_pubkey: s.address };
  return { ...unsigned, signature: base58Encode(await s.signMessage(offerSigningBytes(unsigned))) };
}

export async function verifyOffer(o: Offer, verify: VerifyFn): Promise<boolean> {
  try { return await verify(o.maker_sol_pubkey, offerSigningBytes(o), o.signature); } catch { return false; }
}

function safeNum(v: bigint, what: string): number {
  if (v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`${what} exceeds this client's safe integer range`);
  return Number(v);
}

// ---------------------------------------------------------------- board client

export class BoardError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) { super(`${code}: ${message}`); }
}

export const HDR = { pubkey: "x-otc-pubkey", timestamp: "x-otc-timestamp", signature: "x-otc-signature" } as const;

/** Typed client for `/api/otc/*`. */
export class OtcBoard {
  readonly base: string;
  private readonly f: typeof fetch;
  constructor(base: string, fetchImpl?: typeof fetch) {
    this.base = base.replace(/\/+$/, "");
    const fi = fetchImpl ?? globalThis.fetch;
    this.f = ((i: RequestInfo | URL, init?: RequestInit) => fi(i, init)) as typeof fetch;
  }

  private async req<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    const r = await this.f(`${this.base}/api/otc${path}`, {
      method,
      headers: { accept: "application/json", ...(body !== undefined ? { "content-type": "application/json" } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await r.text();
    let j: any;
    try { j = JSON.parse(text); } catch { throw new BoardError(r.status, "http", text.slice(0, 200)); }
    if (!r.ok) throw new BoardError(r.status, j?.error ?? "http", j?.message ?? text.slice(0, 200));
    return j as T;
  }

  health() { return this.req<Health>("GET", "/health"); }
  async listOffers(side?: Side): Promise<OfferView[]> {
    return (await this.req<{ offers: OfferView[] }>("GET", `/offers${side ? `?side=${side}` : ""}`)).offers;
  }
  getOffer(id: string) { return this.req<OfferView>("GET", `/offers/${encodeURIComponent(id)}`); }
  postOffer(o: Offer) { return this.req<OfferView>("POST", "/offers", o); }
  cancelOffer(id: string, c: CancelRequest) { return this.req<{ deleted: boolean }>("DELETE", `/offers/${encodeURIComponent(id)}`, c); }
  take(t: TakeRequest) { return this.req<RoomView>("POST", "/swaps", t); }
  getSwap(id: string) { return this.req<RoomView>("GET", `/swaps/${encodeURIComponent(id)}`); }
  async listSwaps(party: string): Promise<RoomView[]> {
    return (await this.req<{ swaps: RoomView[] }>("GET", `/swaps?party=${encodeURIComponent(party)}`)).swaps;
  }
  postMessage(swapId: string, m: PostMessage) { return this.req<MessageView>("POST", `/swaps/${encodeURIComponent(swapId)}/messages`, m); }
  messages(swapId: string, auth: ReadAuth, since = 0, waitMs = 0) {
    return this.req<MessagesResponse>("GET", `/swaps/${encodeURIComponent(swapId)}/messages?since=${since}&wait_ms=${waitMs}`, undefined, {
      [HDR.pubkey]: auth.pubkey, [HDR.timestamp]: String(auth.timestamp), [HDR.signature]: auth.signature,
    });
  }
}

export type BoardApi = Pick<OtcBoard, "health" | "listOffers" | "getOffer" | "take" | "getSwap" | "postMessage" | "messages">;

// ---------------------------------------------------------------- offer selection + route decision

export interface Fill { offer: OfferView; solLamports: bigint; xmrPiconeros: bigint }

/** XMR_TO_SOL fill selling at most `xmrPiconeros`: SOL = floor(xmr·1e9 / rate), within [min, max]. */
export function fillFor(o: OfferView, xmrPiconeros: bigint, nowUnix: number): Fill | null {
  if (o.side !== "XMR_TO_SOL" || o.expires_at_unix <= nowUnix) return null;
  const rate = BigInt(o.rate_piconeros_per_sol);
  if (rate <= 0n || xmrPiconeros <= 0n) return null;
  const sol = (xmrPiconeros * LAMPORTS_PER_SOL) / rate;
  if (sol < BigInt(o.min_sol_lamports) || sol > BigInt(o.max_sol_lamports)) return null;
  const xmr = xmrFor(rate, sol);
  if (xmr <= 0n || xmr > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return { offer: o, solLamports: sol, xmrPiconeros: xmr };
}

/** Fillable offers, best net SOL first (ties: fewer confs, then older offer). */
export function rankFills(offers: OfferView[], xmrPiconeros: bigint, nowUnix: number): Fill[] {
  return offers
    .map((o) => fillFor(o, xmrPiconeros, nowUnix))
    .filter((f): f is Fill => f !== null)
    .sort((a, b) => (a.solLamports !== b.solLamports ? (b.solLamports > a.solLamports ? 1 : -1)
      : a.offer.required_xmr_confs - b.offer.required_xmr_confs || a.offer.created_at_unix - b.offer.created_at_unix));
}

/** Only offers whose maker signature verifies (the board is untrusted). */
export async function verifiedOffers(offers: OfferView[], verify: VerifyFn): Promise<OfferView[]> {
  const ok = await Promise.all(offers.map((o) => verifyOffer(o, verify)));
  return offers.filter((_, i) => ok[i]);
}

export type PoolStatus = "LIVE" | "PAUSED" | "PENDING_LAUNCH" | "UNREACHABLE";

/** OTC wins when THORChain XMR.XMR is not LIVE / not routable, or quotes less SOL out. */
export function preferOtc(pool: PoolStatus, thorVenue: string | null, thorOutLamports: bigint | null, best: Fill | null): boolean {
  if (!best) return false;
  if (pool !== "LIVE" || thorVenue !== "thorchain" || thorOutLamports === null) return true;
  return best.solLamports > thorOutLamports;
}

// ---------------------------------------------------------------- Solana wire helpers

export function decodeCompactU16(b: Uint8Array, at: number): [number, number] {
  let v = 0;
  for (let i = 0; i < 3; i++) {
    const x = b[at + i];
    if (x === undefined) throw new Error("truncated compact-u16");
    v |= (x & 0x7f) << (7 * i);
    if ((x & 0x80) === 0) return [v, i + 1];
  }
  throw new Error("bad compact-u16");
}

export interface ParsedTx { signatures: Uint8Array[]; message: Uint8Array }

export function parseTx(raw: Uint8Array): ParsedTx {
  const [n, len] = decodeCompactU16(raw, 0);
  const msgAt = len + 64 * n;
  if (n === 0 || raw.length <= msgAt) throw new Error("transaction is truncated");
  const signatures = Array.from({ length: n }, (_, i) => raw.slice(len + 64 * i, len + 64 * (i + 1)));
  return { signatures, message: raw.slice(msgAt) };
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------------------------------------------------------------- taker (Alice) state machine

export const TAKER_STEPS = [
  { id: "take", label: "Take offer" },
  { id: "handshake", label: "PoK handshake (R1/R2)" },
  { id: "escrow", label: "Verify maker escrow on Solana" },
  { id: "lock_xmr", label: "Lock XMR to the shared address" },
  { id: "cosign", label: "Maker co-signs lock_claim" },
  { id: "claim_lock", label: "Submit lock_claim (wait finalized)" },
  { id: "finalize", label: "finalize_claim: receive SOL" },
] as const;
export type TakerStepId = (typeof TAKER_STEPS)[number]["id"];
export type StepState = "active" | "done" | "error";

export class TakerAbort extends Error {
  constructor(readonly step: TakerStepId, readonly reason: string, message: string, readonly xmrAtRisk = false) {
    super(message);
    this.name = "TakerAbort";
  }
}

/** The subset of the wasm `PtlcSession` the taker uses. */
export interface PtlcSessionLike {
  announce(): string;
  handshakeMessage(counterpartyAnnounceJson: string): string;
  verify(counterpartyAnnounceJson: string, counterpartyMsgJson: string, network: string): string;
  /** Full journal entry (shares + verified counterparty added inside wasm) from public progress JSON. */
  journalEntryProgress(progressJson: string, status: string): string;
  finalizeClaimTx(programId: string, alice: string, escrow: string, recentBlockhash: string): string;
}

/** The wasm helpers both the live taker and the resume driver use. */
export interface TakerCoreWasm {
  decodeEscrow(dataBase64: string): string;
  verifyLockClaimPartial(txBase64: string, programId: string, alice: string, bob: string, escrow: string): string;
  verifyLockClaimSigned(txBase64: string, programId: string, alice: string, bob: string, escrow: string): string;
}

export interface TakerWasm extends TakerCoreWasm {
  newSession(role: "alice", swapIdHex: string, alice: string, bob: string): PtlcSessionLike;
  escrowPda(programId: string, swapIdHex: string, bob: string): string;
}

export interface TakerSolana {
  getAccountInfo(address: string, commitment: "confirmed" | "finalized"): Promise<{ owner: string; lamports: number; dataBase64: string } | null>;
  getSlot(): Promise<number>;
  latestBlockhash(): Promise<string>;
  sendTransaction(txBase64: string): Promise<string>;
  signatureStatus(sig: string): Promise<{ confirmationStatus: string | null; err: unknown } | null>;
}

export interface XmrLockIntent { swapId: string; network: "mainnet" | "stagenet"; destination: string; amount: string }

/** Public data of the XMR lock output (journal `lock_output`; what a refund sweep spends). */
export interface LockOutputJson { tx_pubkey: string; index_in_tx: string | number; one_time_key: string; amount_xor: string; commitment: string; view_tag?: number | null }

/** What the signer produced for the lock, handed over BEFORE the broadcast so it can be journaled. */
export interface XmrLockSigned { tx_hash: string; payment_output?: LockOutputJson }

export interface TakerProgress {
  swap_id: string; offer_id: string; maker: string; step: TakerStepId | "done" | "aborted";
  sol_lamports: string; xmr_piconeros: string; network: string; program_id: string;
  escrow_pda?: string; shared_address?: string; t1_cancel_start?: string; t1_claim_reveal_end?: string; t2_slash_start?: string;
  xmr_tx_hash?: string; lock_claim_sig?: string; finalize_sig?: string; note?: string; updated_at: number;
}

export interface TakerConfig {
  programId: string;
  network: "mainnet" | "stagenet";
  /** Long-poll wait per board read (ms, board caps at 25 000). */
  waitMs: number;
  /** Delay between RPC polls (ms). */
  pollMs: number;
  /** Max board polls while waiting for any single counterparty message. */
  maxPolls: number;
  /** Max RPC polls while waiting for a signature status. */
  maxStatusPolls: number;
  /** Refuse finalize_claim when slot >= t1_claim_reveal_end - revealGuardSlots. */
  revealGuardSlots: number;
  /** Require t1_cancel_start - slot >= required_confs * slotsPerConf before locking XMR. */
  slotsPerConf: number;
}

export const DEFAULT_TAKER_CONFIG: Omit<TakerConfig, "programId" | "network"> = {
  waitMs: 20_000, pollMs: 2_000, maxPolls: 360, maxStatusPolls: 300, revealGuardSlots: 300, slotsPerConf: 300,
};

/** Dependencies shared by the live taker and the crash-recovery resume driver. */
export interface TakerCore {
  board: BoardApi;
  signer: MsgSigner;
  verify: VerifyFn;
  wasm: TakerCoreWasm;
  solana: TakerSolana;
  /** Wallet Standard `solana:signTransaction` (returns signed wire bytes). */
  signTransaction(tx: Uint8Array): Promise<Uint8Array>;
  /** Non-secret progress record (UI / resume hints). */
  progress(p: TakerProgress): void;
  nowUnix(): number;
  sleep(ms: number): Promise<void>;
  onStep?(step: TakerStepId, state: StepState, note: string): void;
}

export interface TakerDeps extends TakerCore {
  wasm: TakerWasm;
  /**
   * Builds, signs (zero-network worker) and broadcasts the XMR lock; resolves after the node
   * accepted it. Implementations call `onSigned` after signing and BEFORE broadcasting (it
   * journals the tx hash + lock output synchronously).
   */
  lockXmr(intent: XmrLockIntent, onSigned?: (s: XmrLockSigned) => void): Promise<{ tx_hash: string; fee: string; payment_output?: LockOutputJson }>;
  /** `vault.journalRecord(entry)` + persist the sealed blob (must complete before returning). */
  journal(entryJson: string): void;
  randomBytes(n: number): Uint8Array;
}

export interface TakerInput { offer: OfferView; solLamports: bigint }

export interface TakerResult { swapId: string; escrow: string; xmrTxHash: string; lockClaimSig: string; finalizeSig: string }

export interface EscrowJson {
  version: number; state: number; state_name: string; bump: number; swap_id: string; alice: string; bob: string;
  s_a_point: string; s_b_point: string; revealed_secret: string; amount: string;
  t1_cancel_start: string; t1_claim_reveal_end: string; t2_slash_start: string;
}

interface EscrowInitBody { escrow_pda: string; init_tx_sig: string; amount_lamports: number; t1_cancel_start: number; t1_claim_reveal_end: number; t2_slash_start: number }

export const ESCROW_STATE = { Open: 0, ClaimLocked: 1, CancelLocked: 2, Claimed: 3, Refunded: 4, Slashed: 5 } as const;
const ESCROW_STATE_OPEN = ESCROW_STATE.Open;
const ESCROW_STATE_CLAIM_LOCKED = ESCROW_STATE.ClaimLocked;

/**
 * Journal `step` markers written by the taker (and the resume driver), each recorded before
 * the broadcast it precedes: taken → escrow_verified → xmr_lock_signed → xmr_locked →
 * claim_lock_sent → claim_locked → finalize_sent → settled (or failed).
 */
export type JournalRecorder = (status: "Prepared" | "Broadcast" | "Settled" | "Failed", step: string, extra?: Record<string, unknown>) => void;

/** Runs the whole taker flow. Throws `TakerAbort` on any refusal. */
export async function runTaker(deps: TakerDeps, cfg: TakerConfig, input: TakerInput): Promise<TakerResult> {
  const run = new TakerRun(deps, cfg, input.offer.maker_sol_pubkey, input);
  return run.run(() => run.flow(deps));
}

/** Everything the post-lock phases need, rebuilt from the journal after a reload. */
export interface ResumedSwap {
  swapId: string;
  maker: string;
  escrow: string;
  t1c: bigint; t1r: bigint; t2: bigint;
  requiredConfs: number;
  xmrPiconeros: bigint;
  solLamports: bigint;
  xmrTxHash: string;
  /** Shared Monero address (needed only for `from = "lock"`). */
  sharedAddress?: string;
  /** Unsigned finalize_claim (base64) from the wasm session rebuilt from the journal. */
  finalizeClaimTx(programId: string, alice: string, escrow: string, recentBlockhash: string): string;
  /** Journal patch (`vault.journalUpdate` + persist), synchronous, before each broadcast. */
  record: JournalRecorder;
}

/**
 * Crash recovery for Alice: re-enters the live flow with the same checks as `runTaker`:
 * `from = "lock"` (escrow verified, XMR not yet sent: lock it now, then continue),
 * `"cosign"` (after the XMR lock: wait for the maker's co-signed lock_claim, submit, wait
 * FINALIZED, finalize) or `"finalize"` (the escrow is ClaimLocked for us).
 */
export async function resumeTaker(
  deps: TakerCore & Partial<Pick<TakerDeps, "lockXmr">>, cfg: TakerConfig, swap: ResumedSwap, from: "lock" | "cosign" | "finalize",
): Promise<TakerResult> {
  const run = new TakerRun(deps, cfg, swap.maker, null);
  run.restore(swap);
  return run.run(async () => {
    if (from === "lock") {
      if (!deps.lockXmr || !swap.sharedAddress) throw new TakerAbort("lock_xmr", "config", "resume from the lock step needs lockXmr and the shared address");
      await run.lockPhase({ lockXmr: deps.lockXmr }, swap.sharedAddress, swap.xmrPiconeros);
      return run.afterLock();
    }
    return from === "cosign" ? run.afterLock() : run.finalizePhase();
  });
}

class TakerRun {
  private step: TakerStepId = "take";
  private swapId = "";
  private since = 0;
  private read: ReadAuth | null = null;
  private readonly inbox = new Map<string, MessageView[]>();
  private prog: TakerProgress;
  private readonly me: string;
  // Post-escrow state (set by the live flow or restored from the journal).
  private escrow = "";
  private t1c = 0n;
  private t1r = 0n;
  private confs = 0;
  private xmrTxHash = "";
  private rec: JournalRecorder = () => {};
  private finalizeTx: (bh: string) => string = () => { throw new Error("no session"); };

  constructor(private d: TakerCore, private cfg: TakerConfig, private readonly maker: string, private input: TakerInput | null) {
    this.me = d.signer.address;
    this.prog = {
      swap_id: "", offer_id: input?.offer.offer_id ?? "", maker: this.maker, step: "take",
      sol_lamports: input?.solLamports.toString() ?? "0", xmr_piconeros: "0", network: cfg.network, program_id: cfg.programId, updated_at: 0,
    };
  }

  restore(s: ResumedSwap) {
    this.swapId = s.swapId;
    this.escrow = s.escrow;
    this.t1c = s.t1c; this.t1r = s.t1r;
    this.confs = s.requiredConfs;
    this.xmrTxHash = s.xmrTxHash;
    this.rec = s.record;
    this.finalizeTx = (bh) => s.finalizeClaimTx(this.cfg.programId, this.me, s.escrow, bh);
    this.xmrLocked = s.xmrTxHash !== "";
    this.prog = {
      ...this.prog, swap_id: s.swapId, escrow_pda: s.escrow, sol_lamports: s.solLamports.toString(), xmr_piconeros: s.xmrPiconeros.toString(),
      t1_cancel_start: s.t1c.toString(), t1_claim_reveal_end: s.t1r.toString(), t2_slash_start: s.t2.toString(), xmr_tx_hash: s.xmrTxHash,
    };
  }

  private enter(step: TakerStepId, note = "") {
    if (this.step !== step) this.d.onStep?.(this.step, "done", "");
    this.step = step;
    this.save({ step, note });
    this.d.onStep?.(step, "active", note);
  }

  private note(note: string) {
    this.save({ note });
    this.d.onStep?.(this.step, "active", note);
  }

  private save(p: Partial<TakerProgress>) {
    this.prog = { ...this.prog, ...p, updated_at: this.d.nowUnix() };
    this.d.progress(this.prog);
  }

  private abort(reason: string, message: string, xmrAtRisk = false): never {
    throw new TakerAbort(this.step, reason, message, xmrAtRisk);
  }

  async run(body: () => Promise<TakerResult>): Promise<TakerResult> {
    try {
      return await body();
    } catch (e) {
      const msg = (e as Error).message ?? String(e);
      // Nothing left the wallet yet: close the journal entry so it stops showing as pending.
      if (!this.xmrLocked && this.markFailed) { try { this.markFailed(); } catch { /* keep the original error */ } }
      this.save({ step: "aborted", note: `${this.step}: ${msg}` });
      this.d.onStep?.(this.step, "error", msg);
      if (e instanceof TakerAbort) throw e;
      throw new TakerAbort(this.step, "error", msg, this.xmrLocked);
    }
  }

  private xmrLocked = false;
  private markFailed: (() => void) | null = null;

  async flow(d: TakerDeps): Promise<TakerResult> {
    const input = this.input!;
    const { offer, solLamports } = input;
    const { programId } = this.cfg;

    // ---- 1. take (offer signature + terms re-derived locally; the board is untrusted)
    this.enter("take", "verifying the maker's signed offer");
    if (offer.side !== "XMR_TO_SOL") this.abort("side", "only XMR_TO_SOL offers can be taken here (maker funds SOL)");
    if (!(await verifyOffer(offer, d.verify))) this.abort("offer_signature", "offer signature does not verify for the maker");
    if (this.maker === this.me) this.abort("self", "cannot take your own offer");
    if (solLamports < BigInt(offer.min_sol_lamports) || solLamports > BigInt(offer.max_sol_lamports)) this.abort("size", "amount outside the offer's size range");
    const xmr = xmrFor(BigInt(offer.rate_piconeros_per_sol), solLamports);
    if (xmr <= 0n || xmr > BigInt(Number.MAX_SAFE_INTEGER)) this.abort("size", "XMR amount out of range");
    this.swapId = bytesToHex(d.randomBytes(32));
    if (!/^[0-9a-f]{64}$/.test(this.swapId)) this.abort("rng", "random swap id unavailable");
    const escrow = d.wasm.escrowPda(programId, this.swapId, this.maker);
    this.escrow = escrow;
    this.save({ swap_id: this.swapId, xmr_piconeros: xmr.toString(), escrow_pda: escrow });
    const session = d.wasm.newSession("alice", this.swapId, this.me, this.maker);
    // Public journal fields; the session adds our shares and (once verified) the counterparty.
    const jp: Record<string, unknown> = {
      pda: escrow, counterparty_sol: this.maker, program_id: programId, amount_piconeros: xmr.toString(),
      amount_lamports: solLamports.toString(), required_xmr_confs: offer.required_xmr_confs,
    };
    this.rec = (status, step, extra = {}) => {
      Object.assign(jp, extra);
      d.journal(session.journalEntryProgress(JSON.stringify({ ...jp, step }), status));
    };
    this.finalizeTx = (bh) => session.finalizeClaimTx(programId, this.me, escrow, bh);
    // Secrets are journaled before the room even exists (nothing is broadcast yet).
    this.rec("Prepared", "taken");
    this.markFailed = () => this.rec("Failed", "failed");
    const room = await d.board.take(await signTake(d.signer, this.swapId, offer.offer_id, solLamports, d.nowUnix()));
    this.checkRoom(room, xmr);
    this.confs = room.required_xmr_confs;

    // ---- 2. PoK handshake
    this.enter("handshake", "posting round 1 (S_a, V_a)");
    const myAnn = session.announce();
    await this.post(ROUND.announce, KIND.announce, myAnn);
    const theirAnn = (await this.waitFor(ROUND.announce, KIND.announce, "the maker's round-1 announcement")).body;
    this.note("posting round 2 (PoK, view share)");
    await this.post(ROUND.handshake, KIND.handshake, session.handshakeMessage(theirAnn));
    const theirHs = (await this.waitFor(ROUND.handshake, KIND.handshake, "the maker's round-2 PoK")).body;
    let shared: { address: string; s_a_point: string; s_b_point: string };
    try {
      shared = JSON.parse(session.verify(theirAnn, theirHs, this.cfg.network));
    } catch (e) {
      this.abort("handshake", `maker handshake rejected: ${(e as Error).message}`);
    }
    this.save({ shared_address: shared.address });

    // ---- 3. escrow: wait for escrow_init, verify it on chain before any XMR moves
    this.enter("escrow", "waiting for the maker to fund the escrow");
    const initMsg = await this.waitFor(ROUND.coordination, KIND.escrowInit, "escrow_init");
    let init: EscrowInitBody;
    try { init = JSON.parse(initMsg.body); } catch { this.abort("escrow_mismatch", "escrow_init body is not JSON"); }
    const t1c = toBig(init.t1_cancel_start, "t1_cancel_start");
    const t1r = toBig(init.t1_claim_reveal_end, "t1_claim_reveal_end");
    const t2 = toBig(init.t2_slash_start, "t2_slash_start");
    if (init.escrow_pda !== escrow) this.abort("escrow_mismatch", "escrow_pda is not the program PDA for (swap_id, maker)");
    if (toBig(init.amount_lamports, "amount_lamports") !== solLamports) this.abort("escrow_mismatch", "escrow_init amount differs from the agreed SOL");
    const maxW = (a: bigint, b: bigint) => (a > b ? a : b);
    if (t1r - t1c < maxW(BigInt(offer.t1_window_slots), CLAIM_WINDOW_MIN) || t2 - t1r < maxW(BigInt(offer.t2_window_slots), SLASH_GAP_MIN)) {
      this.abort("escrow_mismatch", "escrow timelocks do not honour the offer's windows");
    }
    this.note("reading the escrow account from Solana");
    const e = await this.readEscrow("confirmed", "escrow_mismatch");
    if (!e) this.abort("escrow_mismatch", "escrow account not found on chain");
    const acctLamports = this.lastLamports;
    const want: [string, unknown, unknown][] = [
      ["state", e.state, ESCROW_STATE_OPEN], ["swap_id", e.swap_id, this.swapId], ["alice", e.alice, this.me], ["bob", e.bob, this.maker],
      ["s_a_point", e.s_a_point, shared.s_a_point], ["s_b_point", e.s_b_point, shared.s_b_point], ["amount", e.amount, solLamports.toString()],
      ["t1_cancel_start", e.t1_cancel_start, t1c.toString()], ["t1_claim_reveal_end", e.t1_claim_reveal_end, t1r.toString()], ["t2_slash_start", e.t2_slash_start, t2.toString()],
    ];
    for (const [k, got, exp] of want) if (got !== exp) this.abort("escrow_mismatch", `on-chain escrow ${k} is ${String(got)}, expected ${String(exp)}`);
    if (BigInt(acctLamports) < solLamports) this.abort("escrow_mismatch", "escrow holds less SOL than agreed");
    const slot = BigInt(await d.solana.getSlot());
    if (t1c <= slot || t1c - slot < BigInt(room.required_xmr_confs) * BigInt(this.cfg.slotsPerConf)) {
      this.abort("escrow_timing", `t1_cancel_start (${t1c}) leaves too little time for ${room.required_xmr_confs} XMR confirmations (slot ${slot})`);
    }
    this.t1c = t1c; this.t1r = t1r;
    this.save({ t1_cancel_start: t1c.toString(), t1_claim_reveal_end: t1r.toString(), t2_slash_start: t2.toString() });
    this.rec("Prepared", "escrow_verified", { t1_cancel_start: t1c.toString(), t1_claim_reveal_end: t1r.toString(), t2_slash_start: t2.toString() });

    // ---- 4. lock XMR (journal before broadcast; exact piconeros from the room)
    await this.lockPhase(d, shared.address, xmr);
    return this.afterLock();
  }

  /** Step 4, shared with the resume driver's "continue" action. */
  async lockPhase(d: Pick<TakerDeps, "lockXmr">, sharedAddress: string, xmr: bigint): Promise<void> {
    this.enter("lock_xmr", `sending exactly ${xmr} piconero to ${sharedAddress}`);
    this.xmrLocked = true; // from here an abort may leave XMR in the shared address
    let signedJournaled = false;
    const lock = await d.lockXmr({ swapId: this.swapId, network: this.cfg.network, destination: sharedAddress, amount: xmr.toString() }, (sg) => {
      if (!/^[0-9a-f]{64}$/.test(sg.tx_hash)) throw new Error("signer returned a malformed tx hash");
      this.rec("Broadcast", "xmr_lock_signed", { xmr_lock_tx_hash: sg.tx_hash, lock_output: sg.payment_output ?? null });
      signedJournaled = true;
    });
    if (!/^[0-9a-f]{64}$/.test(lock.tx_hash)) this.abort("xmr_lock", "signer returned a malformed tx hash", true);
    this.rec("Broadcast", "xmr_locked", signedJournaled && !lock.payment_output
      ? { xmr_lock_tx_hash: lock.tx_hash }
      : { xmr_lock_tx_hash: lock.tx_hash, lock_output: lock.payment_output ?? null });
    this.xmrTxHash = lock.tx_hash;
    this.save({ xmr_tx_hash: lock.tx_hash });
    await this.post(ROUND.coordination, KIND.xmrLock, `{"tx_hash":"${lock.tx_hash}","amount_piconero":${xmr.toString()}}`);
  }

  /** Steps 5/6/7: maker co-signs lock_claim → Alice signs → submit → wait FINALIZED → finalize. */
  async afterLock(): Promise<TakerResult> {
    const { programId } = this.cfg;
    const { escrow, t1c } = this;
    this.enter("cosign", `waiting for ${this.confs} XMR confirmations and the maker's co-signature`);
    let lockClaimSig = "";
    const tried = new Set<number>();
    for (let attempt = 0; !lockClaimSig; attempt++) {
      const partial = await this.waitFor(ROUND.coordination, KIND.lockClaimPartial, "lock_claim_partial", tried, async () => {
        if (BigInt(await this.d.solana.getSlot()) >= t1c) {
          this.abort("cosign_timeout", "maker did not co-sign before t1_cancel_start; wait for the maker's refund (execute_refund reveals s_b)", true);
        }
      });
      tried.add(partial.seq);
      let txB64: string;
      try { txB64 = JSON.parse(partial.body).tx_base64; } catch { this.abort("bad_partial", "lock_claim_partial body is not JSON", true); }
      try {
        this.d.wasm.verifyLockClaimPartial(txB64, programId, this.me, this.maker, escrow);
      } catch (err) {
        this.abort("bad_partial", `maker's lock_claim is invalid: ${(err as Error).message}`, true);
      }
      this.enter("claim_lock", "sign lock_claim in your wallet");
      const signed = await this.d.signTransaction(base64ToBytes(txB64));
      const signedB64 = bytesToBase64(signed);
      try {
        this.d.wasm.verifyLockClaimSigned(signedB64, programId, this.me, this.maker, escrow);
      } catch (err) {
        this.abort("wallet_tx", `wallet returned a different / unsigned lock_claim: ${(err as Error).message}`, true);
      }
      if (BigInt(await this.d.solana.getSlot()) >= t1c) this.abort("cosign_timeout", "t1_cancel_start reached before lock_claim could be submitted", true);
      this.rec("Broadcast", "claim_lock_sent");
      try {
        lockClaimSig = await this.d.solana.sendTransaction(signedB64);
      } catch (err) {
        if (attempt >= 3) this.abort("submit", `lock_claim submission failed: ${(err as Error).message}`, true);
        this.enter("cosign", `submission failed (${(err as Error).message}); waiting for a re-signed lock_claim`);
      }
    }
    this.save({ lock_claim_sig: lockClaimSig });
    this.note(`lock_claim ${lockClaimSig} sent; waiting for FINALIZED`);
    await this.waitStatus(lockClaimSig, "finalized", "lock_claim");
    const r = await this.finalizePhase(true);
    return { ...r, lockClaimSig };
  }

  /** Step 7 (reveal guard checked before building AND before sending). */
  async finalizePhase(afterLiveClaim = false): Promise<TakerResult> {
    const { escrow, t1r } = this;
    if (!afterLiveClaim) this.enter("claim_lock", "confirming the escrow is ClaimLocked for us at FINALIZED");
    const ae = await this.readEscrow("finalized", "claim_lock");
    if (!ae || ae.state !== ESCROW_STATE_CLAIM_LOCKED || ae.alice !== this.me) {
      this.abort("claim_lock", `escrow is not ClaimLocked for us after a finalized lock_claim (${ae?.state_name ?? "missing"})`, true);
    }
    this.rec("Broadcast", "claim_locked");

    this.enter("finalize", "checking the reveal guard");
    const guard = t1r - BigInt(this.cfg.revealGuardSlots);
    const checkGuard = async () => {
      const s = BigInt(await this.d.solana.getSlot());
      if (s >= guard) this.abort("reveal_guard", `refusing to reveal s_a: slot ${s} >= t1_claim_reveal_end - ${this.cfg.revealGuardSlots} (${guard})`, true);
    };
    await checkGuard();
    const bh = await this.d.solana.latestBlockhash();
    const unsignedB64 = this.finalizeTx(bh);
    const unsigned = base64ToBytes(unsignedB64);
    this.rec("Broadcast", "finalize_sent");
    this.note("sign finalize_claim in your wallet (this reveals s_a on-chain and releases the SOL to you)");
    const fsigned = await this.d.signTransaction(unsigned);
    const pu = parseTx(unsigned), ps = parseTx(fsigned);
    if (ps.signatures.length !== 1 || !sameBytes(pu.message, ps.message)) this.abort("wallet_tx", "wallet modified the finalize_claim transaction", true);
    if (!(await this.d.verify(this.me, ps.message, base58Encode(ps.signatures[0])))) this.abort("wallet_tx", "wallet's finalize_claim signature does not verify", true);
    await checkGuard();
    const finalizeSig = await this.d.solana.sendTransaction(bytesToBase64(fsigned));
    this.save({ finalize_sig: finalizeSig });
    this.note(`finalize_claim ${finalizeSig} sent; waiting for confirmation`);
    await this.waitStatus(finalizeSig, "confirmed", "finalize_claim");
    this.rec("Settled", "settled");
    try {
      await this.post(ROUND.coordination, KIND.finalizeNotice, JSON.stringify({ tx_sig: finalizeSig }));
    } catch (err) {
      this.note(`claimed; finalize_notice not delivered (${(err as Error).message})`);
    }
    this.d.onStep?.("finalize", "done", finalizeSig);
    this.save({ step: "done", note: "SOL claimed" });
    return { swapId: this.swapId, escrow, xmrTxHash: this.xmrTxHash, lockClaimSig: "", finalizeSig };
  }

  private lastLamports = 0;

  /** Reads + decodes the escrow (owner must be the program); null when the account is gone. */
  private async readEscrow(commitment: "confirmed" | "finalized", reason: string): Promise<EscrowJson | null> {
    const acct = await this.d.solana.getAccountInfo(this.escrow, commitment);
    if (!acct) return null;
    if (acct.owner !== this.cfg.programId) this.abort(reason, "escrow account is not owned by the xmr-ptlc program", this.xmrLocked);
    this.lastLamports = acct.lamports;
    try { return JSON.parse(this.d.wasm.decodeEscrow(acct.dataBase64)); } catch (err) { this.abort(reason, `escrow does not decode: ${(err as Error).message}`, this.xmrLocked); }
  }

  private checkRoom(room: RoomView, xmr: bigint) {
    const o = this.input!.offer;
    const bad = (k: string) => this.abort("room_mismatch", `board room ${k} differs from the signed offer / our request`);
    if (room.swap_id !== this.swapId) bad("swap_id");
    if (room.offer_id !== o.offer_id || room.side !== "XMR_TO_SOL") bad("offer");
    if (room.alice_sol_pubkey !== this.me || room.taker_sol_pubkey !== this.me) bad("taker");
    if (room.bob_sol_pubkey !== this.maker || room.maker_sol_pubkey !== this.maker) bad("maker");
    if (BigInt(room.sol_lamports) !== this.input!.solLamports) bad("sol_lamports");
    if (!Number.isSafeInteger(room.xmr_piconeros) || BigInt(room.xmr_piconeros) !== xmr) bad("xmr_piconeros");
    if (room.required_xmr_confs !== o.required_xmr_confs || room.t1_window_slots !== o.t1_window_slots || room.t2_window_slots !== o.t2_window_slots) bad("windows");
  }

  private async post(round: number, kind: string, body: string) {
    await this.d.board.postMessage(this.swapId, await signPost(this.d.signer, this.swapId, round, kind, body, this.d.nowUnix()));
  }

  /** A read signature is valid for ±120 s on the board: sign ahead and reuse (one wallet prompt per ~3.5 min). */
  private async readAuth(): Promise<ReadAuth> {
    const now = this.d.nowUnix();
    if (!this.read || now >= this.read.timestamp + 90) this.read = await signRead(this.d.signer, this.swapId, now + 90);
    return this.read;
  }

  /** Pulls new messages, keeping only those from the maker whose signature verifies. */
  private async pull(): Promise<void> {
    const r = await this.d.board.messages(this.swapId, await this.readAuth(), this.since, this.cfg.waitMs);
    for (const m of r.messages) {
      this.since = Math.max(this.since, m.seq);
      if (m.sender_sol_pubkey !== this.maker || m.swap_id !== this.swapId) continue;
      let ok = false;
      try { ok = await this.d.verify(this.maker, await msgSigningBytes(this.swapId, this.maker, m.round, m.kind, m.body, m.timestamp), m.signature); } catch { ok = false; }
      if (!ok) continue;
      const key = `${m.round}:${m.kind}`;
      this.inbox.set(key, [...(this.inbox.get(key) ?? []), m]);
    }
  }

  private async waitFor(round: number, kind: string, what: string, skip?: Set<number>, each?: () => Promise<void>): Promise<MessageView> {
    for (let i = 0; i < this.cfg.maxPolls; i++) {
      const list = (this.inbox.get(`${round}:${kind}`) ?? []).filter((m) => !skip?.has(m.seq));
      // Newest first (a maker may re-sign lock_claim with a fresh blockhash).
      if (list.length) return list[list.length - 1];
      if (each) await each();
      await this.pull();
      const again = (this.inbox.get(`${round}:${kind}`) ?? []).filter((m) => !skip?.has(m.seq));
      if (again.length) return again[again.length - 1];
      if (this.cfg.waitMs === 0) await this.d.sleep(this.cfg.pollMs);
    }
    this.abort("timeout", `timed out waiting for ${what}`, this.xmrLocked);
  }

  private async waitStatus(sig: string, level: "confirmed" | "finalized", what: string) {
    for (let i = 0; i < this.cfg.maxStatusPolls; i++) {
      const s = await this.d.solana.signatureStatus(sig);
      if (s?.err) this.abort("tx_failed", `${what} failed on chain: ${JSON.stringify(s.err)}`, true);
      if (s && (s.confirmationStatus === "finalized" || (level === "confirmed" && s.confirmationStatus === "confirmed"))) return;
      await this.d.sleep(this.cfg.pollMs);
    }
    this.abort("timeout", `${what} not ${level} in time`, true);
  }
}
