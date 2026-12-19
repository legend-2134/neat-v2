// POST /api/memoless/register
//
// Order of operations (everything that can refuse does so BEFORE any RUNE is spent):
//   CORS/method -> per-IP rate limit -> size-limited strict JSON -> field validation ->
//   Turnstile -> server-side memo (+250-byte cap) -> XMR/memoless availability gate (503) ->
//   amount feasibility -> cost estimate -> atomic daily-cap reservation ->
//   sign + broadcast MsgDeposit (reservation refunded on failure) ->
//   poll /thorchain/memo/{hash} -> encode exact amount -> preflight (check + reference +
//   strictly-later block + HaltMemoless) -> fresh XMR inbound -> response.

import type { Config } from "./config.ts";
import { RelayError, unavailable, upstream, badRequest } from "./errors.ts";
import { corsHeaders, errorResponse, json, preflightResponse, readJsonLimited } from "./http.ts";
import type { RateLimiter, SpendLedger } from "./limits.ts";
import { buildRegistrationMemo, buildSwapMemo, decodeXmrAmount, encodeXmrAmount, PICONEROS_PER_1E8, ReferenceCodec, XMR_ASSET } from "./memo.ts";
import { isMainnetXmrVaultAddress } from "./address.ts";
import { HttpStatusError, ThorNode, toBigInt, type FetchFn, type InboundAddress } from "./thornode.ts";
import { verifyTurnstile } from "./turnstile.ts";
import { parseRegisterBody } from "./validate.ts";
import { buildSignedDeposit, type RelaySigner } from "./wallet.ts";

export const REGISTER_PATH = "/api/memoless/register";

export interface Deps {
  config: Config;
  /** Used for THORNode calls. */
  fetch: FetchFn;
  /** Used for Turnstile siteverify (defaults to `fetch`). */
  turnstileFetch?: FetchFn;
  limits: RateLimiter & SpendLedger;
  signer: RelaySigner;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  randomId?: () => string;
  /** Structured log sink. Only non-secret fields are ever passed. */
  log?: (event: string, fields?: Record<string, string | number | boolean>) => void;
}

export interface RegisterResponse {
  registration_hash: string;
  reference: string;
  inbound_address: string;
  exact_piconeros: string;
  amount_1e8: string;
  expiry_height: string;
  ttl_seconds: number;
}

/** Effective memoless parameters: mimir (>= 0) overrides constants (GetConfigInt64). */
interface ChainState {
  codec: ReferenceCodec;
  ttlBlocks: bigint;
  dust1e8: bigint;
  blockTimeSecs: bigint;
  memolessCostBase1e8: bigint;
  memolessCostSlopeBps: bigint;
}

const XMR_DUST_1E8_DEFAULT = 10_000n; // common/chain.go XMR DustThreshold

function mimirValue(mimir: Record<string, number | string>, key: string): bigint | null {
  const v = mimir[key.toUpperCase()] ?? mimir[key];
  if (v === undefined) return null;
  const n = toBigInt(v, `mimir.${key}`);
  return n >= 0n ? n : null;
}

function effective(mimir: Record<string, number | string>, consts: Record<string, number | string>, key: string, def?: bigint): bigint {
  const m = mimirValue(mimir, key);
  if (m !== null) return m;
  const c = consts[key];
  if (c !== undefined) return toBigInt(c, `constants.${key}`);
  if (def !== undefined) return def;
  throw upstream("thornode_bad_response", `constant ${key} missing`);
}

function inboundProblem(ia: InboundAddress | undefined): string | null {
  if (!ia) return "XMR is not listed in /thorchain/inbound_addresses (chain not live)";
  if (ia.halted) return "XMR chain is halted";
  if (ia.global_trading_paused) return "global trading is paused";
  if (ia.chain_trading_paused) return "XMR trading is paused";
  if (ia.new_swaps_paused) return "new swaps are paused";
  if (!ia.address) return "XMR inbound has no vault address";
  return null;
}

/** Throws a clean 503 unless XMR.XMR memoless swaps can currently work. Spends nothing. */
async function checkAvailability(thor: ThorNode): Promise<ChainState> {
  const [mimir, constants, inbound, pool] = await Promise.all([thor.mimir(), thor.constants(), thor.inboundAddresses(), thor.pool(XMR_ASSET)]);
  const consts = constants.int_64_values ?? {};
  for (const key of ["HaltMemoless", "HaltChainGlobal", "HaltTrading", "HaltXMRChain", "HaltXMRTrading", "SolvencyHaltXMRChain"]) {
    const v = mimirValue(mimir, key);
    if (v !== null && v > 0n) throw unavailable(key === "HaltMemoless" ? "memoless_halted" : "xmr_unavailable", `THORChain mimir ${key.toUpperCase()}=${v}`);
  }
  const ia = inbound.find((i) => i.chain.toUpperCase() === "XMR");
  const problem = inboundProblem(ia);
  if (problem) throw unavailable("xmr_unavailable", problem);
  if (!pool || pool.asset?.toUpperCase() !== XMR_ASSET || pool.status?.toLowerCase() !== "available") {
    throw unavailable("xmr_unavailable", pool ? `XMR.XMR pool status is ${pool.status}` : "XMR.XMR pool does not exist");
  }
  const ttlBlocks = effective(mimir, consts, "MemolessTxnTTL");
  if (ttlBlocks <= 0n) throw unavailable("memoless_disabled", "memoless transactions are disabled (MemolessTxnTTL <= 0)");
  const refCount = effective(mimir, consts, "MemolessTxnRefCount");
  if (refCount <= 0n) throw unavailable("memoless_disabled", "MemolessTxnRefCount <= 0");
  const blockMs = constants.block_time_ms !== undefined ? toBigInt(constants.block_time_ms, "block_time_ms") : 6000n;
  const dust = ia!.dust_threshold !== undefined ? toBigInt(ia!.dust_threshold, "dust_threshold") : XMR_DUST_1E8_DEFAULT;
  return {
    codec: new ReferenceCodec(refCount),
    ttlBlocks,
    dust1e8: dust > 0n ? dust : XMR_DUST_1E8_DEFAULT,
    blockTimeSecs: blockMs >= 1000n ? blockMs / 1000n : 6n,
    memolessCostBase1e8: effective(mimir, consts, "MemolessTxnCost", 0n),
    memolessCostSlopeBps: effective(mimir, consts, "MemolessTxnCostSlopeBPS", 0n),
  };
}

/**
 * Conservative per-registration RUNE outlay: deposit coin + native tx fee + memoless cost.
 * The memoless cost grows with ring occupancy (memolessCost in handler_reference_memo.go) and
 * occupancy is not queryable, so when a slope is set we budget base * multiplier.
 */
export function estimateCost(cfg: Config, s: Pick<ChainState, "memolessCostBase1e8" | "memolessCostSlopeBps">, nativeFee1e8: bigint) {
  const memoless = s.memolessCostSlopeBps > 0n ? (s.memolessCostBase1e8 * cfg.memolessCostMultiplierBps) / 10_000n : s.memolessCostBase1e8;
  const native = nativeFee1e8 > cfg.nativeFeeFallback1e8 ? nativeFee1e8 : cfg.nativeFeeFallback1e8;
  return { memoless, native, total: cfg.deposit1e8 + native + memoless };
}

function secondsUntilUtcMidnight(nowMs: number): number {
  const d = new Date(nowMs);
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
  return Math.max(1, Math.ceil((next - nowMs) / 1000));
}

export function createHandler(deps: Deps): (req: Request) => Promise<Response> {
  const cfg = deps.config;
  const now = deps.now ?? (() => Date.now());
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const randomId = deps.randomId ?? (() => crypto.randomUUID());
  const log = deps.log ?? (() => undefined);
  const turnstileFetch = deps.turnstileFetch ?? deps.fetch;

  async function register(req: Request): Promise<RegisterResponse> {
    const ip = req.headers.get("cf-connecting-ip") ?? (cfg.mode === "dev" ? "dev-local" : null);
    if (!ip) throw badRequest("missing_client_ip", "CF-Connecting-IP header missing");

    const rl = await deps.limits.hit(ip, cfg.rateLimitMax, cfg.rateLimitWindowMs, now());
    if (!rl.allowed) {
      throw new RelayError(429, "rate_limited", "too many registrations from this IP; try again later", {
        "retry-after": String(Math.ceil(rl.retryAfterMs / 1000)),
      });
    }

    const body = await readJsonLimited(req, cfg.maxBodyBytes);
    const input = parseRegisterBody(body, cfg);

    await verifyTurnstile(
      { secret: cfg.turnstileSecret, expectedHostnames: cfg.turnstileHostnames, expectedAction: cfg.turnstileAction, devBypassToken: cfg.devBypassToken },
      input.turnstileToken,
      ip,
      turnstileFetch,
    );

    // The memo is built here and only here. Standard swaps tag affiliate=neat (30 bps);
    // untagged exits (affiliate_bps=0) omit affiliate & bps entirely with zero Leg-1 correlation state.
    const untaggedExit = input.affiliateBps === 0;
    const swapMemo = buildSwapMemo({
      solDestination: input.solDestination,
      xmrRefund: input.xmrRefundAddress,
      limit1e8: input.limit1e8,
      streamingInterval: input.streamingInterval,
      streamingQuantity: input.streamingQuantity,
      affiliate: untaggedExit ? undefined : cfg.affiliate,
      affiliateBps: input.affiliateBps,
    });
    const depositMemo = buildRegistrationMemo(swapMemo);

    const thor = new ThorNode(cfg.thornodeBases, deps.fetch);
    const state = await checkAvailability(thor);

    // Any reference 1..=refCount must be encodable at or below the requested amount and stay
    // above dust: A is in (desired - m, desired], so desired >= m + dust suffices.
    const desired1e8 = input.amountPiconeros / PICONEROS_PER_1E8;
    if (desired1e8 < state.codec.modulus + state.dust1e8) {
      const min = (state.codec.modulus + state.dust1e8) * PICONEROS_PER_1E8;
      throw badRequest("amount_too_small", `amount_piconeros must be >= ${min} to carry a ${state.codec.len}-digit reference above dust`);
    }

    let nativeFee = 0n;
    try {
      const net = await thor.network();
      if (net.native_tx_fee_rune !== undefined) nativeFee = toBigInt(net.native_tx_fee_rune, "native_tx_fee_rune");
    } catch (e) {
      if (!(e instanceof HttpStatusError || e instanceof RelayError)) throw e;
      log("native_fee_fallback");
    }
    const cost = estimateCost(cfg, state, nativeFee);
    if (cost.memoless + cost.native > cfg.maxRegistrationCost1e8) {
      throw unavailable("registration_cost_too_high", `estimated registration cost ${cost.memoless + cost.native} exceeds relay maximum ${cfg.maxRegistrationCost1e8}`);
    }

    const reservationId = randomId();
    const dailyCap = untaggedExit ? cfg.maxDailyUntaggedRune1e8 : cfg.maxDailyRune1e8;
    const res = await deps.limits.reserve(reservationId, cost.total, dailyCap, now());
    if (!res.ok) {
      throw new RelayError(503, "daily_cap_reached", "the relay's daily RUNE budget is exhausted; try again tomorrow (UTC)", {
        "retry-after": String(secondsUntilUtcMidnight(now())),
      });
    }

    // ---- spend boundary: refund the reservation on any failure before the tx is accepted ----
    let txHash: string;
    try {
      const account = await thor.account(deps.signer.address);
      if (!account) throw unavailable("relay_wallet_unfunded", "relay wallet account does not exist on THORChain");
      const signed = buildSignedDeposit({
        signer: deps.signer,
        amount1e8: cfg.deposit1e8,
        memo: depositMemo,
        chainId: cfg.chainId,
        accountNumber: account.accountNumber,
        sequence: account.sequence,
        gasLimit: cfg.gasLimit,
      });
      let b;
      try {
        b = await thor.broadcast(signed.txBytes);
      } catch (e) {
        throw upstream("broadcast_failed", e instanceof HttpStatusError ? `broadcast failed (THORNode HTTP ${e.status})` : "broadcast failed (THORNode unreachable)");
      }
      if (b.code !== 0) throw upstream("broadcast_rejected", `THORChain rejected the registration (code ${b.code}): ${b.raw_log.slice(0, 200)}`);
      if (b.txhash.toUpperCase() !== signed.txHash) log("txhash_mismatch", { node: b.txhash, local: signed.txHash });
      txHash = signed.txHash;
    } catch (e) {
      await deps.limits.refund(reservationId);
      log("reservation_refunded", { reason: e instanceof RelayError ? e.code : "error" });
      throw e;
    }
    await deps.limits.commit(reservationId);
    log("registration_broadcast", { tx: txHash, cost: cost.total.toString() });

    const withHash = (e: RelayError): RelayError => {
      e.details.registration_hash = txHash;
      return e;
    };

    // ---- wait for THORNode to index the registration ----
    let reg = null;
    for (let i = 0; i < cfg.pollMaxAttempts && !reg; i++) {
      if (i > 0) await sleep(cfg.pollIntervalMs);
      reg = await thor.referenceByHash(txHash);
    }
    if (!reg) throw withHash(new RelayError(504, "registration_not_indexed", "registration was broadcast but not indexed in time"));
    const regHeight = toBigInt(reg.height, "memo.height");
    if (reg.asset.toUpperCase() !== XMR_ASSET || reg.memo !== swapMemo || regHeight <= 0n) {
      throw withHash(upstream("registration_mismatch", "indexed registration does not match the submitted memo"));
    }
    if (reg.registered_by && reg.registered_by !== deps.signer.address) {
      throw withHash(upstream("registration_mismatch", "indexed registration was not signed by the relay"));
    }
    let amount;
    try {
      state.codec.parseReference(reg.reference);
      amount = encodeXmrAmount(state.codec, input.amountPiconeros, reg.reference, state.dust1e8);
    } catch (e) {
      throw withHash(upstream("reference_invalid", (e as Error).message));
    }
    // invariants (cheap, and they are the whole point of the service)
    if (amount.piconeros > input.amountPiconeros || amount.piconeros % PICONEROS_PER_1E8 !== 0n || decodeXmrAmount(state.codec, amount.piconeros) !== reg.reference) {
      throw withHash(new RelayError(500, "amount_invariant", "encoded amount failed self-check"));
    }

    // ---- same-block rule: the inbound must land strictly after the registration height ----
    let height = await thor.thorchainHeight();
    for (let i = 1; i < cfg.pollMaxAttempts && height <= regHeight; i++) {
      await sleep(cfg.pollIntervalMs);
      height = await thor.thorchainHeight();
    }
    if (height <= regHeight) throw withHash(new RelayError(504, "registration_not_final", "no block after the registration height yet"));

    // ---- preflight ----
    const [check, byRef, mimir, inbound] = await Promise.all([
      thor.referenceCheck(XMR_ASSET, amount.amount1e8),
      thor.referenceByRef(XMR_ASSET, reg.reference),
      thor.mimir(),
      thor.inboundAddresses(),
    ]);
    const halt = mimirValue(mimir, "HaltMemoless");
    if (halt !== null && halt > 0n) throw withHash(unavailable("memoless_halted", "HaltMemoless was set after registration"));
    if (check.reference !== reg.reference) throw withHash(upstream("preflight_failed", `amount encodes reference ${check.reference}, registration is ${reg.reference}`));
    if (check.available) throw withHash(upstream("preflight_failed", "reference is not registered (expired or not yet visible)"));
    if (check.memo !== swapMemo) throw withHash(upstream("preflight_failed", "reference is registered to a different memo"));
    const usage = toBigInt(check.usage_count ?? "0", "usage_count");
    const maxUse = toBigInt(check.max_use ?? "0", "max_use");
    if (maxUse > 0n && usage >= maxUse) throw withHash(upstream("preflight_failed", `reference already used ${usage}/${maxUse}`));
    if (!byRef || byRef.memo !== swapMemo || toBigInt(byRef.height, "memo.height") !== regHeight) {
      throw withHash(upstream("preflight_failed", "GET /thorchain/memo/XMR.XMR/{reference} does not match the registration"));
    }
    if (byRef.registration_hash && byRef.registration_hash.toUpperCase() !== txHash) {
      throw withHash(upstream("preflight_failed", "reference now belongs to another registration"));
    }
    const expiresRaw = toBigInt(check.expires_at ?? "0", "expires_at");
    const expiry = expiresRaw > 0n ? expiresRaw : regHeight + state.ttlBlocks;
    if (height > expiry) throw withHash(upstream("preflight_failed", "reference already expired"));
    const ttlSeconds = Number((expiry - height) * state.blockTimeSecs);
    if (ttlSeconds < cfg.minTtlSeconds) throw withHash(unavailable("ttl_too_short", `reference stays live for only ${ttlSeconds}s`));

    const ia = inbound.find((i) => i.chain.toUpperCase() === "XMR");
    const problem = inboundProblem(ia);
    if (problem) throw withHash(unavailable("xmr_unavailable", problem));
    if (!isMainnetXmrVaultAddress(ia!.address!)) throw withHash(upstream("inbound_invalid", "XMR inbound address is not a Monero mainnet address"));

    log("registration_ready", { tx: txHash, reference: reg.reference });
    return {
      registration_hash: txHash,
      reference: reg.reference,
      inbound_address: ia!.address!,
      exact_piconeros: amount.piconeros.toString(),
      amount_1e8: amount.amount1e8.toString(),
      expiry_height: expiry.toString(),
      ttl_seconds: ttlSeconds,
    };
  }

  return async function handle(req: Request): Promise<Response> {
    const url = new URL(req.url);
    const origin = req.headers.get("origin");
    if (url.pathname !== REGISTER_PATH) return json(404, { error: "not_found", message: "not found" });
    if (req.method === "OPTIONS") return preflightResponse(origin, cfg.corsOrigins);
    const cors = corsHeaders(origin, cfg.corsOrigins);
    if (cors === null) return json(403, { error: "origin_not_allowed", message: "origin not allowed" });
    if (req.method !== "POST") return json(405, { error: "method_not_allowed", message: "use POST" }, { ...cors, allow: "POST, OPTIONS" });
    try {
      return json(200, await register(req), cors);
    } catch (e) {
      if (e instanceof RelayError) return errorResponse(e, cors);
      log("internal_error", { message: String((e as Error)?.message ?? e).slice(0, 200) });
      return json(500, { error: "internal_error", message: "internal error" }, cors);
    }
  };
}
