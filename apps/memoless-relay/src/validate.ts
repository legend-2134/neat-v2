// Strict parsing of the POST /api/memoless/register body. Only the listed fields are accepted;
// anything else (in particular a client-supplied memo or affiliate) is rejected.

import { badRequest } from "./errors.ts";
import { validateSolAddress, validateXmrRefundAddress } from "./address.ts";
import { isAllowedAffiliateBps, type Config } from "./config.ts";

export const REQUIRED_FIELDS = [
  "sol_destination",
  "xmr_refund_address",
  "amount_piconeros",
  "limit_1e8",
  "streaming_interval",
  "streaming_quantity",
  "turnstile_token",
] as const;

export const ALLOWED_FIELDS = [...REQUIRED_FIELDS, "affiliate_bps"] as const;

/** Relay policy bounds for the streaming parameters (upstream allows interval <= 43200 for limit swaps only). */
export const MAX_STREAMING_INTERVAL = 14_400;
export const MAX_STREAMING_QUANTITY = 1_000;
const U64_MAX = 0xffffffffffffffffn;

export interface RegisterInput {
  solDestination: string;
  xmrRefundAddress: string;
  amountPiconeros: bigint;
  limit1e8: bigint;
  streamingInterval: number;
  streamingQuantity: number;
  affiliateBps: 0 | 30;
  turnstileToken: string;
}

/** Decimal string (canonical, no sign/exponent/leading zeros) or a JSON safe integer. */
export function parseUintField(v: unknown, name: string, max: bigint = U64_MAX): bigint {
  let n: bigint;
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw badRequest("invalid_number", `${name} must be a non-negative integer`);
    n = BigInt(v);
  } else if (typeof v === "string") {
    if (!/^(0|[1-9]\d{0,19})$/.test(v)) throw badRequest("invalid_number", `${name} must be a canonical decimal integer string`);
    n = BigInt(v);
  } else {
    throw badRequest("invalid_number", `${name} must be a decimal string or integer`);
  }
  if (n > max) throw badRequest("invalid_number", `${name} exceeds ${max}`);
  return n;
}

export function parseRegisterBody(body: unknown, cfg: Pick<Config, "minPiconeros" | "maxPiconeros" | "affiliateBps">): RegisterInput {
  if (typeof body !== "object" || body === null || Array.isArray(body)) throw badRequest("invalid_body", "body must be a JSON object");
  const obj = body as Record<string, unknown>;
  for (const k of Object.keys(obj)) {
    if (k === "memo" || k.toLowerCase().includes("memo")) throw badRequest("memo_not_allowed", "the memo is built server-side; do not send one");
    if (!(ALLOWED_FIELDS as readonly string[]).includes(k)) throw badRequest("unknown_field", `unknown field: ${k.slice(0, 64)}`);
  }
  for (const k of REQUIRED_FIELDS) {
    if (!(k in obj)) throw badRequest("missing_field", `missing field: ${k}`);
  }
  if (typeof obj.turnstile_token !== "string") throw badRequest("invalid_body", "turnstile_token must be a string");
  if (typeof obj.sol_destination !== "string") throw badRequest("sol_address_invalid", "sol_destination must be a string");
  if (typeof obj.xmr_refund_address !== "string") throw badRequest("xmr_address_invalid", "xmr_refund_address must be a string");

  validateSolAddress(obj.sol_destination);
  validateXmrRefundAddress(obj.xmr_refund_address);

  const amountPiconeros = parseUintField(obj.amount_piconeros, "amount_piconeros");
  if (amountPiconeros < cfg.minPiconeros) throw badRequest("amount_too_small", `amount_piconeros must be >= ${cfg.minPiconeros} (0.05 XMR minimum)`);
  if (amountPiconeros > cfg.maxPiconeros) throw badRequest("amount_too_large", `amount_piconeros must be <= ${cfg.maxPiconeros}`);
  const limit1e8 = parseUintField(obj.limit_1e8, "limit_1e8");
  const streamingInterval = Number(parseUintField(obj.streaming_interval, "streaming_interval", BigInt(MAX_STREAMING_INTERVAL)));
  const streamingQuantity = Number(parseUintField(obj.streaming_quantity, "streaming_quantity", BigInt(MAX_STREAMING_QUANTITY)));

  let affiliateBps = cfg.affiliateBps;
  if ("affiliate_bps" in obj && obj.affiliate_bps !== undefined && obj.affiliate_bps !== null) {
    const rawBps = obj.affiliate_bps;
    let parsedBps: number;
    if (typeof rawBps === "number" && Number.isInteger(rawBps)) parsedBps = rawBps;
    else if (typeof rawBps === "string" && /^\d{1,4}$/.test(rawBps)) parsedBps = Number(rawBps);
    else throw badRequest("invalid_affiliate_bps", "affiliate_bps must be 0 (Untagged Exit) or 30 (Standard Swap)");
    if (!isAllowedAffiliateBps(parsedBps)) {
      throw badRequest("invalid_affiliate_bps", "affiliate_bps must be 0 (Untagged Exit) or 30 (Standard Swap)");
    }
    affiliateBps = parsedBps;
  }
  if (!isAllowedAffiliateBps(affiliateBps)) {
    throw badRequest("invalid_affiliate_bps", "affiliate_bps must be 0 (Untagged Exit) or 30 (Standard Swap)");
  }

  return {
    solDestination: obj.sol_destination,
    xmrRefundAddress: obj.xmr_refund_address,
    amountPiconeros,
    limit1e8,
    streamingInterval,
    streamingQuantity,
    affiliateBps,
    turnstileToken: obj.turnstile_token,
  };
}
