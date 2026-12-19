// Environment -> validated config. Any problem makes the relay refuse to serve (HTTP 500
// "relay_misconfigured") instead of running with a weaker policy. Secret values are never
// echoed in error messages.

import { isValidThorName } from "./memo.ts";

export const DEFAULT_THORNODE_BASES = [
  "https://gateway.liquify.com/chain/thorchain_api",
  "https://rest.cosmos.directory/thorchain",
];

/** Server-side allowlist of affiliate fee tiers: 0 bps (Untagged Exit) or 30 bps (Standard Swap). */
export const ALLOWED_AFFILIATE_BPS = [0, 30] as const;
export type AllowedAffiliateBps = (typeof ALLOWED_AFFILIATE_BPS)[number];

/** Minimum XMR amount (0.05 XMR = 50,000,000,000 piconeros) so dust requests cannot bleed the relay's RUNE. */
export const MIN_XMR_PICONEROS = 50_000_000_000n;
/** Hard ceiling on daily RUNE budget for untagged exits (1.0 RUNE = 100,000,000 1e8). */
export const MAX_UNTAGGED_DAILY_RUNE_CAP_1E8 = 100_000_000n;

export function isAllowedAffiliateBps(n: number): n is AllowedAffiliateBps {
  return (ALLOWED_AFFILIATE_BPS as readonly number[]).includes(n);
}

export interface Env {
  RELAY_MODE?: string;
  RELAY_MNEMONIC?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_DEV_BYPASS?: string;
  TURNSTILE_DEV_BYPASS_TOKEN?: string;
  TURNSTILE_EXPECTED_HOSTNAMES?: string;
  TURNSTILE_EXPECTED_ACTION?: string;
  AFFILIATE_THORNAME?: string;
  AFFILIATE_BPS?: string;
  CORS_ALLOWED_ORIGINS?: string;
  THORNODE_API_BASES?: string;
  THOR_CHAIN_ID?: string;
  THOR_PREFIX?: string;
  THOR_GAS_LIMIT?: string;
  RATE_LIMIT_MAX?: string;
  RATE_LIMIT_WINDOW_SECONDS?: string;
  MAX_DAILY_RUNE_1E8?: string;
  MAX_DAILY_UNTAGGED_RUNE_1E8?: string;
  MEMOLESS_DEPOSIT_RUNE_1E8?: string;
  NATIVE_FEE_1E8_FALLBACK?: string;
  MEMOLESS_COST_MULTIPLIER_BPS?: string;
  MAX_REGISTRATION_COST_1E8?: string;
  MAX_BODY_BYTES?: string;
  MIN_PICONEROS?: string;
  MAX_PICONEROS?: string;
  MIN_TTL_SECONDS?: string;
  POLL_INTERVAL_MS?: string;
  POLL_MAX_ATTEMPTS?: string;
  [k: string]: unknown;
}

export interface Config {
  mode: "production" | "dev";
  mnemonic: string;
  turnstileSecret: string;
  devBypassToken: string | null;
  turnstileHostnames: string[];
  turnstileAction: string | null;
  affiliate: string;
  affiliateBps: number;
  corsOrigins: string[];
  thornodeBases: string[];
  chainId: string;
  prefix: string;
  gasLimit: bigint;
  rateLimitMax: number;
  rateLimitWindowMs: number;
  maxDailyRune1e8: bigint;
  maxDailyUntaggedRune1e8: bigint;
  deposit1e8: bigint;
  nativeFeeFallback1e8: bigint;
  memolessCostMultiplierBps: bigint;
  maxRegistrationCost1e8: bigint;
  maxBodyBytes: number;
  minPiconeros: bigint;
  maxPiconeros: bigint;
  minTtlSeconds: number;
  pollIntervalMs: number;
  pollMaxAttempts: number;
}

export class ConfigError extends Error {
  override name = "ConfigError";
}

function str(env: Env, k: keyof Env & string): string | undefined {
  const v = env[k];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string") throw new ConfigError(`${k} must be a string`);
  const t = v.trim();
  return t === "" ? undefined : t;
}

function required(env: Env, k: keyof Env & string): string {
  const v = str(env, k);
  if (v === undefined) throw new ConfigError(`${k} is not set`);
  return v;
}

function uint(env: Env, k: keyof Env & string, def: bigint, min = 0n, max = 1n << 63n): bigint {
  const v = str(env, k);
  if (v === undefined) return def;
  if (!/^\d+$/.test(v)) throw new ConfigError(`${k} must be an unsigned integer`);
  const n = BigInt(v);
  if (n < min || n > max) throw new ConfigError(`${k} must be in ${min}..${max}`);
  return n;
}

const small = (env: Env, k: keyof Env & string, def: number, min: number, max: number): number =>
  Number(uint(env, k, BigInt(def), BigInt(min), BigInt(max)));

function list(v: string | undefined): string[] {
  return (v ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function loadConfig(env: Env): Config {
  const modeRaw = str(env, "RELAY_MODE") ?? "production";
  if (modeRaw !== "production" && modeRaw !== "dev") throw new ConfigError("RELAY_MODE must be 'production' or 'dev'");
  const mode = modeRaw;

  const bypassFlag = str(env, "TURNSTILE_DEV_BYPASS");
  const bypassToken = str(env, "TURNSTILE_DEV_BYPASS_TOKEN");
  let devBypassToken: string | null = null;
  if (bypassFlag !== undefined || bypassToken !== undefined) {
    if (mode !== "dev") throw new ConfigError("Turnstile bypass is configured but RELAY_MODE is not 'dev'; production refuses bypass");
    if (bypassFlag !== "1") throw new ConfigError("TURNSTILE_DEV_BYPASS must be '1' to enable the dev bypass");
    if (!bypassToken || bypassToken.length < 16) throw new ConfigError("TURNSTILE_DEV_BYPASS_TOKEN must be at least 16 characters");
    devBypassToken = bypassToken;
  }

  const affiliate = required(env, "AFFILIATE_THORNAME");
  if (!isValidThorName(affiliate)) throw new ConfigError("AFFILIATE_THORNAME is not a valid THORName");
  required(env, "AFFILIATE_BPS");
  const affiliateBps = small(env, "AFFILIATE_BPS", 30, 1, 1000);
  if (affiliateBps !== 30) {
    throw new ConfigError("AFFILIATE_BPS must be 30 (Standard Swap; untagged exits use 0 per request)");
  }

  const corsOrigins = list(required(env, "CORS_ALLOWED_ORIGINS"));
  for (const o of corsOrigins) {
    let u: URL;
    try {
      u = new URL(o);
    } catch {
      throw new ConfigError(`CORS origin ${o} is not a URL`);
    }
    if (u.origin !== o) throw new ConfigError(`CORS origin ${o} must be a bare origin (scheme://host[:port])`);
    if (mode === "production" && u.protocol !== "https:") throw new ConfigError(`CORS origin ${o} must be https in production`);
  }

  const thornodeBases = list(str(env, "THORNODE_API_BASES")).map((b) => b.replace(/\/+$/, ""));
  const bases = thornodeBases.length ? thornodeBases : DEFAULT_THORNODE_BASES;
  for (const b of bases) {
    const u = new URL(b);
    if (u.protocol !== "https:" && !(mode === "dev" && (u.hostname === "localhost" || u.hostname === "127.0.0.1"))) {
      throw new ConfigError(`THORNode base must be https: ${b}`);
    }
  }

  const minPiconeros = uint(env, "MIN_PICONEROS", MIN_XMR_PICONEROS, MIN_XMR_PICONEROS);
  const maxPiconeros = uint(env, "MAX_PICONEROS", 100_000_000_000_000n, MIN_XMR_PICONEROS, 0xffffffffffffffffn);
  if (minPiconeros > maxPiconeros) throw new ConfigError("MIN_PICONEROS > MAX_PICONEROS");

  const maxDailyRune1e8 = uint(env, "MAX_DAILY_RUNE_1E8", 100_000_000n, 0n);
  const rawUntaggedCap = uint(
    env,
    "MAX_DAILY_UNTAGGED_RUNE_1E8",
    maxDailyRune1e8 < MAX_UNTAGGED_DAILY_RUNE_CAP_1E8 ? maxDailyRune1e8 : MAX_UNTAGGED_DAILY_RUNE_CAP_1E8,
    0n,
    MAX_UNTAGGED_DAILY_RUNE_CAP_1E8,
  );
  const maxDailyUntaggedRune1e8 = rawUntaggedCap < maxDailyRune1e8 ? rawUntaggedCap : maxDailyRune1e8;

  return {
    mode,
    mnemonic: required(env, "RELAY_MNEMONIC"),
    turnstileSecret: required(env, "TURNSTILE_SECRET"),
    devBypassToken,
    turnstileHostnames: list(str(env, "TURNSTILE_EXPECTED_HOSTNAMES")),
    turnstileAction: str(env, "TURNSTILE_EXPECTED_ACTION") ?? null,
    affiliate,
    affiliateBps,
    corsOrigins,
    thornodeBases: bases,
    chainId: str(env, "THOR_CHAIN_ID") ?? "thorchain-1",
    prefix: str(env, "THOR_PREFIX") ?? "thor",
    gasLimit: uint(env, "THOR_GAS_LIMIT", 600_000_000n, 1n),
    rateLimitMax: small(env, "RATE_LIMIT_MAX", 5, 1, 10_000),
    rateLimitWindowMs: small(env, "RATE_LIMIT_WINDOW_SECONDS", 600, 1, 86_400) * 1000,
    maxDailyRune1e8,
    maxDailyUntaggedRune1e8,
    deposit1e8: uint(env, "MEMOLESS_DEPOSIT_RUNE_1E8", 0n, 0n),
    nativeFeeFallback1e8: uint(env, "NATIVE_FEE_1E8_FALLBACK", 2_000_000n, 0n),
    memolessCostMultiplierBps: uint(env, "MEMOLESS_COST_MULTIPLIER_BPS", 40_000n, 10_000n),
    maxRegistrationCost1e8: uint(env, "MAX_REGISTRATION_COST_1E8", 20_000_000n, 1n),
    maxBodyBytes: small(env, "MAX_BODY_BYTES", 4096, 256, 65_536),
    minPiconeros,
    maxPiconeros,
    minTtlSeconds: small(env, "MIN_TTL_SECONDS", 1800, 0, 86_400),
    pollIntervalMs: small(env, "POLL_INTERVAL_MS", 3000, 0, 60_000),
    pollMaxAttempts: small(env, "POLL_MAX_ATTEMPTS", 20, 1, 200),
  };
}
