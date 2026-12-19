// Cloudflare Turnstile server-side verification (siteverify).
// https://developers.cloudflare.com/turnstile/get-started/server-side-validation/

import type { FetchFn } from "./thornode.ts";
import { RelayError } from "./errors.ts";
import { timingSafeEqualStr } from "./bytes.ts";

export const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export interface TurnstileConfig {
  secret: string;
  expectedHostnames: string[];
  expectedAction: string | null;
  /** Only ever non-null when RELAY_MODE=dev AND TURNSTILE_DEV_BYPASS=1 (enforced in config). */
  devBypassToken: string | null;
}

export async function verifyTurnstile(cfg: TurnstileConfig, token: string, ip: string | null, fetchFn: FetchFn): Promise<void> {
  if (typeof token !== "string" || token.length === 0 || token.length > 2048) {
    throw new RelayError(403, "turnstile_failed", "missing or malformed turnstile_token");
  }
  if (cfg.devBypassToken !== null && timingSafeEqualStr(token, cfg.devBypassToken)) return;

  const form = new FormData();
  form.append("secret", cfg.secret);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);
  let body: { success?: boolean; hostname?: string; action?: string; "error-codes"?: string[] };
  try {
    const res = await fetchFn(SITEVERIFY_URL, { method: "POST", body: form });
    body = (await res.json()) as typeof body;
  } catch {
    throw new RelayError(503, "turnstile_unavailable", "could not reach Turnstile siteverify");
  }
  if (body.success !== true) {
    throw new RelayError(403, "turnstile_failed", `Turnstile verification failed (${(body["error-codes"] ?? []).join(",") || "unknown"})`);
  }
  if (cfg.expectedHostnames.length > 0 && !cfg.expectedHostnames.includes(body.hostname ?? "")) {
    throw new RelayError(403, "turnstile_failed", "Turnstile token was issued for another hostname");
  }
  if (cfg.expectedAction !== null && body.action !== cfg.expectedAction) {
    throw new RelayError(403, "turnstile_failed", "Turnstile token was issued for another action");
  }
}
