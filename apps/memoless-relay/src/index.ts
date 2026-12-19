// Cloudflare Worker entry. Wires env -> config -> handler with the Durable Object limiter.

import { ConfigError, loadConfig, type Env } from "./config.ts";
import { createHandler } from "./handler.ts";
import { json } from "./http.ts";
import { DurableObjectLimits, type DurableObjectNamespaceLike } from "./limits.ts";
import { signerFromMnemonic } from "./wallet.ts";

export { RelayLimiter } from "./limits.ts";

export interface WorkerEnv extends Env {
  LIMITER: DurableObjectNamespaceLike;
}

const log = (event: string, fields: Record<string, string | number | boolean> = {}): void => {
  console.log(JSON.stringify({ event, ...fields }));
};

let cached: { env: WorkerEnv; handle: (req: Request) => Promise<Response> } | null = null;

function handlerFor(env: WorkerEnv): (req: Request) => Promise<Response> {
  if (cached && cached.env === env) return cached.handle;
  const config = loadConfig(env);
  if (!env.LIMITER) throw new ConfigError("LIMITER Durable Object binding is missing");
  const signer = signerFromMnemonic(config.mnemonic, config.prefix);
  const handle = createHandler({
    config,
    fetch: (input, init) => fetch(input, init),
    limits: new DurableObjectLimits(env.LIMITER),
    signer,
    log,
  });
  cached = { env, handle };
  log("relay_started", { mode: config.mode, address: signer.address, affiliate: config.affiliate });
  return handle;
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    let handle: (req: Request) => Promise<Response>;
    try {
      handle = handlerFor(env);
    } catch (e) {
      // Never include env values (mnemonic!) in the log line: ConfigError messages name keys only.
      log("relay_misconfigured", { reason: e instanceof ConfigError ? e.message : "signer initialisation failed" });
      return json(500, { error: "relay_misconfigured", message: "relay is not configured" });
    }
    return handle(request);
  },
};
