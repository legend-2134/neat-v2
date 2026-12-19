// --write-public: write ONLY public values to the repo .env.example.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { REPO_ROOT, THOR_PREFIX } from "../constants.ts";
import { assertValidName } from "../name.ts";
import { isThorAddress } from "../wallet.ts";

export const ENV_EXAMPLE_PATH = join(REPO_ROOT, ".env.example");

export interface PublicValues {
  VITE_AFFILIATE_THORNAME: string;
  THOR_OWNER_PUBADDR: string;
  THOR_RELAY_PUBADDR: string;
  /** Affiliate fee for the web build, 0..1000 bps (default 30). */
  VITE_AFFILIATE_BPS?: string;
}

export const DEFAULT_AFFILIATE_BPS = 30;

/** Merge the public keys into the env file, preserving any other lines. Values are validated
 * so that nothing but a THORName and two thor1 addresses can ever be written. */
export function writePublicEnv(values: PublicValues, path: string = ENV_EXAMPLE_PATH): string {
  assertValidName(values.VITE_AFFILIATE_THORNAME);
  values = { ...values, VITE_AFFILIATE_BPS: values.VITE_AFFILIATE_BPS ?? String(DEFAULT_AFFILIATE_BPS) };
  if (!/^\d{1,4}$/.test(values.VITE_AFFILIATE_BPS!) || Number(values.VITE_AFFILIATE_BPS) > 1000) {
    throw new Error("VITE_AFFILIATE_BPS must be an integer 0..1000");
  }
  for (const k of ["THOR_OWNER_PUBADDR", "THOR_RELAY_PUBADDR"] as const) {
    if (!isThorAddress(values[k], THOR_PREFIX)) throw new Error(`${k} is not a thor1 address`);
  }
  const existing = existsSync(path) ? readFileSync(path, "utf8").split(/\r?\n/) : [];
  const keys = Object.keys(values) as Array<keyof PublicValues>;
  const kept = existing.filter(
    (l) => !keys.some((k) => l.startsWith(`${k}=`)) && !l.startsWith("# THORChain affiliate (public values only"),
  );
  while (kept.length && kept[kept.length - 1]!.trim() === "") kept.pop();
  const block = [
    "# THORChain affiliate (public values only; written by scripts/thor-bootstrap --write-public)",
    ...keys.map((k) => `${k}=${values[k]}`),
  ];
  const body = [...kept, ...(kept.length ? [""] : []), ...block, ""].join("\n");
  if (/\b([a-z]+\s+){11,}[a-z]+\b/.test(block.join("\n"))) throw new Error("refusing: output looks like it contains a mnemonic");
  writeFileSync(path, body, { mode: 0o644 });
  return path;
}
