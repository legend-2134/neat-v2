// BIP-39 wallets for THORChain: 24 words, HD path m/44'/931'/0'/0/0, bech32 prefix thor/sthor.

import { generateMnemonic, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { DirectSecp256k1HdWallet } from "@cosmjs/proto-signing";
import { stringToPath } from "@cosmjs/crypto";
import { fromBech32, toBech32 } from "@cosmjs/encoding";
import { OWNER_FILE, RELAY_FILE, STAGENET_PREFIX, THOR_HD_PATH, THOR_PREFIX } from "./constants.ts";
import {
  openSecretsDir,
  readSecretFile,
  secretFileExists,
  writeSecretFileExclusive,
  type SecretsContext,
} from "./secrets.ts";

export type WalletRole = "owner" | "relay";
export const ROLE_FILES: Record<WalletRole, string> = { owner: OWNER_FILE, relay: RELAY_FILE };

export interface WalletFile {
  mnemonic: string;
  address: string;
  created_at: string;
  hd_path: string;
  prefix: string;
}

export function new24WordMnemonic(): string {
  return generateMnemonic(wordlist, 256);
}

export function assertMnemonic24(m: string): void {
  if (m.trim().split(/\s+/).length !== 24) throw new Error("mnemonic must be 24 words");
  if (!validateMnemonic(m, wordlist)) throw new Error("mnemonic failed BIP-39 checksum");
}

export async function hdWallet(mnemonic: string, prefix: string = THOR_PREFIX): Promise<DirectSecp256k1HdWallet> {
  return DirectSecp256k1HdWallet.fromMnemonic(mnemonic, { hdPaths: [stringToPath(THOR_HD_PATH)], prefix });
}

export async function deriveAddress(mnemonic: string, prefix: string = THOR_PREFIX): Promise<string> {
  const w = await hdWallet(mnemonic, prefix);
  const [acct] = await w.getAccounts();
  if (!acct) throw new Error("no account derived");
  return acct.address;
}

/** Re-encode a THORChain address under another prefix (e.g. thor -> sthor for stagenet). */
export function withPrefix(address: string, prefix: string): string {
  const { data } = fromBech32(address);
  return toBech32(prefix, data);
}
export const toStagenetAddress = (a: string): string => withPrefix(a, STAGENET_PREFIX);

export function isThorAddress(a: string, prefix: string = THOR_PREFIX): boolean {
  try {
    const d = fromBech32(a);
    return d.prefix === prefix && d.data.length === 20;
  } catch {
    return false;
  }
}

export function parseWalletFile(json: string): WalletFile {
  const w = JSON.parse(json) as Partial<WalletFile>;
  if (typeof w.mnemonic !== "string" || typeof w.address !== "string" || typeof w.created_at !== "string") {
    throw new Error("wallet file is malformed");
  }
  return {
    mnemonic: w.mnemonic,
    address: w.address,
    created_at: w.created_at,
    hd_path: w.hd_path ?? THOR_HD_PATH,
    prefix: w.prefix ?? THOR_PREFIX,
  };
}

/** Load a wallet and verify its stored address matches re-derivation. */
export async function loadWallet(ctx: SecretsContext, role: WalletRole): Promise<WalletFile> {
  const w = parseWalletFile(readSecretFile(ctx, ROLE_FILES[role]));
  if (w.hd_path !== THOR_HD_PATH) throw new Error(`${role} wallet has unexpected hd_path ${w.hd_path}`);
  assertMnemonic24(w.mnemonic);
  const derived = await deriveAddress(w.mnemonic, w.prefix);
  if (derived !== w.address) throw new Error(`${role} wallet address mismatch: file ${w.address} derived ${derived}`);
  return w;
}

export interface InitResult {
  role: WalletRole;
  address: string;
  created: boolean;
  path: string;
  /** Only populated for the caller to print when --show-backup is set. */
  mnemonic: string;
}

/** Idempotent: creates missing wallets, never overwrites existing ones. */
export async function initWallets(opts: { secretsDir?: string; repoRoot?: string; prefix?: string }): Promise<InitResult[]> {
  const ctx = openSecretsDir({ dir: opts.secretsDir, create: true, repoRoot: opts.repoRoot });
  const prefix = opts.prefix ?? THOR_PREFIX;
  const out: InitResult[] = [];
  for (const role of ["owner", "relay"] as const) {
    const file = ROLE_FILES[role];
    const path = `${ctx.dir}/${file}`;
    if (secretFileExists(ctx, file)) {
      const w = await loadWallet(ctx, role);
      out.push({ role, address: w.address, created: false, path, mnemonic: w.mnemonic });
      continue;
    }
    const mnemonic = new24WordMnemonic();
    const address = await deriveAddress(mnemonic, prefix);
    const body: WalletFile = { mnemonic, address, created_at: new Date().toISOString(), hd_path: THOR_HD_PATH, prefix };
    writeSecretFileExclusive(ctx, file, JSON.stringify(body, null, 2) + "\n");
    out.push({ role, address, created: true, path, mnemonic });
  }
  if (out[0] && out[1] && out[0].address === out[1].address) throw new Error("owner and relay wallets are identical");
  return out;
}
