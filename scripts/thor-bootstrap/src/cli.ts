#!/usr/bin/env -S npx tsx
// thor-bootstrap CLI. Every command that can move funds is DRY-RUN unless --execute is passed.

import { parseArgs } from "node:util";
import { realpathSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_SOLANA_RPC, MAX_SOL_BRIDGE, THOR_PREFIX } from "./constants.ts";
import { lamportsToSolString } from "./amounts.ts";
import { openSecretsDir } from "./secrets.ts";
import { Thornode, parseBases } from "./thornode.ts";
import { initWallets, isThorAddress, loadWallet, toStagenetAddress, type WalletRole } from "./wallet.ts";
import { checkName, renderCheckName } from "./commands/checkName.ts";
import { bridgeSolToRune } from "./commands/bridge.ts";
import { registerThorname } from "./commands/register.ts";
import { writePublicEnv } from "./commands/public.ts";

const USAGE = `thor-bootstrap <command> [options]

Commands:
  init-wallets [--show-backup]
      Create thor-owner.json and thor-relay.json (24-word BIP-39, m/44'/931'/0'/0/0) in the
      secrets dir if missing. Never overwrites. Prints only thor1 addresses (mnemonics only
      with --show-backup).
  check-name <NAME>
      Report whether a THORName is available or who owns it.
  bridge-sol-to-rune --amount-sol <X> (--sol-keypair <PATH> | --sol-pubkey <PUBKEY>)
                     [--rpc <URL>] [--offline-sol] [--owner-address <thor1>] [--execute]
      Swap SOL -> RUNE to thor-owner. Hard cap ${lamportsToSolString(MAX_SOL_BRIDGE)} SOL. Dry-run unless --execute.
  register-thorname --name <NAME> --sol-payout <SOL_PUBKEY> [--years 2] [--multiplier 50]
                    [--relay-fund-rune 15] [--thor-alias-rune 0] [--spec-amount]
                    [--owner-address <thor1> --relay-address <thor1>] [--write-public] [--execute]
      Register the THORName (SOL alias, preferred asset SOL.SOL, outbound fee multiplier),
      add the THOR alias, fund the relay. Dry-run unless --execute.
  write-public --name <NAME> [--owner-address <thor1> --relay-address <thor1>]
      Write VITE_AFFILIATE_THORNAME / THOR_OWNER_PUBADDR / THOR_RELAY_PUBADDR to <repo>/.env.example.
  stagenet-address <thor1...>
      Re-encode a thor1 address with the sthor prefix.

Global options:
  --thornode <URL[,URL...]>   THORNode API base(s), tried in order (env THORNODE_API).
                              Default: https://gateway.liquify.com/chain/thorchain_api,https://rest.cosmos.directory/thorchain
  --secrets-dir <ABS PATH>    Secrets dir (env THOR_BOOTSTRAP_SECRETS_DIR). Default ~/.config/xmr-sol-ptlc/secrets
`;

function out(s: string): void {
  process.stdout.write(s + "\n");
}

interface OwnerRelay {
  owner: string;
  relay?: string;
  ownerMnemonic?: string;
}

/** Resolve owner (and relay) addresses. Mnemonic only loaded when `needMnemonic`. */
async function resolveWallets(v: Record<string, unknown>, opts: { needMnemonic: boolean; requireSecrets: boolean; needRelay: boolean }): Promise<OwnerRelay> {
  const ownerFlag = v["owner-address"] as string | undefined;
  const relayFlag = v["relay-address"] as string | undefined;
  for (const [k, a] of [["--owner-address", ownerFlag], ["--relay-address", relayFlag]] as const) {
    if (a !== undefined && !isThorAddress(a, THOR_PREFIX)) throw new Error(`${k} ${a} is not a thor1 address`);
  }
  const useSecrets = opts.requireSecrets || opts.needMnemonic || ownerFlag === undefined || (opts.needRelay && relayFlag === undefined);
  if (!useSecrets) return { owner: ownerFlag!, relay: relayFlag };
  const ctx = openSecretsDir({ dir: v["secrets-dir"] as string | undefined, create: false });
  const load = async (role: WalletRole) => loadWallet(ctx, role);
  const ow = await load("owner");
  if (ownerFlag !== undefined && ownerFlag !== ow.address) throw new Error(`--owner-address does not match thor-owner.json (${ow.address})`);
  let relay = relayFlag;
  if (opts.needRelay) {
    const rw = await load("relay");
    if (relayFlag !== undefined && relayFlag !== rw.address) throw new Error(`--relay-address does not match thor-relay.json (${rw.address})`);
    relay = rw.address;
  }
  return { owner: ow.address, relay, ownerMnemonic: opts.needMnemonic ? ow.mnemonic : undefined };
}

function intOpt(v: unknown, name: string, dflt: number): number {
  if (v === undefined) return dflt;
  const s = String(v);
  if (!/^-?\d+$/.test(s)) throw new Error(`--${name} must be an integer`);
  return Number(s);
}

export async function main(argv: string[]): Promise<number> {
  const [cmd, ...rest] = argv;
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    out(USAGE);
    return cmd ? 0 : 1;
  }
  const { values: v, positionals } = parseArgs({
    args: rest,
    allowPositionals: true,
    strict: true,
    options: {
      "show-backup": { type: "boolean" },
      execute: { type: "boolean" },
      "secrets-dir": { type: "string" },
      thornode: { type: "string" },
      "sol-keypair": { type: "string" },
      "sol-pubkey": { type: "string" },
      "amount-sol": { type: "string" },
      rpc: { type: "string" },
      "offline-sol": { type: "boolean" },
      "owner-address": { type: "string" },
      "relay-address": { type: "string" },
      "tolerance-bps": { type: "string" },
      name: { type: "string" },
      "sol-payout": { type: "string" },
      years: { type: "string" },
      multiplier: { type: "string" },
      "relay-fund-rune": { type: "string" },
      "thor-alias-rune": { type: "string" },
      "spec-amount": { type: "boolean" },
      "write-public": { type: "boolean" },
      "chain-id": { type: "string" },
    },
  });
  const thornode = () => new Thornode({ bases: parseBases(v.thornode) });

  switch (cmd) {
    case "init-wallets": {
      const res = await initWallets({ secretsDir: v["secrets-dir"] });
      for (const r of res) out(`${r.role}: ${r.address} (${r.created ? "created" : "exists"}) ${r.path}`);
      if (v["show-backup"]) {
        out("\n*** BACKUP — write these down offline, then clear your terminal scrollback ***");
        for (const r of res) out(`${r.role} mnemonic: ${r.mnemonic}`);
      }
      return 0;
    }
    case "check-name": {
      const name = positionals[0] ?? v.name;
      if (!name) throw new Error("usage: check-name <NAME>");
      const t = thornode();
      const r = await checkName(name, t);
      out(renderCheckName(r, t.activeBase));
      return 0;
    }
    case "bridge-sol-to-rune": {
      if (!v["amount-sol"]) throw new Error("--amount-sol is required");
      const execute = v.execute === true;
      const w = await resolveWallets(v, { needMnemonic: false, requireSecrets: execute, needRelay: false });
      await bridgeSolToRune({
        amountSol: v["amount-sol"],
        solKeypair: v["sol-keypair"],
        solPubkey: v["sol-pubkey"],
        execute,
        rpc: v.rpc ?? DEFAULT_SOLANA_RPC,
        offlineSol: v["offline-sol"] === true,
        ownerAddress: w.owner,
        thornode: thornode(),
        toleranceBps: intOpt(v["tolerance-bps"], "tolerance-bps", 200),
      });
      return 0;
    }
    case "register-thorname": {
      if (!v.name || !v["sol-payout"]) throw new Error("--name and --sol-payout are required");
      const execute = v.execute === true;
      const w = await resolveWallets(v, { needMnemonic: execute, requireSecrets: execute, needRelay: true });
      await registerThorname({
        name: v.name,
        solPayout: v["sol-payout"],
        years: intOpt(v.years, "years", 2),
        multiplier: intOpt(v.multiplier, "multiplier", 50),
        relayFundRune: v["relay-fund-rune"] ?? "15",
        thorAliasRune: v["thor-alias-rune"] ?? "0",
        useSpecAmount: v["spec-amount"] === true,
        execute,
        ownerAddress: w.owner,
        relayAddress: w.relay!,
        ownerMnemonic: w.ownerMnemonic,
        thornode: thornode(),
        chainId: v["chain-id"],
      });
      if (v["write-public"]) {
        const p = writePublicEnv({ VITE_AFFILIATE_THORNAME: v.name, THOR_OWNER_PUBADDR: w.owner, THOR_RELAY_PUBADDR: w.relay! });
        out(`wrote public values to ${p}`);
      }
      return 0;
    }
    case "write-public": {
      if (!v.name) throw new Error("--name is required");
      const w = await resolveWallets(v, { needMnemonic: false, requireSecrets: false, needRelay: true });
      const p = writePublicEnv({ VITE_AFFILIATE_THORNAME: v.name, THOR_OWNER_PUBADDR: w.owner, THOR_RELAY_PUBADDR: w.relay! });
      out(`wrote public values to ${p}`);
      return 0;
    }
    case "stagenet-address": {
      const a = positionals[0];
      if (!a || !isThorAddress(a, THOR_PREFIX)) throw new Error("usage: stagenet-address <thor1...>");
      out(toStagenetAddress(a));
      return 0;
    }
    default:
      out(USAGE);
      throw new Error(`unknown command ${cmd}`);
  }
}

function isEntrypoint(): boolean {
  const a = process.argv[1];
  if (!a) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(a));
  } catch {
    return false;
  }
}
const isEntry = isEntrypoint();
if (isEntry) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e: unknown) => {
      process.stderr.write(`ERROR: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    },
  );
}
