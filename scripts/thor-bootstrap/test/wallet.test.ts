import { chmodSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { fromBech32 } from "@cosmjs/encoding";
import { initWallets, deriveAddress, loadWallet, toStagenetAddress, withPrefix, assertMnemonic24 } from "../src/wallet.ts";
import { assertGitignoreIntact, assertOutsideRepo, openSecretsDir } from "../src/secrets.ts";
import { REPO_ROOT, DEFAULT_SECRETS_DIR } from "../src/constants.ts";
import { PIG_MNEMONIC, PIG_TTHOR, tempEnv } from "./helpers.ts";

const mode = (p: string) => statSync(p).mode & 0o777;

describe("derivation m/44'/931'/0'/0/0", () => {
  it("matches the upstream thornode regression fixture for the pig mnemonic", async () => {
    // Upstream derives with hd.Secp256k1.Derive()(mnemonic, "", cmd.THORChainHDPath) and mocknet prefix tthor.
    expect(await deriveAddress(PIG_MNEMONIC, "tthor")).toBe(PIG_TTHOR);
    const mainnet = await deriveAddress(PIG_MNEMONIC, "thor");
    expect(mainnet.startsWith("thor1")).toBe(true);
    expect(fromBech32(mainnet).data).toEqual(fromBech32(PIG_TTHOR).data);
    expect(toStagenetAddress(mainnet)).toBe(withPrefix(PIG_TTHOR, "sthor"));
    expect(toStagenetAddress(mainnet).startsWith("sthor1")).toBe(true);
  });
});

describe("init-wallets in a temp secrets dir", () => {
  it("creates two distinct 24-word wallets with 700/600 perms, idempotent, never overwrites", async () => {
    const env = tempEnv();
    const first = await initWallets({ secretsDir: env.secrets, repoRoot: env.repo });
    expect(first.map((r) => r.created)).toEqual([true, true]);
    expect(first[0]!.address).not.toBe(first[1]!.address);
    expect(mode(env.secrets)).toBe(0o700);
    expect(readdirSync(env.secrets).sort()).toEqual(["thor-owner.json", "thor-relay.json"]);
    for (const f of ["thor-owner.json", "thor-relay.json"]) {
      const p = join(env.secrets, f);
      expect(mode(p)).toBe(0o600);
      const w = JSON.parse(readFileSync(p, "utf8"));
      expect(Object.keys(w).sort()).toEqual(["address", "created_at", "hd_path", "mnemonic", "prefix"]);
      expect(w.hd_path).toBe("m/44'/931'/0'/0/0");
      assertMnemonic24(w.mnemonic);
      expect(await deriveAddress(w.mnemonic)).toBe(w.address);
      expect(w.address.startsWith("thor1")).toBe(true);
    }
    const before = readFileSync(join(env.secrets, "thor-owner.json"), "utf8");
    const second = await initWallets({ secretsDir: env.secrets, repoRoot: env.repo });
    expect(second.map((r) => r.created)).toEqual([false, false]);
    expect(second.map((r) => r.address)).toEqual(first.map((r) => r.address));
    expect(readFileSync(join(env.secrets, "thor-owner.json"), "utf8")).toBe(before);
  });

  it("creates only the missing wallet", async () => {
    const env = tempEnv();
    const first = await initWallets({ secretsDir: env.secrets, repoRoot: env.repo });
    const { rmSync } = await import("node:fs");
    rmSync(join(env.secrets, "thor-relay.json"));
    const second = await initWallets({ secretsDir: env.secrets, repoRoot: env.repo });
    expect(second[0]!.created).toBe(false);
    expect(second[0]!.address).toBe(first[0]!.address);
    expect(second[1]!.created).toBe(true);
  });

  it("refuses group/world-readable files and dirs on read", async () => {
    const env = tempEnv();
    await initWallets({ secretsDir: env.secrets, repoRoot: env.repo });
    const owner = join(env.secrets, "thor-owner.json");
    chmodSync(owner, 0o644);
    await expect(initWallets({ secretsDir: env.secrets, repoRoot: env.repo })).rejects.toThrow(/mode 644/);
    chmodSync(owner, 0o600);
    chmodSync(env.secrets, 0o755);
    await expect(initWallets({ secretsDir: env.secrets, repoRoot: env.repo })).rejects.toThrow(/mode 755/);
    chmodSync(env.secrets, 0o700);
    const ctx = openSecretsDir({ dir: env.secrets, create: false, repoRoot: env.repo });
    expect((await loadWallet(ctx, "owner")).address.startsWith("thor1")).toBe(true);
  });

  it("refuses a tampered wallet file (address mismatch)", async () => {
    const env = tempEnv();
    await initWallets({ secretsDir: env.secrets, repoRoot: env.repo });
    const p = join(env.secrets, "thor-owner.json");
    const w = JSON.parse(readFileSync(p, "utf8"));
    w.address = await deriveAddress(PIG_MNEMONIC);
    chmodSync(p, 0o600);
    writeFileSync(p, JSON.stringify(w));
    await expect(initWallets({ secretsDir: env.secrets, repoRoot: env.repo })).rejects.toThrow(/address mismatch/);
  });
});

describe("secrets-dir guardrails", () => {
  it("refuses a secrets dir inside the (fake) repo, and creates nothing", async () => {
    const env = tempEnv();
    const inside = join(env.repo, "secrets");
    await expect(initWallets({ secretsDir: inside, repoRoot: env.repo })).rejects.toThrow(/inside the repo/);
    expect(existsSync(inside)).toBe(false);
  });

  it("refuses a secrets dir that reaches the repo through a symlink", async () => {
    const env = tempEnv();
    mkdirSync(join(env.repo, "hidden"));
    symlinkSync(join(env.repo, "hidden"), join(env.root, "link"));
    await expect(initWallets({ secretsDir: join(env.root, "link", "secrets"), repoRoot: env.repo })).rejects.toThrow(/inside the repo/);
    expect(existsSync(join(env.repo, "hidden", "secrets"))).toBe(false);
  });

  it("refuses any path inside the REAL repo (checked before anything is created)", () => {
    expect(() => assertOutsideRepo(join(REPO_ROOT, "scripts", "thor-bootstrap", "secrets"))).toThrow(/inside the repo/);
    expect(() => assertOutsideRepo(REPO_ROOT)).toThrow(/inside the repo/);
    expect(() => assertOutsideRepo(DEFAULT_SECRETS_DIR)).not.toThrow();
  });

  it("refuses relative secrets paths", async () => {
    const env = tempEnv();
    await expect(initWallets({ secretsDir: "relative/secrets", repoRoot: env.repo })).rejects.toThrow(/absolute/);
  });

  it("refuses to run when the repo .gitignore is missing entries or re-includes them", async () => {
    const env = tempEnv();
    const gi = join(env.repo, ".gitignore");
    const orig = readFileSync(gi, "utf8");
    writeFileSync(gi, orig.replace("thor-owner.json\n", ""));
    await expect(initWallets({ secretsDir: env.secrets, repoRoot: env.repo })).rejects.toThrow(/missing required entries: thor-owner.json/);
    writeFileSync(gi, orig + "!thor-relay.json\n");
    await expect(initWallets({ secretsDir: env.secrets, repoRoot: env.repo })).rejects.toThrow(/re-includes/);
    expect(existsSync(env.secrets)).toBe(false);
  });

  it("the real repo .gitignore is intact", () => {
    expect(() => assertGitignoreIntact(REPO_ROOT)).not.toThrow();
  });
});
