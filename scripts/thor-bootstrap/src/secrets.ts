// Secrets directory handling. Secrets live ONLY outside the repo (default
// ~/.config/xmr-sol-ptlc/secrets), dir 0700, files 0600, never overwritten.

import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  writeSync,
  constants as fsc,
} from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { DEFAULT_SECRETS_DIR, REPO_ROOT, SECRETS_DIR_ENV } from "./constants.ts";

/** Lines the repo .gitignore must contain (added by this tool). Removing any of them, or adding
 * a negation that re-includes them, counts as weakening and makes the CLI refuse to run. */
export const REQUIRED_GITIGNORE_LINES = [
  "/scripts/thor-bootstrap/node_modules/",
  "thor-owner.json",
  "thor-relay.json",
  ".env",
];

export function resolveSecretsDir(flag?: string): string {
  const raw = flag ?? process.env[SECRETS_DIR_ENV] ?? DEFAULT_SECRETS_DIR;
  if (!isAbsolute(raw)) throw new Error(`secrets dir must be an absolute path: ${raw}`);
  return resolve(raw);
}

/** Resolve symlinks of the deepest existing ancestor so a symlink cannot smuggle the
 * secrets dir into the repo. */
export function realpathLoose(p: string): string {
  let cur = resolve(p);
  const tail: string[] = [];
  for (;;) {
    if (existsSync(cur)) {
      return join(realpathSync(cur), ...tail.reverse());
    }
    const parent = dirname(cur);
    if (parent === cur) return resolve(p);
    tail.push(cur.slice(parent.length + (parent.endsWith(sep) ? 0 : 1)));
    cur = parent;
  }
}

export function isInside(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/** Refuse a secrets dir that is inside the repo (directly or via symlinks). */
export function assertOutsideRepo(secretsDir: string, repoRoot: string = REPO_ROOT): void {
  const real = realpathLoose(secretsDir);
  const repoReal = realpathLoose(repoRoot);
  if (isInside(real, repoReal) || isInside(resolve(secretsDir), resolve(repoRoot))) {
    throw new Error(`REFUSING: secrets dir ${secretsDir} resolves inside the repo ${repoRoot}`);
  }
}

/** Refuse to run if the repo .gitignore is missing or weakened. */
export function assertGitignoreIntact(repoRoot: string = REPO_ROOT): void {
  const path = join(repoRoot, ".gitignore");
  if (!existsSync(path)) throw new Error(`REFUSING: ${path} is missing`);
  const lines = readFileSync(path, "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim());
  const missing = REQUIRED_GITIGNORE_LINES.filter((req) => !lines.includes(req));
  if (missing.length > 0) {
    throw new Error(`REFUSING: repo .gitignore is missing required entries: ${missing.join(", ")}`);
  }
  const negations = lines.filter(
    (l) =>
      l.startsWith("!") &&
      (/thor-(owner|relay)/.test(l) || /secrets/.test(l) || /^!\.env$/.test(l) || /^!\/?\*/.test(l)),
  );
  if (negations.length > 0) {
    throw new Error(`REFUSING: repo .gitignore re-includes protected paths: ${negations.join(", ")}`);
  }
}

function assertPrivateMode(path: string, kind: "dir" | "file"): void {
  const st = lstatSync(path);
  if (st.isSymbolicLink()) throw new Error(`REFUSING: ${path} is a symlink`);
  if (kind === "dir" && !st.isDirectory()) throw new Error(`REFUSING: ${path} is not a directory`);
  if (kind === "file" && !st.isFile()) throw new Error(`REFUSING: ${path} is not a regular file`);
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
    throw new Error(`REFUSING: ${path} is not owned by the current user`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(
      `REFUSING: ${path} has mode ${(st.mode & 0o777).toString(8)}; group/world access is not allowed (need ${kind === "dir" ? "700" : "600"})`,
    );
  }
}

export interface SecretsContext {
  dir: string;
}

/** Validate (and optionally create) the secrets dir. Runs all guardrails. */
export function openSecretsDir(opts: { dir?: string; create: boolean; repoRoot?: string }): SecretsContext {
  const repoRoot = opts.repoRoot ?? REPO_ROOT;
  const dir = resolveSecretsDir(opts.dir);
  assertGitignoreIntact(repoRoot);
  assertOutsideRepo(dir, repoRoot);
  if (!existsSync(dir)) {
    if (!opts.create) throw new Error(`secrets dir ${dir} does not exist (run init-wallets)`);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
    // Re-check after creation in case of a race with a symlink.
    assertOutsideRepo(dir, repoRoot);
  }
  assertPrivateMode(dir, "dir");
  return { dir };
}

/** Write a new secret file exclusively (never overwrites), 0600, fsynced. */
export function writeSecretFileExclusive(ctx: SecretsContext, name: string, contents: string): string {
  if (name.includes("/") || name.includes("\\") || name.startsWith(".")) throw new Error("bad secret file name");
  const path = join(ctx.dir, name);
  assertOutsideRepo(path);
  const fd = openSync(path, fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | (fsc.O_NOFOLLOW ?? 0), 0o600);
  try {
    writeSync(fd, contents);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  chmodSync(path, 0o600);
  assertPrivateMode(path, "file");
  return path;
}

export function secretFileExists(ctx: SecretsContext, name: string): boolean {
  return existsSync(join(ctx.dir, name));
}

/** Read a secret file after verifying dir + file permissions. */
export function readSecretFile(ctx: SecretsContext, name: string): string {
  assertPrivateMode(ctx.dir, "dir");
  const path = join(ctx.dir, name);
  assertPrivateMode(path, "file");
  return readFileSync(path, "utf8");
}
