import { mkdtempSync, mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { REQUIRED_GITIGNORE_LINES } from "../src/secrets.ts";

/** A throwaway fake repo with an intact .gitignore, plus a secrets path outside it. */
export function tempEnv(): { root: string; repo: string; secrets: string } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "thor-bootstrap-test-")));
  const repo = join(root, "repo");
  mkdirSync(repo);
  writeFileSync(join(repo, ".gitignore"), ["/target", ...REQUIRED_GITIGNORE_LINES, ""].join("\n"));
  return { root, repo, secrets: join(root, "home", ".config", "xmr-sol-ptlc", "secrets") };
}

export const PIG_MNEMONIC = Array(23).fill("pig").join(" ") + " quick";
/** thornode test/regression/suites/swaps/affiliates-preferred-asset.yaml: owner == addr_thor_pig (mocknet prefix). */
export const PIG_TTHOR = "tthor1qk8c8sfrmfm0tkncs0zxeutc8v5mx3pjj07k4u";
