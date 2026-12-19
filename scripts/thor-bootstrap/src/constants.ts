// Fixed protocol and safety constants. Sources for every protocol value are in SOURCES.md.

import { homedir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

/** Hard cap for bridge-sol-to-rune: 0.40 SOL. Anything above fails, dry-run included. */
export const MAX_SOL_BRIDGE = 400_000_000n; // lamports

export const LAMPORTS_PER_SOL = 1_000_000_000n;
export const THOR_ONE = 100_000_000n; // 1e8 base units per RUNE / per THORChain-normalised asset

/** thornode cmd/constants.go THORChainHDPath */
export const THOR_HD_PATH = "m/44'/931'/0'/0/0";
export const THOR_PREFIX = "thor";
export const STAGENET_PREFIX = "sthor";
export const MAINNET_CHAIN_ID = "thorchain-1";

/** thornode constants.MaxMemoSize */
export const MAX_MEMO_BYTES = 250;

/** bifrost/pkg/chainclients/solana/types/program_id.go MemoProgramID */
export const SPL_MEMO_PROGRAM_ID = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";

/** Base URL fallback list for the THORNode REST API (order matters). */
export const DEFAULT_THORNODE_BASES = [
  "https://gateway.liquify.com/chain/thorchain_api",
  "https://rest.cosmos.directory/thorchain",
];
export const DEFAULT_SOLANA_RPC = "https://api.mainnet-beta.solana.com";

/** Solana base fee per signature (lamports). */
export const SOL_BASE_FEE_PER_SIG = 5_000n;
/** Rent-exempt minimum for a 0-data system account (lamports). */
export const SOL_RENT_EXEMPT_MIN = 890_880n;

/** Gas limit put in AuthInfo. THORChain runs txs on an infinite gas meter (x/thorchain/ante.go
 * InfiniteGasDecorator) and consensus max_gas is -1; the native fee is deducted by the ante handler. */
export const THOR_GAS_LIMIT = 600_000_000;

export const SRC_DIR = dirname(fileURLToPath(import.meta.url));
/** scripts/thor-bootstrap */
export const PACKAGE_DIR = resolve(SRC_DIR, "..");
/** Repo root: scripts/thor-bootstrap/../.. */
export const REPO_ROOT = resolve(PACKAGE_DIR, "..", "..");

export const DEFAULT_SECRETS_DIR = join(homedir(), ".config", "xmr-sol-ptlc", "secrets");
export const SECRETS_DIR_ENV = "THOR_BOOTSTRAP_SECRETS_DIR";

export const OWNER_FILE = "thor-owner.json";
export const RELAY_FILE = "thor-relay.json";
