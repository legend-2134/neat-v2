// User settings. The Monero LWS / node URL is deliberately a separate field from the
// Solana RPC URL so view-key queries never share an endpoint with wallet telemetry.

export type ThorNet = "mainnet" | "stagenet";

export interface Settings {
  thorNet: ThorNet;
  solanaRpc: string;
  moneroLws: string;
  /** The user's own monerod (JSON-RPC) for ring members, fees and broadcast. */
  moneroNode: string;
  affiliate: string;
  affiliateBps: number;
  /** Optional memoless registration relay (POST {base}/v1/memoless/register). */
  memolessRelay: string;
  /** P2P OTC board base URL (routes under {base}/api/otc). Empty = OTC rail off. */
  otcBoard: string;
}

export const THORNODE: Record<ThorNet, string[]> = {
  mainnet: [
    "https://gateway.liquify.com/chain/thorchain_api",
    "https://rest.cosmos.directory/thorchain",
  ],
  stagenet: [],
};

/** Verified public HTTPS + CORS Monero nodes (mainnet default + stagenet preset). */
export const DEFAULT_MONERO_MAINNET_NODE = "https://node.sethforprivacy.com";
export const MONERO_STAGENET_NODE_PRESET = "https://stagenet.xmr.kernal.eu:38089";

export const DEFAULT_MEMOLESS_RELAY_URL = "https://neat-memoless-relay.neat-xmr.workers.dev";
export const DEFAULT_XMR_PTLC_PROGRAM_ID = "69SqWpCE3NTdFzAQ7hrJrtADp8akAPhasDpCXs7FLK8c";

export const DEFAULT_AFFILIATE_THORNAME = "neat";
export const DEFAULT_AFFILIATE_BPS = 30;

const KEY = "xmr-sol-settings-v1";

function defaultOtcBoard(): string {
  if (import.meta.env.VITE_OTC_BOARD_URL) return import.meta.env.VITE_OTC_BOARD_URL;
  if (typeof location !== "undefined" && (location.protocol === "https:" || location.protocol === "http:")) {
    return location.origin;
  }
  return "";
}

export const DEFAULT_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com";

export function defaults(): Settings {
  const bps = Number(import.meta.env.VITE_AFFILIATE_BPS ?? String(DEFAULT_AFFILIATE_BPS));
  return {
    thorNet: "mainnet",
    solanaRpc: import.meta.env.VITE_SOLANA_RPC_URL || DEFAULT_SOLANA_RPC_URL,
    moneroLws: "",
    moneroNode: import.meta.env.VITE_MONERO_NODE ?? DEFAULT_MONERO_MAINNET_NODE,
    affiliate: import.meta.env.VITE_AFFILIATE_THORNAME ?? DEFAULT_AFFILIATE_THORNAME,
    affiliateBps: Number.isInteger(bps) && bps >= 0 && bps <= 1000 ? bps : 0,
    memolessRelay: import.meta.env.VITE_MEMOLESS_RELAY_URL ?? DEFAULT_MEMOLESS_RELAY_URL,
    otcBoard: defaultOtcBoard(),
  };
}

export function sameHost(a: string, b: string): boolean {
  try {
    return new URL(a).host.toLowerCase() === new URL(b).host.toLowerCase();
  } catch {
    return false;
  }
}

/** Validates settings; returns an error message or null. */
export function validate(s: Settings): string | null {
  if (s.moneroLws && sameHost(s.moneroLws, s.solanaRpc)) return "Monero LWS/node URL must not share a host with the Solana RPC URL.";
  if (s.moneroNode && sameHost(s.moneroNode, s.solanaRpc)) return "Monero node URL must not share a host with the Solana RPC URL.";
  if (s.otcBoard) {
    try {
      const u = new URL(s.otcBoard);
      const local = u.hostname === "localhost" || u.hostname === "127.0.0.1";
      if (u.protocol !== "https:" && !(local && u.protocol === "http:")) return "OTC board URL must be https (http only for localhost).";
    } catch {
      return "OTC board URL is not a valid URL.";
    }
  }
  if (!Number.isInteger(s.affiliateBps) || s.affiliateBps < 0 || s.affiliateBps > 1000) return "Affiliate bps must be 0–1000.";
  return null;
}

export function load(): Settings {
  try {
    const raw = localStorage.getItem(KEY);
    return raw ? { ...defaults(), ...JSON.parse(raw) } : defaults();
  } catch {
    return defaults();
  }
}

export function save(s: Settings): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(s));
  } catch {
    /* private mode: settings stay in memory */
  }
}
