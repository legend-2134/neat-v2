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
}

export const THORNODE: Record<ThorNet, string[]> = {
  mainnet: ["https://thornode.ninerealms.com", "https://gateway.liquify.com/chain/thorchain_api"],
  stagenet: ["https://stagenet-thornode.ninerealms.com"],
};

const KEY = "xmr-sol-settings-v1";

export function defaults(): Settings {
  const bps = Number(import.meta.env.VITE_AFFILIATE_BPS ?? "0");
  return {
    thorNet: "mainnet",
    solanaRpc: "https://api.mainnet-beta.solana.com",
    moneroLws: "",
    moneroNode: "",
    affiliate: import.meta.env.VITE_AFFILIATE_THORNAME ?? "",
    affiliateBps: Number.isInteger(bps) && bps >= 0 && bps <= 1000 ? bps : 0,
    memolessRelay: import.meta.env.VITE_MEMOLESS_RELAY_URL ?? "",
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
