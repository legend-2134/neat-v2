// Privacy pool registry for the Advanced router.
// Adding a pool = adding ONE object to PRIVACY_POOLS. Only pools with `action.kind === "route"`
// and at least one output can execute; everything else renders as a link-out or roadmap slot.

import {
  DEFAULT_SAPPHIRE_JOB_QUEUE,
  DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
  DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
  DEFAULT_XMR_ROFL_RELAY_URL,
  DEFAULT_ZEC_ROFL_RELAY_URL,
  NEAT_BURN_COLLECTOR_SOL,
  NEAT_SBF_FEE_ROUTER_PROGRAM,
} from "../v2/config";
import { HELIUS_SPR_PROGRAM_ID } from "../v2/helius-ring";

/** Same values as `Mode` in redesign/main.ts. */
export type RouteMode = "send" | "zec" | "xmr" | "xmr-send" | "railgun" | "helius-unlink" | "helius-shield";
export type PoolStatus = "live" | "beta" | "legacy" | "soon";

export interface PoolOutput {
  id: string;
  label: string;
  asset: "SOL" | "ZEC" | "XMR";
  icon: string;
  mode: RouteMode;
  multiWallet: boolean;
  eta: string;
}

export interface PoolEnclave {
  id: string;
  relayUrl: string;
  jobQueue: string;
}

export type PoolAction =
  | { kind: "route" }
  | { kind: "link"; href: string; label: string }
  | { kind: "roadmap"; label: string };

export interface PrivacyPoolSpec {
  id: string;
  name: string;
  /** Short sub-line under the name. */
  network: string;
  status: PoolStatus;
  /** Long status text shown in the workbench title. */
  badge: string;
  /** Liquidity / anonymity class. */
  anonymity: string;
  /** Cryptography pill. */
  crypto: string;
  /** Shows the "PQE ML-KEM-768" pill. */
  pqe: boolean;
  enclave: PoolEnclave | null;
  fee: string;
  /** Empty when not applicable. */
  feeSplit: string;
  summary: string;
  facts: readonly string[];
  outputs: readonly PoolOutput[];
  action: PoolAction;
  /** Icon path, or "" to render the monogram. */
  icon: string;
  monogram: string;
}

export const ENVELOPE_BYTES = 4096;
export const RAILGUN_BURNED_ADMIN = "0xD6325BE49C5229aaF4FC4d949E7c3022d4A42eC3";
export const LEAN_PROOFS = {
  count: 35,
  href: "https://github.com/legend-2134/neat-v2/tree/feat/v2-one-click/formal/NeatV2",
} as const;
export const SECURITY_TXT_HREF = "/.well-known/security.txt";
export const SOLSCAN_ACCOUNT = (a: string) => `https://solscan.io/account/${a}`;
export const OASIS_ADDRESS = (a: string) => `https://explorer.oasis.io/mainnet/sapphire/address/${a}`;
export const ARBISCAN_ADDRESS = (a: string) => `https://arbiscan.io/address/${a}`;

const ROADMAP: PoolAction = { kind: "roadmap", label: "Not live yet" };

export const PRIVACY_POOLS: readonly PrivacyPoolSpec[] = [
  {
    id: "zcash-ironwood",
    name: "Zcash Ironwood",
    network: "Orchard shielded pool",
    status: "live",
    badge: "Live · Recommended",
    anonymity: "$4B+ shielded pool",
    crypto: "Orchard Halo 2",
    pqe: true,
    enclave: { id: "m374", relayUrl: DEFAULT_ZEC_ROFL_RELAY_URL, jobQueue: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE },
    fee: "0.50% immutable SBF fee",
    feeSplit: "0.25% Treasury + 0.25% $Neat auto\u2011burn",
    summary:
      "Halo 2 hiding with direct Orchard → t1 exits, sealed and executed inside an attested Intel TDX enclave.",
    facts: [
      "Halo 2 · no trusted setup, quantum-resistant hiding",
      "Direct Orchard → t1 exits",
      "ML-KEM-768 + X25519 sealed job envelopes",
      "Immutable SBF fee router · 50% auto-burns $Neat",
    ],
    outputs: [
      {
        id: "private-sol",
        label: "Private SOL",
        asset: "SOL",
        icon: "/i/sol.png",
        mode: "send",
        multiWallet: true,
        eta: "30–90 min",
      },
      {
        id: "shielded-zec",
        label: "Shielded ZEC",
        asset: "ZEC",
        icon: "/i/zec.svg",
        mode: "zec",
        multiWallet: false,
        eta: "~3 min",
      },
    ],
    action: { kind: "route" },
    icon: "/i/zec.svg",
    monogram: "Z",
  },
  {
    id: "monero",
    name: "Monero",
    network: "RingCT · BasicSwap P2P",
    status: "live",
    badge: "Live · P2P Atomic",
    anonymity: "Network-wide ring privacy",
    crypto: "RingCT PTLC",
    pqe: true,
    enclave: { id: "m372", relayUrl: DEFAULT_XMR_ROFL_RELAY_URL, jobQueue: DEFAULT_SAPPHIRE_XMR_JOB_QUEUE },
    fee: "0.50% immutable SBF fee + P2P",
    feeSplit: "0.25% Treasury + 0.25% $Neat auto\u2011burn",
    summary:
      "Decentralized LTC ↔ XMR atomic PTLC swaps with on-chain Monero subaddress churn inside Intel TDX — Private SOL or native Monero exits.",
    facts: [
      "Decentralized LTC ↔ XMR atomic PTLC (both ways)",
      "On-chain Monero RingCT subaddress churn for Private SOL",
      "ML-KEM-768 + X25519 sealed job envelopes",
      "Immutable SBF fee router · 50% auto-burns $Neat",
    ],
    outputs: [
      {
        id: "xmr-private-sol",
        label: "Private SOL",
        asset: "SOL",
        icon: "/i/sol.png",
        mode: "xmr-send",
        multiWallet: false,
        eta: "60–120 min",
      },
      {
        id: "xmr",
        label: "Monero XMR",
        asset: "XMR",
        icon: "/i/xmr.png",
        mode: "xmr",
        multiWallet: false,
        eta: "35–45 min",
      },
    ],
    action: { kind: "route" },
    icon: "/i/xmr.png",
    monogram: "M",
  },
  {
    id: "railgun",
    name: "Railgun",
    network: "Arbitrum ZK pool",
    status: "live",
    badge: "Live · Burned Admin",
    anonymity: "Arbitrum shielded pool",
    crypto: "Groth16 ZK",
    pqe: false,
    enclave: {
      id: "m369/m370",
      relayUrl: "https://p8080.m369.opf-mainnet-rofl-55.rofl.app",
      jobQueue: DEFAULT_SAPPHIRE_JOB_QUEUE,
    },
    fee: "0.30% protocol fee + bridge",
    feeSplit: "0.15% Treasury + 0.15% $Neat burn · ROFL admin burned",
    summary:
      "Arbitrum Groth16 shielded pool inside dual attested Intel TDX replicas (m369/m370) with permanently burned ROFL admin — survived Bounty #1 uncracked.",
    facts: [
      "Groth16 ZK proofs on Arbitrum One",
      "ROFL admin permanently burned · 0xD632…2eC3",
      "Multi-leg randomized exits + 1–8 wallet splits",
      "Survived live public tracing bounty uncracked",
    ],
    outputs: [
      {
        id: "railgun-private-sol",
        label: "Private SOL",
        asset: "SOL",
        icon: "/i/sol.png",
        mode: "railgun",
        multiWallet: true,
        eta: "15–45 min",
      },
    ],
    action: { kind: "route" },
    icon: "",
    monogram: "R",
  },
  {
    id: "helius-rings",
    name: "Helius Privacy Rings",
    network: "Native Solana Groth16",
    status: "live",
    badge: "Live · Native Solana",
    anonymity: "Confidential balances · Unlink via Zcash",
    crypto: "Groth16 Ring",
    pqe: true,
    enclave: { id: "m374", relayUrl: DEFAULT_ZEC_ROFL_RELAY_URL, jobQueue: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE },
    fee: "0.50% immutable SBF fee",
    feeSplit: "0.25% Treasury + 0.25% $Neat auto\u2011burn",
    summary:
      "Unlink + Shield routes through Zcash Ironwood (8–24h recommended dwell) to sever your wallet before shielding into a Helius Privacy Ring. Direct Shield deposits in ~400ms (deposit amount & wallets visible on entry; post-deposit balances & Ring transfers are confidential).",
    facts: [
      "Unlink + Shield: Zcash Ironwood unlinking + 2-RPC TDX registry verification",
      "Direct Shield: ~400ms atomic Solana deposit (entry public, post-deposit transfers confidential)",
      "Zero browser IP → destination RPC lookup on Unlink + Shield",
      "Immutable SBF fee router · 50% auto-burns $Neat",
    ],
    outputs: [
      {
        id: "helius-unlink-shield",
        label: "Unlink + Shield",
        asset: "SOL",
        icon: "/i/sol.png",
        mode: "helius-unlink",
        multiWallet: false,
        eta: "8–24 hrs",
      },
      {
        id: "helius-direct-shield",
        label: "Direct Shield",
        asset: "SOL",
        icon: "/i/sol.png",
        mode: "helius-shield",
        multiWallet: false,
        eta: "~400ms",
      },
    ],
    action: { kind: "route" },
    icon: "",
    monogram: "H",
  },
  {
    id: "namada",
    name: "Namada",
    network: "MASP",
    status: "soon",
    badge: "Coming soon",
    anonymity: "Unified multi-asset set",
    crypto: "MASP",
    pqe: false,
    enclave: null,
    fee: "—",
    feeSplit: "",
    summary: "Multi-Asset Shielded Pool: IBC assets share one unified anonymity set.",
    facts: ["Multi-Asset Shielded Pool (MASP)", "IBC assets in one anonymity set", "Cross-asset shielded transfers"],
    outputs: [],
    action: ROADMAP,
    icon: "",
    monogram: "N",
  },
  {
    id: "aztec",
    name: "Aztec",
    network: "Private Ethereum L2",
    status: "soon",
    badge: "Coming soon",
    anonymity: "Private L2 state",
    crypto: "Noir ZK",
    pqe: false,
    enclave: null,
    fee: "—",
    feeSplit: "",
    summary: "Private Ethereum L2 with shielded execution and private DeFi routing.",
    facts: ["Noir zero-knowledge circuits", "Shielded execution on an Ethereum L2", "Private DeFi routing"],
    outputs: [],
    action: ROADMAP,
    icon: "",
    monogram: "A",
  },
  {
    id: "privacy-pools",
    name: "0xbow Privacy Pools",
    network: "EVM association sets",
    status: "soon",
    badge: "Coming soon",
    anonymity: "Association-set pools",
    crypto: "Association sets",
    pqe: false,
    enclave: null,
    fee: "—",
    feeSplit: "",
    summary:
      "Compliance-friendly EVM shielded pools: prove membership in an association set without revealing your deposit.",
    facts: ["Association-set membership proofs", "EVM shielded deposits and withdrawals", "Compliance-friendly exits"],
    outputs: [],
    action: ROADMAP,
    icon: "",
    monogram: "0x",
  },
];

export interface VerifiedContract {
  label: string;
  address: string;
  href: string;
}

export const VERIFIED_CONTRACTS: readonly VerifiedContract[] = [
  { label: "SBF fee router", address: NEAT_SBF_FEE_ROUTER_PROGRAM, href: SOLSCAN_ACCOUNT(NEAT_SBF_FEE_ROUTER_PROGRAM) },
  { label: "$Neat burn collector", address: NEAT_BURN_COLLECTOR_SOL, href: SOLSCAN_ACCOUNT(NEAT_BURN_COLLECTOR_SOL) },
  {
    label: "Zcash job queue · Sapphire",
    address: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
    href: OASIS_ADDRESS(DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE),
  },
  {
    label: "Monero job queue · Sapphire",
    address: DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
    href: OASIS_ADDRESS(DEFAULT_SAPPHIRE_XMR_JOB_QUEUE),
  },
  { label: "Railgun job queue · Sapphire (burned admin)", address: RAILGUN_BURNED_ADMIN, href: OASIS_ADDRESS(RAILGUN_BURNED_ADMIN) },
  { label: "Helius Privacy Rings · Solana", address: HELIUS_SPR_PROGRAM_ID, href: SOLSCAN_ACCOUNT(HELIUS_SPR_PROGRAM_ID) },
];

export function getPool(id: string): PrivacyPoolSpec | undefined {
  return PRIVACY_POOLS.find((p) => p.id === id);
}

export function isRoutable(p: PrivacyPoolSpec): boolean {
  return p.action.kind === "route" && p.outputs.length > 0;
}

export function poolForMode(mode: RouteMode): PrivacyPoolSpec {
  const p = PRIVACY_POOLS.find((x) => isRoutable(x) && x.outputs.some((o) => o.mode === mode));
  if (!p) throw new Error(`No routable privacy pool for mode ${mode}`);
  return p;
}

export function statusShort(s: PoolStatus): string {
  return s === "live" ? "Live" : s === "beta" ? "Beta" : s === "legacy" ? "Legacy" : "Soon";
}

export function shortHex(s: string, head = 6, tail = 4): string {
  return s.length > head + tail + 1 ? `${s.slice(0, head)}…${s.slice(-tail)}` : s;
}
