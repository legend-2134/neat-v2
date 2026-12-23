/// <reference types="vite/client" />
interface ImportMetaEnv {
  readonly VITE_AFFILIATE_THORNAME?: string;
  readonly VITE_AFFILIATE_BPS?: string;
  readonly VITE_XMR_PTLC_PROGRAM_ID?: string;
  readonly VITE_MEMOLESS_RELAY_URL?: string;
  readonly VITE_TURNSTILE_SITEKEY?: string;
  readonly VITE_OTC_BOARD_URL?: string;
  /** Monero network for P2P OTC locks: "mainnet" (default) | "stagenet". */
  readonly VITE_OTC_XMR_NETWORK?: string;
  /** Wallet Standard chain for OTC transactions: "solana:mainnet" (default) | "solana:devnet". */
  readonly VITE_SOLANA_CHAIN?: string;
  /** Optional Solana RPC URL override (defaults to same-origin /api/rpc in production). */
  readonly VITE_SOLANA_RPC_URL?: string;
  /** Optional Monero node URL override. */
  readonly VITE_MONERO_NODE?: string;
  /** Optional Neat on-chain Mayan SWIFT referrer fee payout addresses (EVM 0x... and Solana base58). */
  readonly VITE_NEAT_FEE_EVM_ADDRESS?: string;
  readonly VITE_NEAT_FEE_SOL_ADDRESS?: string;
  /** Neat v2 One-Click Consumer Rail contract & Oasis ROFL endpoints. */
  readonly VITE_ARB_EXIT_ROUTER?: string;
  readonly VITE_ARB_SHIELD_FACTORY?: string;
  readonly VITE_ETH_EXIT_ROUTER?: string;
  readonly VITE_ETH_SHIELD_FACTORY?: string;
  readonly VITE_SAPPHIRE_RPC_URL?: string;
  readonly VITE_SAPPHIRE_JOB_QUEUE?: string;
  readonly VITE_ROFL_APP_ID?: string;
  readonly VITE_ROFL_RELAY_URL?: string;
  readonly VITE_ROFL_RELAY_URLS?: string;
  readonly VITE_ROFL_X25519_PUBKEY_FALLBACK?: string;
  readonly VITE_COMPLIANCE_API_URL?: string;
  readonly VITE_LEG1_APP_FEE_BPS?: string;
}
interface ImportMeta {
  readonly env: ImportMetaEnv;
}
declare module "level-js" {
  export default class LevelJS {
    constructor(location: string);
  }
}
declare module "snarkjs" {
  export const groth16: {
    fullProve: (...args: unknown[]) => Promise<unknown>;
    verify: (...args: unknown[]) => Promise<boolean>;
  };
}
