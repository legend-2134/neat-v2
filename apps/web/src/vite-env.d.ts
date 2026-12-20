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
