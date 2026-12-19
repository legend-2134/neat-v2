// Minimal Wallet Standard discovery + signAndSendTransaction (Phantom, Solflare,
// Backpack...). No @solana/web3.js: transactions are serialized by the wasm builder.

export interface StdAccount { address: string; publicKey: Uint8Array; chains: readonly string[] }
export interface StdWallet {
  name: string;
  icon: string;
  chains: readonly string[];
  accounts: readonly StdAccount[];
  features: Record<string, any>;
}

const wallets: StdWallet[] = [];

export function discoverWallets(onChange: (w: StdWallet[]) => void): void {
  const register = (...ws: StdWallet[]) => {
    for (const w of ws) {
      if (w.chains.some((c) => c.startsWith("solana:")) && !wallets.includes(w)) wallets.push(w);
    }
    onChange([...wallets]);
    return () => {};
  };
  window.addEventListener("wallet-standard:register-wallet", ((ev: CustomEvent) => ev.detail({ register })) as EventListener);
  window.dispatchEvent(new CustomEvent("wallet-standard:app-ready", { detail: { register } }));
}

export async function connect(w: StdWallet): Promise<StdAccount> {
  const res = await w.features["standard:connect"].connect();
  const acct: StdAccount | undefined = (res?.accounts ?? w.accounts)[0];
  if (!acct) throw new Error(`${w.name}: no account authorised`);
  return acct;
}

export type SolanaChain = "solana:mainnet" | "solana:devnet";

/** Signs and sends a fully serialized (unsigned) legacy transaction. Returns the signature (base58 by wallet). */
export async function signAndSend(w: StdWallet, account: StdAccount, tx: Uint8Array, chain: SolanaChain): Promise<Uint8Array> {
  const f = w.features["solana:signAndSendTransaction"];
  if (!f) throw new Error(`${w.name} does not support solana:signAndSendTransaction`);
  const [out] = await f.signAndSendTransaction({ account, transaction: tx, chain });
  return out.signature as Uint8Array;
}
