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

/** Wallet Standard `solana:signMessage`: raw Ed25519 signature over `message`. */
export async function signMessage(w: StdWallet, account: StdAccount, message: Uint8Array): Promise<Uint8Array> {
  const f = w.features["solana:signMessage"];
  if (!f) throw new Error(`${w.name} does not support solana:signMessage`);
  const [out] = await f.signMessage({ account, message });
  const sig = out?.signature as Uint8Array | undefined;
  if (!sig || sig.length !== 64) throw new Error(`${w.name}: signMessage returned no 64-byte signature`);
  // Some wallets prepend a prefix to what they sign; the board needs the raw bytes.
  const signed = out.signedMessage as Uint8Array | undefined;
  if (signed && (signed.length !== message.length || signed.some((b, i) => b !== message[i]))) {
    throw new Error(`${w.name} signed a modified message; the OTC board needs a signature over the exact bytes`);
  }
  return sig;
}

/** Wallet Standard `solana:signTransaction`: returns the wallet-signed wire transaction (not sent). */
export async function signTransaction(w: StdWallet, account: StdAccount, tx: Uint8Array, chain: SolanaChain): Promise<Uint8Array> {
  const f = w.features["solana:signTransaction"];
  if (!f) throw new Error(`${w.name} does not support solana:signTransaction`);
  const [out] = await f.signTransaction({ account, transaction: tx, chain });
  const signed = out?.signedTransaction as Uint8Array | undefined;
  if (!signed) throw new Error(`${w.name}: signTransaction returned nothing`);
  return signed;
}
