// Unified Solana Wallet Store: Wallet Standard + Injected Provider fallback
// (Phantom, Solflare, Backpack, window.solana).
//
// Invariants:
// - User-initiated connect ALWAYS invokes interactive approval (NEVER { silent: true },
//   and { onlyIfTrusted: false } for injected providers).
// - { silent: true } / { onlyIfTrusted: true } is strictly reserved for optional passive
//   auto-reconnect on initial load.
// - Single reactive source of truth across header, Private Route (ZK + Monero), Swap, and P2P OTC.
// - Supports Wallet Standard (signAndSendTransaction / signTransaction) AND injected signers.

import { base58Decode, base58Encode, bytesToBase64 } from "./base58";
import { sendTransaction as rpcSendTransaction } from "./solana-rpc";

export interface StdAccount {
  address: string;
  publicKey: Uint8Array;
  chains: readonly string[];
}

export interface StdWallet {
  name: string;
  icon: string;
  chains: readonly string[];
  accounts: readonly StdAccount[];
  features: Record<string, any>;
  /** Internal marker for injected fallback wrappers. */
  __injected?: InjectedSolanaProvider;
}

export type SolanaChain = "solana:mainnet" | "solana:devnet";

export interface InjectedSolanaProvider {
  isPhantom?: boolean;
  isSolflare?: boolean;
  isBackpack?: boolean;
  isMetaMask?: boolean;
  isConnected?: boolean;
  publicKey?: { toBase58?: () => string; toString?: () => string; toBytes?: () => Uint8Array } | null;
  connect?: (opts?: { onlyIfTrusted?: boolean }) => Promise<{
    publicKey?: { toBase58?: () => string; toString?: () => string; toBytes?: () => Uint8Array };
  } | void>;
  disconnect?: () => Promise<void>;
  signAndSendTransaction?: (
    tx: unknown,
    opts?: unknown,
  ) => Promise<{ signature: string | Uint8Array } | string>;
  signTransaction?: (tx: unknown) => Promise<{ serialize: (opts?: unknown) => Uint8Array }>;
  signMessage?: (
    msg: Uint8Array,
    display?: string,
  ) => Promise<{ signature: Uint8Array } | Uint8Array>;
  on?: (event: string, listener: (...args: any[]) => void) => void;
  off?: (event: string, listener: (...args: any[]) => void) => void;
  removeListener?: (event: string, listener: (...args: any[]) => void) => void;
}

export interface SolanaWalletState {
  connected: boolean;
  connecting: boolean;
  pubkey: string;
  wallet: StdWallet | null;
  account: StdAccount | null;
  providerName: string;
  wallets: readonly StdWallet[];
  balanceExact?: string;
  balanceError?: string;
  lastError?: string;
}

const standardWallets: StdWallet[] = [];
const injectedFallbackMap = new Map<string, InjectedSolanaProvider>();
const discoveryListeners = new Set<(ws: StdWallet[]) => void>();
const stateListeners = new Set<(state: SolanaWalletState) => void>();

let discoveryStarted = false;
let activeEventCleanup: (() => void) | null = null;
let state: SolanaWalletState = {
  connected: false,
  connecting: false,
  pubkey: "",
  wallet: null,
  account: null,
  providerName: "",
  wallets: [],
};

function pubkeyToAccount(
  pk: { toBase58?: () => string; toString?: () => string; toBytes?: () => Uint8Array } | null | undefined,
): StdAccount | null {
  if (!pk) return null;
  const address = typeof pk.toBase58 === "function" ? pk.toBase58() : typeof pk.toString === "function" ? pk.toString() : "";
  if (!address || address === "[object Object]") return null;
  let publicKey: Uint8Array;
  try {
    publicKey = typeof pk.toBytes === "function" ? new Uint8Array(pk.toBytes()) : base58Decode(address);
  } catch {
    publicKey = new Uint8Array(32);
  }
  return { address, publicKey, chains: ["solana:mainnet"] };
}

function formatConnectError(walletName: string, err: unknown): Error {
  const raw = err instanceof Error ? err.message : String(err ?? "");
  const lower = raw.toLowerCase();
  if (
    lower.includes("reject") ||
    lower.includes("cancel") ||
    lower.includes("denied") ||
    lower.includes("closed") ||
    lower.includes("timeout") ||
    lower.includes("locked") ||
    lower.includes("no account")
  ) {
    return new Error(`${walletName} popup blocked or rejected — unlock ${walletName} and retry.`);
  }
  return new Error(raw ? `${walletName} connect failed: ${raw}` : `${walletName} popup blocked or rejected — unlock ${walletName} and retry.`);
}

async function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_resolve, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out`)), ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function deserializeForInjected(txBytes: Uint8Array): Promise<unknown> {
  const web3 = await import("@solana/web3.js");
  try {
    return web3.VersionedTransaction.deserialize(txBytes);
  } catch {
    return web3.Transaction.from(txBytes);
  }
}

/** Wraps a legacy injected Solana provider (window.phantom.solana, window.solflare, etc.) into a StdWallet. */
export function createInjectedWalletAdapter(
  name: string,
  provider: InjectedSolanaProvider,
): StdWallet {
  let currentAccounts: StdAccount[] = [];
  const initAcct = pubkeyToAccount(provider.publicKey);
  if (initAcct && provider.isConnected) currentAccounts = [initAcct];

  const adapter: StdWallet = {
    name,
    icon: "",
    chains: ["solana:mainnet", "solana:devnet"],
    get accounts() {
      const live = pubkeyToAccount(provider.publicKey);
      if (live && provider.isConnected !== false) return [live];
      return currentAccounts;
    },
    __injected: provider,
    features: {
      "standard:connect": {
        version: "1.0.0",
        connect: async (opts?: { silent?: boolean }) => {
          if (typeof provider.connect !== "function") {
            throw new Error(`${name} provider does not expose connect()`);
          }
          // Interactive click MUST pass onlyIfTrusted: false so the approval popup triggers.
          const onlyIfTrusted = Boolean(opts?.silent);
          const res = await provider.connect({ onlyIfTrusted });
          const pk = (res && typeof res === "object" && "publicKey" in res ? res.publicKey : undefined) ?? provider.publicKey;
          const acct = pubkeyToAccount(pk);
          currentAccounts = acct ? [acct] : [];
          return { accounts: currentAccounts };
        },
      },
      "standard:disconnect": {
        version: "1.0.0",
        disconnect: async () => {
          currentAccounts = [];
          await provider.disconnect?.();
        },
      },
      "standard:events": {
        version: "1.0.0",
        on: (event: string, listener: (props: { accounts?: readonly StdAccount[] }) => void) => {
          if (event !== "change" || typeof provider.on !== "function") return () => {};
          const onAccountChanged = (newPk: any) => {
            const acct = pubkeyToAccount(newPk ?? provider.publicKey);
            currentAccounts = acct ? [acct] : [];
            listener({ accounts: currentAccounts });
          };
          const onDisconnect = () => {
            currentAccounts = [];
            listener({ accounts: [] });
          };
          provider.on("accountChanged", onAccountChanged);
          provider.on("disconnect", onDisconnect);
          return () => {
            const off = provider.off ?? provider.removeListener;
            off?.call(provider, "accountChanged", onAccountChanged);
            off?.call(provider, "disconnect", onDisconnect);
          };
        },
      },
      "solana:signAndSendTransaction": {
        version: "1.0.0",
        signAndSendTransaction: async ({ transaction }: { transaction: Uint8Array }) => {
          const txObj = await deserializeForInjected(transaction);
          if (typeof provider.signAndSendTransaction === "function") {
            const res = await provider.signAndSendTransaction(txObj);
            const sig = typeof res === "string" ? res : res?.signature;
            if (!sig) throw new Error(`${name} returned no transaction signature`);
            return [{ signature: typeof sig === "string" ? base58Decode(sig) : new Uint8Array(sig) }];
          }
          throw new Error(`${name} does not support signAndSendTransaction`);
        },
      },
      "solana:signTransaction": {
        version: "1.0.0",
        signTransaction: async ({ transaction }: { transaction: Uint8Array }) => {
          if (typeof provider.signTransaction !== "function") {
            throw new Error(`${name} does not support signTransaction`);
          }
          const txObj = await deserializeForInjected(transaction);
          const signed = await provider.signTransaction(txObj);
          const raw = signed.serialize({ requireAllSignatures: false, verifySignatures: false });
          return [{ signedTransaction: new Uint8Array(raw) }];
        },
      },
      "solana:signMessage": {
        version: "1.0.0",
        signMessage: async ({ message }: { message: Uint8Array }) => {
          if (typeof provider.signMessage !== "function") {
            throw new Error(`${name} does not support signMessage`);
          }
          const out = await provider.signMessage(message, "utf8");
          const sig = out instanceof Uint8Array ? out : out?.signature;
          if (!sig) throw new Error(`${name} returned no signature`);
          return [{ signature: new Uint8Array(sig), signedMessage: message }];
        },
      },
    },
  };
  return adapter;
}

/** Scans injected browser globals (Phantom, Solflare, Backpack, Coinbase, Trust, OKX, Brave, Exodus, Glow, Bitget, Coin98, window.solana) without touching EVM-only MetaMask. */
function collectInjectedProviders(): Array<{ name: string; provider: InjectedSolanaProvider }> {
  if (typeof window === "undefined") return [];
  const win = window as unknown as {
    phantom?: { solana?: InjectedSolanaProvider };
    solflare?: InjectedSolanaProvider;
    backpack?: { solana?: InjectedSolanaProvider };
    coinbaseSolana?: InjectedSolanaProvider;
    trustwallet?: { solana?: InjectedSolanaProvider };
    okxwallet?: { solana?: InjectedSolanaProvider };
    braveSolana?: InjectedSolanaProvider;
    exodus?: { solana?: InjectedSolanaProvider };
    glowSolana?: InjectedSolanaProvider;
    bitkeep?: { solana?: InjectedSolanaProvider };
    coin98?: { sol?: InjectedSolanaProvider };
    solana?: InjectedSolanaProvider & {
      isCoinbaseWallet?: boolean;
      isTrust?: boolean;
      isOkxWallet?: boolean;
      isBraveWallet?: boolean;
      isExodus?: boolean;
      isGlow?: boolean;
      isBitKeep?: boolean;
      isCoin98?: boolean;
    };
  };
  const found: Array<{ name: string; provider: InjectedSolanaProvider }> = [];
  const seenProviders = new Set<InjectedSolanaProvider>();

  const add = (name: string, p?: InjectedSolanaProvider) => {
    if (!p || typeof p.connect !== "function" || seenProviders.has(p)) return;
    // Ignore non-Solana EVM providers accidentally attached to window.solana
    if (p.isMetaMask && !p.isPhantom && !p.isSolflare && !p.isBackpack) return;
    seenProviders.add(p);
    found.push({ name, provider: p });
    injectedFallbackMap.set(name.toLowerCase(), p);
  };

  if (win.phantom?.solana) add("Phantom", win.phantom.solana);
  if (win.solflare) add("Solflare", win.solflare);
  if (win.backpack?.solana) add("Backpack", win.backpack.solana);
  if (win.coinbaseSolana) add("Coinbase Wallet", win.coinbaseSolana);
  if (win.trustwallet?.solana) add("Trust Wallet", win.trustwallet.solana);
  if (win.okxwallet?.solana) add("OKX Wallet", win.okxwallet.solana);
  if (win.braveSolana) add("Brave Wallet", win.braveSolana);
  if (win.exodus?.solana) add("Exodus", win.exodus.solana);
  if (win.glowSolana) add("Glow", win.glowSolana);
  if (win.bitkeep?.solana) add("Bitget Wallet", win.bitkeep.solana);
  if (win.coin98?.sol) add("Coin98", win.coin98.sol);
  if (win.solana) {
    const fallbackName = win.solana.isPhantom
      ? "Phantom"
      : win.solana.isSolflare
        ? "Solflare"
        : win.solana.isBackpack
          ? "Backpack"
          : win.solana.isCoinbaseWallet
            ? "Coinbase Wallet"
            : win.solana.isTrust
              ? "Trust Wallet"
              : win.solana.isOkxWallet
                ? "OKX Wallet"
                : win.solana.isBraveWallet
                  ? "Brave Wallet"
                  : win.solana.isExodus
                    ? "Exodus"
                    : win.solana.isGlow
                      ? "Glow"
                      : win.solana.isBitKeep
                        ? "Bitget Wallet"
                        : win.solana.isCoin98
                          ? "Coin98"
                          : "Solana Wallet";
    add(fallbackName, win.solana);
  }
  return found;
}

function buildMergedWalletList(): StdWallet[] {
  const merged: StdWallet[] = [];
  const seenNames = new Set<string>();

  for (const w of standardWallets) {
    const key = w.name.trim().toLowerCase();
    if (!seenNames.has(key)) {
      seenNames.add(key);
      merged.push(w);
    }
  }
  for (const { name, provider } of collectInjectedProviders()) {
    const key = name.trim().toLowerCase();
    if (!seenNames.has(key)) {
      seenNames.add(key);
      merged.push(createInjectedWalletAdapter(name, provider));
    }
  }
  return merged;
}

function emitState(patch: Partial<SolanaWalletState>): SolanaWalletState {
  state = { ...state, ...patch };
  for (const cb of stateListeners) {
    try {
      cb(state);
    } catch {
      /* isolate subscriber errors */
    }
  }
  return state;
}

function notifyWalletsChanged(): StdWallet[] {
  const merged = buildMergedWalletList();
  emitState({ wallets: merged });
  for (const cb of discoveryListeners) {
    try {
      cb(merged);
    } catch {
      /* isolate discovery listener errors */
    }
  }
  return merged;
}

function registerStandardWallets(...ws: StdWallet[]): () => void {
  let added = false;
  for (const w of ws) {
    if (!w || !Array.isArray(w.chains)) continue;
    if (w.chains.some((c) => c.startsWith("solana:")) && !standardWallets.includes(w)) {
      standardWallets.push(w);
      added = true;
    }
  }
  if (added) notifyWalletsChanged();
  return () => {};
}

/** Re-scans both Wallet Standard registry and injected browser globals immediately. */
export function scanAvailableWallets(): StdWallet[] {
  if (typeof window !== "undefined") {
    const navWallets = (navigator as unknown as { wallets?: { get?: () => StdWallet[] } })?.wallets;
    if (typeof navWallets?.get === "function") {
      try {
        const list = navWallets.get();
        if (Array.isArray(list)) registerStandardWallets(...list);
      } catch {
        /* ignore non-standard navigator.wallets */
      }
    }
    try {
      window.dispatchEvent(
        new CustomEvent("wallet-standard:app-ready", { detail: { register: registerStandardWallets } }),
      );
    } catch {
      /* ignore in non-browser test environments */
    }
  }
  return notifyWalletsChanged();
}

/** Starts Wallet Standard + injected provider discovery (idempotent, safe to call before WASM init). */
export function discoverWallets(onChange: (w: StdWallet[]) => void): void {
  discoveryListeners.add(onChange);
  if (!discoveryStarted && typeof window !== "undefined") {
    discoveryStarted = true;
    window.addEventListener(
      "wallet-standard:register-wallet",
      ((ev: CustomEvent) => {
        if (typeof ev.detail === "function") {
          ev.detail({ register: registerStandardWallets });
        }
      }) as EventListener,
    );
    window.addEventListener("load", () => {
      scanAvailableWallets();
    });
  }
  const current = scanAvailableWallets();
  onChange(current);
}

/** Returns the single source of truth for Solana wallet state across all tabs. */
export function getSolanaWalletState(): SolanaWalletState {
  return state;
}

/** Subscribes to every connect, disconnect, account switch, balance, and wallet-list update. */
export function subscribeSolanaWallet(cb: (s: SolanaWalletState) => void): () => void {
  stateListeners.add(cb);
  cb(state);
  return () => stateListeners.delete(cb);
}

/** Updates SOL balance inside the unified wallet store (propagates to header, Private Route, Swap). */
export function setSolanaWalletBalance(balanceExact?: string, balanceError?: string): void {
  emitState({
    balanceExact,
    balanceError,
  });
}

function attachActiveWalletEvents(w: StdWallet): void {
  activeEventCleanup?.();
  activeEventCleanup = null;

  const eventsFeat = w.features["standard:events"];
  if (eventsFeat && typeof eventsFeat.on === "function") {
    try {
      const off = eventsFeat.on("change", (props: { accounts?: readonly StdAccount[] }) => {
        if (!props || !("accounts" in props)) return;
        const nextAcct = props.accounts?.[0] ?? null;
        if (!nextAcct) {
          activeEventCleanup?.();
          activeEventCleanup = null;
          emitState({
            connected: false,
            connecting: false,
            pubkey: "",
            wallet: null,
            account: null,
            providerName: "",
            balanceExact: undefined,
            balanceError: undefined,
          });
          return;
        }
        if (nextAcct.address !== state.pubkey) {
          emitState({
            connected: true,
            connecting: false,
            pubkey: nextAcct.address,
            wallet: w,
            account: nextAcct,
            providerName: w.name,
            balanceExact: undefined,
            balanceError: undefined,
            lastError: undefined,
          });
        }
      });
      if (typeof off === "function") activeEventCleanup = off;
    } catch {
      /* ignore non-compliant events feature */
    }
  }
}

/**
 * Low-level connect helper.
 * Interactive clicks MUST NOT pass `{ silent: true }` so Phantom/Solflare always opens its approval popup.
 * Reads accounts from BOTH the resolved return value AND `wallet.accounts`, with automatic fallback
 * to matching injected provider (`onlyIfTrusted: false`) when interactive.
 */
export async function connect(
  w: StdWallet,
  opts?: { silent?: boolean; timeoutMs?: number },
): Promise<{ wallet: StdWallet; account: StdAccount }> {
  const silent = Boolean(opts?.silent);
  const timeoutMs = opts?.timeoutMs ?? 45_000;
  const connectFeat = w.features["standard:connect"];

  let primaryError: unknown;
  if (connectFeat && typeof connectFeat.connect === "function") {
    try {
      // CRITICAL: Pass NO arguments on interactive clicks (never { silent: true }!).
      const callPromise = silent ? connectFeat.connect({ silent: true }) : connectFeat.connect();
      const res = await withTimeout(Promise.resolve(callPromise), timeoutMs, `${w.name} connect`);
      const acct: StdAccount | undefined = res?.accounts?.[0] ?? w.accounts?.[0];
      if (acct?.address) {
        return { wallet: w, account: acct };
      }
      primaryError = new Error(`${w.name}: no account authorised`);
    } catch (e) {
      primaryError = e;
    }
  } else {
    primaryError = new Error(`${w.name}: standard:connect unavailable`);
  }

  // Interactive fallback: if Wallet Standard failed on a named wallet (e.g. Phantom/Solflare)
  // and the matching injected global exists, invoke injected connect({ onlyIfTrusted: false }).
  if (!silent && !w.__injected) {
    collectInjectedProviders();
    const fallbackProvider = injectedFallbackMap.get(w.name.trim().toLowerCase());
    if (fallbackProvider && typeof fallbackProvider.connect === "function") {
      try {
        const adapted = createInjectedWalletAdapter(w.name, fallbackProvider);
        const res = await withTimeout(
          Promise.resolve(adapted.features["standard:connect"].connect()),
          timeoutMs,
          `${w.name} connect`,
        );
        const acct: StdAccount | undefined = res?.accounts?.[0] ?? adapted.accounts?.[0];
        if (acct?.address) {
          return { wallet: adapted, account: acct };
        }
      } catch (fallbackErr) {
        throw formatConnectError(w.name, fallbackErr);
      }
    }
  }

  throw formatConnectError(w.name, primaryError);
}

/**
 * Connects a Solana wallet and updates the unified wallet store atomically.
 * All tabs (header, Private Route ZK & Monero, Swap, P2P OTC) receive the connected state immediately.
 */
export async function connectSolanaWallet(
  target?: StdWallet,
  opts?: { silent?: boolean; timeoutMs?: number },
): Promise<SolanaWalletState> {
  const available = scanAvailableWallets();
  const chosen = target ?? (available.length === 1 ? available[0] : undefined);
  if (!chosen) {
    throw new Error(
      available.length === 0
        ? "No Solana wallet detected — install or unlock Phantom or Solflare and retry."
        : "Multiple Solana wallets detected — select a wallet to connect.",
    );
  }

  emitState({ connecting: true, lastError: undefined });
  try {
    const { wallet: activeWallet, account } = await connect(chosen, opts);
    attachActiveWalletEvents(activeWallet);
    return emitState({
      connected: true,
      connecting: false,
      pubkey: account.address,
      wallet: activeWallet,
      account,
      providerName: activeWallet.name,
      wallets: buildMergedWalletList(),
      balanceExact: undefined,
      balanceError: undefined,
      lastError: undefined,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    emitState({
      connecting: false,
      lastError: opts?.silent ? undefined : msg,
    });
    throw err;
  }
}

/** Optional passive auto-reconnect on initial page load (strictly uses `{ silent: true }`). */
export async function trySilentAutoReconnect(): Promise<SolanaWalletState | null> {
  if (state.connected) return state;
  const available = scanAvailableWallets();
  for (const w of available) {
    // Only attempt passive reconnect if the wallet already exposes pre-authorized accounts or isConnected
    const preAuthed = (w.accounts?.length ?? 0) > 0 || w.__injected?.isConnected === true;
    if (!preAuthed) continue;
    try {
      return await connectSolanaWallet(w, { silent: true, timeoutMs: 3_000 });
    } catch {
      /* ignore silent failure — never prompt popup on page load */
    }
  }
  return null;
}

/** Disconnects the active wallet and notifies every subscribed tab atomically. */
export async function disconnectSolanaWallet(): Promise<void> {
  const prev = state.wallet;
  activeEventCleanup?.();
  activeEventCleanup = null;
  try {
    await prev?.features["standard:disconnect"]?.disconnect?.();
  } catch {
    /* ignore provider disconnect errors */
  }
  emitState({
    connected: false,
    connecting: false,
    pubkey: "",
    wallet: null,
    account: null,
    providerName: "",
    balanceExact: undefined,
    balanceError: undefined,
    lastError: undefined,
  });
}

/**
 * Signs and sends a serialized Solana transaction (legacy or v0 versioned).
 * Supports Wallet Standard `solana:signAndSendTransaction`, Wallet Standard `solana:signTransaction`
 * + RPC broadcast fallback, and legacy injected `provider.signAndSendTransaction` / `provider.signTransaction`.
 */
export async function signAndSend(
  w: StdWallet,
  account: StdAccount,
  tx: Uint8Array,
  chain: SolanaChain,
  solanaRpcUrl?: string,
): Promise<Uint8Array> {
  const sendFeat = w.features["solana:signAndSendTransaction"];
  if (sendFeat && typeof sendFeat.signAndSendTransaction === "function") {
    try {
      const [out] = await sendFeat.signAndSendTransaction({ account, transaction: tx, chain });
      if (out?.signature) return new Uint8Array(out.signature as Uint8Array);
    } catch (e) {
      // Only fall back to signTransaction + RPC send if signAndSendTransaction itself is unsupported.
      // Never re-prompt on user rejection, timeout, or post-broadcast error (prevents double-send P2-9!).
      const msg = e instanceof Error ? e.message.toLowerCase() : String(e).toLowerCase();
      const unsupported =
        msg.includes("not supported") ||
        msg.includes("unsupported") ||
        msg.includes("not implemented") ||
        msg.includes("method not found");
      if (!unsupported || !w.features["solana:signTransaction"]) throw e;
    }
  }

  const signFeat = w.features["solana:signTransaction"];
  if (signFeat && typeof signFeat.signTransaction === "function") {
    const signed = await signTransaction(w, account, tx, chain);
    const rpcUrl =
      solanaRpcUrl ||
      (typeof location !== "undefined" && location.protocol === "https:"
        ? `${location.origin}/api/rpc`
        : "https://api.mainnet-beta.solana.com");
    const sigBase58 = await rpcSendTransaction(rpcUrl, bytesToBase64(signed));
    return base58Decode(sigBase58);
  }

  throw new Error(`${w.name} does not support Solana transaction signing.`);
}

/** Wallet Standard / Injected `solana:signMessage`: raw Ed25519 signature over `message`. */
export async function signMessage(
  w: StdWallet,
  account: StdAccount,
  message: Uint8Array,
): Promise<Uint8Array> {
  const f = w.features["solana:signMessage"];
  if (!f || typeof f.signMessage !== "function") {
    throw new Error(`${w.name} does not support solana:signMessage`);
  }
  const [out] = await f.signMessage({ account, message });
  const sig = out?.signature as Uint8Array | undefined;
  if (!sig || sig.length !== 64) throw new Error(`${w.name}: signMessage returned no 64-byte signature`);
  const signed = out.signedMessage as Uint8Array | undefined;
  if (signed && (signed.length !== message.length || signed.some((b, i) => b !== message[i]))) {
    throw new Error(`${w.name} signed a modified message; the OTC board needs a signature over the exact bytes`);
  }
  return new Uint8Array(sig);
}

/** Wallet Standard / Injected `solana:signTransaction`: returns the wallet-signed wire transaction (not sent). */
export async function signTransaction(
  w: StdWallet,
  account: StdAccount,
  tx: Uint8Array,
  chain: SolanaChain,
): Promise<Uint8Array> {
  const f = w.features["solana:signTransaction"];
  if (!f || typeof f.signTransaction !== "function") {
    throw new Error(`${w.name} does not support solana:signTransaction`);
  }
  const [out] = await f.signTransaction({ account, transaction: tx, chain });
  const signed = out?.signedTransaction as Uint8Array | undefined;
  if (!signed) throw new Error(`${w.name}: signTransaction returned nothing`);
  return new Uint8Array(signed);
}

/** Helper to format a signature Uint8Array as base58 cleanly. */
export function signatureBytesToBase58(sig: Uint8Array): string {
  return base58Encode(sig);
}

/** Test-only reset to ensure clean isolation between unit tests. */
export function resetSolanaWalletStoreForTests(): void {
  activeEventCleanup?.();
  activeEventCleanup = null;
  standardWallets.length = 0;
  injectedFallbackMap.clear();
  discoveryListeners.clear();
  stateListeners.clear();
  discoveryStarted = false;
  state = {
    connected: false,
    connecting: false,
    pubkey: "",
    wallet: null,
    account: null,
    providerName: "",
    wallets: [],
  };
}
