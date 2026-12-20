import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { base58Encode } from "../base58";
import {
  connect,
  connectSolanaWallet,
  createInjectedWalletAdapter,
  disconnectSolanaWallet,
  discoverWallets,
  getSolanaWalletState,
  resetSolanaWalletStoreForTests,
  setSolanaWalletBalance,
  signAndSend,
  subscribeSolanaWallet,
  trySilentAutoReconnect,
  type InjectedSolanaProvider,
  type SolanaWalletState,
  type StdAccount,
  type StdWallet,
} from "../wallet";

const MOCK_PUBKEY_A = "F8ohC8oHcvBHyqC6a46oKxWYX9bfBy8xzercBRnTLd2G";
const MOCK_PUBKEY_B = "GJGhmhSAA3eyBzd5f4S4G2wJiHYDXTK4eMtsfHjTkZ5j";

function mockAccount(address: string): StdAccount {
  return {
    address,
    publicKey: new Uint8Array(32).fill(7),
    chains: ["solana:mainnet"],
  };
}

function makeStandardWallet(opts: {
  name?: string;
  accountsAfterConnect?: StdAccount[];
  returnAccountsFromConnect?: boolean;
  preAuthorized?: boolean;
  connectError?: Error;
}): {
  wallet: StdWallet;
  connectSpy: ReturnType<typeof vi.fn>;
  disconnectSpy: ReturnType<typeof vi.fn>;
  emitChange: (accounts: StdAccount[]) => void;
} {
  const name = opts.name ?? "Phantom";
  const targetAccounts = opts.accountsAfterConnect ?? [mockAccount(MOCK_PUBKEY_A)];
  let liveAccounts: StdAccount[] = opts.preAuthorized ? [...targetAccounts] : [];
  let changeListener: ((props: { accounts?: readonly StdAccount[] }) => void) | null = null;

  const connectSpy = vi.fn(async (..._args: unknown[]) => {
    if (opts.connectError) throw opts.connectError;
    liveAccounts = [...targetAccounts];
    return opts.returnAccountsFromConnect === false ? {} : { accounts: liveAccounts };
  });
  const disconnectSpy = vi.fn(async () => {
    liveAccounts = [];
  });

  const wallet: StdWallet = {
    name,
    icon: "",
    chains: ["solana:mainnet"],
    get accounts() {
      return liveAccounts;
    },
    features: {
      "standard:connect": { version: "1.0.0", connect: connectSpy },
      "standard:disconnect": { version: "1.0.0", disconnect: disconnectSpy },
      "standard:events": {
        version: "1.0.0",
        on: (event: string, listener: (props: { accounts?: readonly StdAccount[] }) => void) => {
          if (event === "change") changeListener = listener;
          return () => {
            if (changeListener === listener) changeListener = null;
          };
        },
      },
    },
  };

  return {
    wallet,
    connectSpy,
    disconnectSpy,
    emitChange(accounts: StdAccount[]) {
      liveAccounts = accounts;
      changeListener?.({ accounts });
    },
  };
}

afterEach(() => {
  resetSolanaWalletStoreForTests();
  vi.restoreAllMocks();
  delete (globalThis as Record<string, unknown>).window;
  delete (globalThis as Record<string, unknown>).navigator;
});

describe("Unified Solana Wallet Store", () => {
  it("interactive connect calls standard:connect with NO { silent: true } and reads res.accounts", async () => {
    const { wallet, connectSpy } = makeStandardWallet({ name: "Phantom" });
    const seen: SolanaWalletState[] = [];
    const unsub = subscribeSolanaWallet((s) => seen.push(s));

    const res = await connectSolanaWallet(wallet);

    expect(connectSpy).toHaveBeenCalledTimes(1);
    expect(connectSpy.mock.calls[0]).toEqual([]);
    expect(res.connected).toBe(true);
    expect(res.pubkey).toBe(MOCK_PUBKEY_A);
    expect(getSolanaWalletState().connected).toBe(true);
    expect(getSolanaWalletState().pubkey).toBe(MOCK_PUBKEY_A);
    expect(seen.at(-1)?.pubkey).toBe(MOCK_PUBKEY_A);
    unsub();
  });

  it("reads accounts from wallet.accounts when connect() resolves without returning accounts", async () => {
    const { wallet, connectSpy } = makeStandardWallet({
      name: "Solflare",
      returnAccountsFromConnect: false,
    });

    const out = await connect(wallet);

    expect(connectSpy).toHaveBeenCalledTimes(1);
    expect(connectSpy.mock.calls[0]).toEqual([]);
    expect(out.account.address).toBe(MOCK_PUBKEY_A);
  });

  it("falls back to window.phantom.solana.connect({ onlyIfTrusted: false }) when Wallet Standard fails interactively", async () => {
    const injectedConnect = vi.fn(async (opts?: { onlyIfTrusted?: boolean }) => {
      expect(opts).toEqual({ onlyIfTrusted: false });
      return {
        publicKey: {
          toBase58: () => MOCK_PUBKEY_A,
          toBytes: () => new Uint8Array(32).fill(9),
        },
      };
    });
    const phantomInjected: InjectedSolanaProvider = {
      isPhantom: true,
      connect: injectedConnect,
    };
    const metaMaskBogus: InjectedSolanaProvider = {
      isMetaMask: true,
      connect: vi.fn(),
    };

    (globalThis as Record<string, unknown>).window = {
      phantom: { solana: phantomInjected },
      solana: metaMaskBogus,
      addEventListener: () => {},
      dispatchEvent: () => true,
    };
    (globalThis as Record<string, unknown>).navigator = {};

    // Standard Phantom fails to pop up; interactive fallback must invoke injected Phantom directly.
    const { wallet } = makeStandardWallet({
      name: "Phantom",
      connectError: new Error("standard:connect stalled"),
    });

    const st = await connectSolanaWallet(wallet);
    expect(injectedConnect).toHaveBeenCalledTimes(1);
    expect(injectedConnect).toHaveBeenCalledWith({ onlyIfTrusted: false });
    expect(metaMaskBogus.connect).not.toHaveBeenCalled();
    expect(st.connected).toBe(true);
    expect(st.pubkey).toBe(MOCK_PUBKEY_A);
    expect(st.wallet?.__injected).toBe(phantomInjected);
  });

  it("discovers injected Phantom directly when Wallet Standard finds zero wallets and ignores MetaMask", () => {
    const phantomInjected: InjectedSolanaProvider = {
      isPhantom: true,
      connect: vi.fn(),
    };
    const metaMaskOnly: InjectedSolanaProvider = {
      isMetaMask: true,
      connect: vi.fn(),
    };
    (globalThis as Record<string, unknown>).window = {
      phantom: { solana: phantomInjected },
      solana: metaMaskOnly,
      addEventListener: () => {},
      dispatchEvent: () => true,
    };
    (globalThis as Record<string, unknown>).navigator = {};

    let discovered: StdWallet[] = [];
    discoverWallets((ws) => {
      discovered = ws;
    });
    expect(discovered.map((w) => w.name)).toEqual(["Phantom"]);
  });

  it("trySilentAutoReconnect strictly uses { silent: true } and skips non-preauthorized wallets", async () => {
    const fresh = makeStandardWallet({ name: "Phantom", preAuthorized: false });
    const preAuthed = makeStandardWallet({ name: "Solflare", preAuthorized: true });

    (globalThis as Record<string, unknown>).window = {
      addEventListener: () => {},
      dispatchEvent: () => true,
    };
    (globalThis as Record<string, unknown>).navigator = {
      wallets: { get: () => [fresh.wallet, preAuthed.wallet] },
    };

    const st = await trySilentAutoReconnect();
    expect(fresh.connectSpy).not.toHaveBeenCalled();
    expect(preAuthed.connectSpy).toHaveBeenCalledWith({ silent: true });
    expect(st?.connected).toBe(true);
    expect(st?.pubkey).toBe(MOCK_PUBKEY_A);
  });

  it("propagates connect, balance, accountChanged, and disconnect atomically across header + Private Route subscribers", async () => {
    const { wallet, emitChange, disconnectSpy } = makeStandardWallet({ name: "Phantom" });

    const headerSnapshots: Array<{ connected: boolean; pubkey: string; bal?: string }> = [];
    const privateRouteSnapshots: Array<{ connected: boolean; pubkey: string; bal?: string }> = [];

    const u1 = subscribeSolanaWallet((s) =>
      headerSnapshots.push({ connected: s.connected, pubkey: s.pubkey, bal: s.balanceExact }),
    );
    const u2 = subscribeSolanaWallet((s) =>
      privateRouteSnapshots.push({ connected: s.connected, pubkey: s.pubkey, bal: s.balanceExact }),
    );

    await connectSolanaWallet(wallet);
    expect(headerSnapshots.at(-1)).toEqual({ connected: true, pubkey: MOCK_PUBKEY_A, bal: undefined });
    expect(privateRouteSnapshots.at(-1)).toEqual({ connected: true, pubkey: MOCK_PUBKEY_A, bal: undefined });

    setSolanaWalletBalance("2.5000");
    expect(headerSnapshots.at(-1)?.bal).toBe("2.5000");
    expect(privateRouteSnapshots.at(-1)?.bal).toBe("2.5000");

    // Simulate user switching account in Phantom
    emitChange([mockAccount(MOCK_PUBKEY_B)]);
    expect(getSolanaWalletState().pubkey).toBe(MOCK_PUBKEY_B);
    expect(headerSnapshots.at(-1)?.pubkey).toBe(MOCK_PUBKEY_B);
    expect(privateRouteSnapshots.at(-1)?.pubkey).toBe(MOCK_PUBKEY_B);

    // Simulate explicit disconnect
    await disconnectSolanaWallet();
    expect(disconnectSpy).toHaveBeenCalledTimes(1);
    expect(getSolanaWalletState().connected).toBe(false);
    expect(getSolanaWalletState().pubkey).toBe("");
    expect(headerSnapshots.at(-1)).toEqual({ connected: false, pubkey: "", bal: undefined });
    expect(privateRouteSnapshots.at(-1)).toEqual({ connected: false, pubkey: "", bal: undefined });

    u1();
    u2();
  });

  it("injected adapter listens to legacy accountChanged and disconnect events", async () => {
    const listeners = new Map<string, (...args: any[]) => void>();
    const injected: InjectedSolanaProvider = {
      isPhantom: true,
      connect: vi.fn(async () => ({
        publicKey: { toBase58: () => MOCK_PUBKEY_A, toBytes: () => new Uint8Array(32).fill(1) },
      })),
      on: (ev, fn) => listeners.set(ev, fn),
      off: (ev) => listeners.delete(ev),
    };
    const adapter = createInjectedWalletAdapter("Phantom", injected);
    await connectSolanaWallet(adapter);
    expect(getSolanaWalletState().pubkey).toBe(MOCK_PUBKEY_A);

    listeners.get("accountChanged")?.({ toBase58: () => MOCK_PUBKEY_B, toBytes: () => new Uint8Array(32).fill(2) });
    expect(getSolanaWalletState().pubkey).toBe(MOCK_PUBKEY_B);

    listeners.get("disconnect")?.();
    expect(getSolanaWalletState().connected).toBe(false);
  });

  it("signAndSend falls back cleanly to solana:signTransaction + RPC sendTransaction", async () => {
    const expectedSigBytes = new Uint8Array(64).fill(3);
    const expectedSigB58 = base58Encode(expectedSigBytes);

    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ jsonrpc: "2.0", id: 1, result: expectedSigB58 }),
    }));
    vi.stubGlobal("fetch", fetchMock);

    const signOnlyWallet: StdWallet = {
      name: "SignOnlyWallet",
      icon: "",
      chains: ["solana:mainnet"],
      accounts: [mockAccount(MOCK_PUBKEY_A)],
      features: {
        "solana:signTransaction": {
          version: "1.0.0",
          signTransaction: vi.fn(async ({ transaction }: { transaction: Uint8Array }) => [
            { signedTransaction: transaction },
          ]),
        },
      },
    };

    const sig = await signAndSend(
      signOnlyWallet,
      mockAccount(MOCK_PUBKEY_A),
      new Uint8Array([1, 2, 3, 4]),
      "solana:mainnet",
      "https://example.invalid/api/rpc",
    );

    expect(base58Encode(sig)).toBe(expectedSigB58);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("clicking Private Route CTA while disconnected invokes interactive connect instead of dead-ending", async () => {
    const uiSrc = readFileSync(resolve(__dirname, "../railgun/ui.ts"), "utf8");
    expect(uiSrc).toContain("subscribeSolanaWallet");
    expect(uiSrc).toContain("await deps.ensureSolConnected()");
    expect(uiSrc).not.toContain('setZkStatus("Connect your Solana wallet first.", true)');

    const mainSrc = readFileSync(resolve(__dirname, "../main.ts"), "utf8");
    expect(mainSrc).toContain("ensureSolConnected: requestInteractiveSolConnect");
    expect(mainSrc).toContain("await requestInteractiveSolConnect()");

    const walletSrc = readFileSync(resolve(__dirname, "../wallet.ts"), "utf8");
    expect(walletSrc).not.toMatch(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(/);
  });
});
