import { currentPage, PAGE_EVENT, showPage, type PageEventDetail } from "./v2/page-nav";
import * as shield from "./shield";
import * as funding from "./funding";
import * as ui from "./terminal";
import init, * as wasm from "./wasm/xmr_wasm.js";
import { formatUnits, format1e8, parseUnits, SOL_DECIMALS, XMR_DECIMALS } from "./amounts";
import { base58Encode, base64ToBytes } from "./base58";
import * as settingsMod from "./settings";
import {
  DEFAULT_XMR_PTLC_PROGRAM_ID,
  MONERO_STAGENET_NODE_PRESET,
  THORNODE,
  type Settings,
} from "./settings";
import { balanceLamports, getAccountInfo, getSlot, latestBlockhash, sendTransaction, signatureStatus } from "./solana-rpc";
import {
  OtcBoard, preferOtc, rankFills, runTaker, TAKER_STEPS, TakerAbort, verifiedOffers, DEFAULT_TAKER_CONFIG,
  type Fill, type OfferView, type PoolStatus, type StepState, type TakerDeps, type TakerStepId,
} from "./otc";
import { getConfirmedVaultBalance, getTxConfirmations, refundSweep, sendChurnXmr, sendXmr, startSigner, type SignerPort } from "./xmr-send";
import { executeResume, inspectSwap, resumableSwaps, type PendingPtlc, type ResumeDeps, type ResumePlan } from "./resume";
import { ASSETS, nativeToThor1e8, validateAssetAddress, type AssetSymbol } from "./thor-assets";
import {
  activeRoutes, computeRecipientSplits, computeSplitsFromBps, csprngHexId, executeDeferredLeg2,
  executeLocalChurn, formatRouteEntryLabel, loadRoutes, MIN_LEG_XMR_PICONEROS, MONERO_FEE_BUFFER_PICONEROS,
  PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS, PRIVATE_ROUTE_EXIT_AFFILIATE_BPS, PRIVATE_ROUTE_WAITING_MESSAGE,
  REQUIRED_XMR_CONFIRMATIONS, routeVisualStep, sampleDelaySchedule, selectPrivateRail,
  STREAMING_SWAP_INTERVAL, STREAMING_SWAP_QUANTITY, upsertRoute, validatePerLegMinimums, validateRouteDraft,
  type FundingPlanInput, type RouteDraftInput, type RouteRecord,
} from "./private-route";
import { resolveAsymmetricExitPlan, toUiRail, type ExitPlanResolution } from "./exit-rail";
import { DUAL_THORNODE_MAINNET, verifyMemolessRegistrationZeroTrust } from "./relay-guard";
import signerWasmUrl from "./signer-wasm/xmr_signer_wasm_bg.wasm?url";
import qrcode from "qrcode-generator";
import { errorMessage, thorGet } from "./thornode";
import {
  connectSolanaWallet,
  disconnectSolanaWallet,
  discoverWallets,
  getSolanaWalletState,
  scanAvailableWallets,
  setSolanaWalletBalance,
  signAndSend,
  signMessage,
  signTransaction,
  subscribeSolanaWallet,
  trySilentAutoReconnect,
  type SolanaChain,
  type SolanaWalletState,
  type StdAccount,
  type StdWallet,
} from "./wallet";
import { mountZkUi, type ZkUiHandle } from "./railgun/ui";
import { lockZkVault } from "./railgun/vault";
import { mountV2Ui, type V2UiHandle } from "./v2/ui";

type Dir = "sol_to_xmr" | "xmr_to_sol";
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const store = {
  get: (k: string) => { try { return localStorage.getItem(k) ?? ""; } catch { return ""; } },
  set: (k: string, v: string) => { try { localStorage.setItem(k, v); } catch { /* memory only */ } },
};
const routeStorage = {
  getItem: (k: string) => store.get(k) || null,
  setItem: (k: string, v: string) => store.set(k, v),
  removeItem: (k: string) => { try { localStorage.removeItem(k); } catch { /* memory only */ } },
};

interface ActiveQuote {
  pay: AssetSymbol;
  receive: AssetSymbol;
  body: string;
  amountNative: bigint;
  dest: string;
}

let settings: Settings = settingsMod.load();
let dir: Dir = "sol_to_xmr";
let vault: wasm.Vault | null = null;
let wallet: StdWallet | null = null;
let account: StdAccount | null = null;
let lastQuote: ActiveQuote | null = null;

// Live THORChain / OTC rail snapshots
let xmrPoolState: "LIVE" | "PAUSED" | "PENDING_LAUNCH" | "OFFLINE" = "PENDING_LAUNCH";
let haltXmrChain: number | null = null;
let liveOtcOfferCount = 0;
let lastVerifiedOffers: OfferView[] = [];
let boardChecked = false;
const feeText = () =>
  settings.affiliate ? "0.30% Entry · 0% Untagged Exit" : "0.00% Entry · 0% Untagged Exit";
function waitingText(){
 const pool=xmrPoolState==="OFFLINE"?"THORChain status unavailable":haltXmrChain===1?"THORChain XMR.XMR pending (HALTXMRCHAIN=1)":"THORChain XMR.XMR pending";
 const board=!settings.otcBoard?"OTC board not configured":!boardChecked?"OTC availability unconfirmed":liveOtcOfferCount+" live OTC offers";
 return pool+" · "+board;
}

// Private route state
let pendingRouteDraft: {
  draft: RouteDraftInput;
  fundingPlan: FundingPlanInput;
  shieldPlan: ReturnType<typeof shield.shieldDraft>;
  exitPlan: ExitPlanResolution;
  rail: ReturnType<typeof selectPrivateRail>;
  quoteSummary: string;
  expectedXmrPiconeros: bigint;
  minCheck: ReturnType<typeof validatePerLegMinimums>;
  allowSameVenueFallback: boolean;
} | null = null;
let pendingVaultWithdrawal: {
  amountPiconeros: bigint;
  amountDisplay: string;
  destination: string;
  rail: shield.Rail;
  solverOfferId?: string;
} | null = null;
let activeRouteId: string | null = null;
let routeBusy = false;
let storagePersisted: boolean | null = null;
let lastVaultConfirmations = 0;
const legPriorConfs = new Map<string, number>();
let payoutPoller: number | undefined;

// Standalone vault send state
let pendingVaultSend: { to: string; amountPiconeros: bigint; sweep: boolean } | null = null;
let lastVaultSpendablePiconeros: bigint | null = null;

const bases = () => THORNODE[settings.thorNet];

/** Switch to the dedicated Monero page and expand the local WASM wallet (replaces the old drawer tab). */
function openXmrVaultPage() {
  showPage("xmr");
  const lw = document.getElementById("xmr-local-wallet") as HTMLDetailsElement | null;
  if (!lw) return;
  lw.open = true;
  lw.scrollIntoView({ block: "start", behavior: "smooth" });
}

function status(msg: string, bad = false) {
  const el = $("status");
  if (currentPage() === "xmr") {
    $("wallet-status").textContent = msg;
    $("wallet-status").classList.toggle("bad", bad);
  }
  el.textContent = msg;
  el.className = bad ? "status bad" : "status";
}

function persistJournal(blobHex: string) {
  store.set("xmr-sol-journal", blobHex);
  renderJournal();
}

function renderJournal() {
  $("journal").textContent = vault ? JSON.stringify(JSON.parse(vault.journalPending()), null, 1) : "unlock the vault";
  renderResume();
  renderRoutesList();
}

function row(label: string, value: string): HTMLElement {
  const r = document.createElement("div");
  r.className = "row";
  const k = document.createElement("span");
  k.className = "label";
  k.textContent = label;
  const v = document.createElement("span");
  v.textContent = value;
  r.append(k, v);
  return r;
}

// ---------------------------------------------------------------- wallets (Unified Solana Wallet Store: Wallet Standard + Injected Fallback, zero MetaMask)

let solBalanceRequest = 0;
let lastSolBalanceExact: string | undefined;
let lastSyncedPubkey = "";
let zkUi: ZkUiHandle | null = null;
let v2Ui: V2UiHandle | null = null;
const pendingConnectResolvers: Array<(st: SolanaWalletState | null) => void> = [];

function flushPendingConnect(result: SolanaWalletState | null) {
  while (pendingConnectResolvers.length > 0) {
    const resolve = pendingConnectResolvers.shift();
    resolve?.(result);
  }
}

function setSolStatus(msg: string, bad = false) {
  const el = $("sol-status");
  if (!el) return;
  el.textContent = msg;
  el.classList.toggle("bad", bad);
}

function refreshSolBalance(pubkey: string) {
  const req = ++solBalanceRequest;
  ui.setBalanceError("SOL");
  setSolanaWalletBalance(undefined, undefined);
  void balanceLamports(settings.solanaRpc, pubkey).then((n) => {
    if (req !== solBalanceRequest || getSolanaWalletState().pubkey !== pubkey) return;
    const exact = formatUnits(n, SOL_DECIMALS);
    lastSolBalanceExact = exact;
    setSolanaWalletBalance(exact, undefined);
    setSolStatus("");
  }).catch((e) => {
    if (req !== solBalanceRequest || getSolanaWalletState().pubkey !== pubkey) return;
    const msg = (e as Error).message || "Solana RPC balance fetch failed";
    lastSolBalanceExact = undefined;
    setSolanaWalletBalance(undefined, msg);
    setSolStatus(`SOL balance error: ${msg}`, true);
  });
}

function applySolanaWalletState(st: SolanaWalletState) {
  wallet = st.wallet;
  account = st.account;
  lastSolBalanceExact = st.balanceExact;

  const acctPre = $("sol-account");
  const discBtn = $("sol-disconnect");

  if (st.connected && st.pubkey) {
    const pubkeyChanged = st.pubkey !== lastSyncedPubkey;
    if (st.balanceError) {
      ui.setAccount(st.pubkey);
      ui.setBalanceError("SOL", st.balanceError);
    } else {
      ui.setAccount(st.pubkey, st.balanceExact);
    }
    if (acctPre) {
      acctPre.textContent =
        st.balanceExact !== undefined
          ? `${st.pubkey}\nBalance: ${st.balanceExact} SOL`
          : st.pubkey;
    }
    if (discBtn) discBtn.hidden = false;
    if (!st.balanceError && !st.lastError) setSolStatus("");

    if (pubkeyChanged) {
      lastSyncedPubkey = st.pubkey;
      resetQuote();
      void inspectAll();
      refreshSolBalance(st.pubkey);
    }
    renderWallets([...st.wallets]);
    flushPendingConnect(st);
  } else {
    if (lastSyncedPubkey) {
      lastSyncedPubkey = "";
      solBalanceRequest++;
      ui.clearAccount();
      resetQuote();
    }
    if (acctPre) acctPre.textContent = "No wallet connected";
    if (discBtn) discBtn.hidden = true;
    if (st.lastError) setSolStatus(st.lastError, true);
    renderWallets([...st.wallets]);
  }
}

function openSolModal() {
  const dlg = $<HTMLDialogElement>("sol-card");
  if (!dlg.open) dlg.showModal();
}

async function requestInteractiveSolConnect(): Promise<SolanaWalletState | null> {
  const current = getSolanaWalletState();
  if (current.connected && current.wallet && current.account) return current;

  const available = scanAvailableWallets();
  renderWallets(available);

  if (available.length === 1) {
    setSolStatus(`Opening ${available[0].name} for approval…`);
    try {
      const next = await connectSolanaWallet(available[0]);
      const dlg = $<HTMLDialogElement>("sol-card");
      if (dlg.open) dlg.close();
      return next;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setSolStatus(msg, true);
      openSolModal();
      return null;
    }
  }

  if (available.length === 0) {
    setSolStatus("No Solana wallet detected — install or unlock Phantom or Solflare and click Retry detection.", true);
  } else {
    setSolStatus("Select your Solana wallet to connect.");
  }
  openSolModal();

  return await new Promise<SolanaWalletState | null>((resolve) => {
    pendingConnectResolvers.push(resolve);
  });
}

function renderWallets(ws: StdWallet[]) {
  const box = $("wallet-buttons");
  if (!box) return;
  const activeName = getSolanaWalletState().connected ? getSolanaWalletState().providerName.toLowerCase() : "";
  const popular = [
    "Phantom",
    "Solflare",
    "Backpack",
    "Coinbase Wallet",
    "Trust Wallet",
    "OKX Wallet",
    "Brave Wallet",
    "Exodus",
  ];
  const detected: Array<{ name: string; wallet: StdWallet }> = [];
  const seen = new Set<string>();
  for (const w of ws) {
    const key = w.name.trim().toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      detected.push({ name: w.name, wallet: w });
    }
  }
  const undetected: Array<{ name: string; wallet?: StdWallet }> = popular
    .filter((name) => !seen.has(name.toLowerCase()))
    .map((name) => ({ name }));
  const entries: Array<{ name: string; wallet?: StdWallet }> = [...detected, ...undetected];
  box.replaceChildren(...entries.map(({ name, wallet: w }) => {
    const b = document.createElement("button");
    b.type = "button";
    const isActive = Boolean(w && activeName && w.name.toLowerCase() === activeName);
    b.textContent = name + (!w ? " · Not detected" : isActive ? " · Connected" : " · Connect");
    b.dataset.provider = name;
    if (!w) { b.disabled = true; return b; }
    b.addEventListener("click", async () => {
      try {
        setSolStatus(`Opening ${w.name} for approval…`);
        await connectSolanaWallet(w);
        const dlg = $<HTMLDialogElement>("sol-card");
        if (dlg.open) dlg.close();
      } catch (e) {
        setSolStatus(e instanceof Error ? e.message : String(e), true);
      }
    });
    return b;
  }));
}

// ---------------------------------------------------------------- vault

async function checkStoragePersistence() {
  try {
    if (typeof navigator !== "undefined" && navigator.storage?.persist) {
      storagePersisted = await navigator.storage.persist();
    } else {
      storagePersisted = false;
    }
  } catch {
    storagePersisted = false;
  }
  if (storagePersisted === false) {
    const ws = $("wallet-status");
    if (!ws.textContent) {
      ws.textContent = "Warning: browser storage is ephemeral (not persisted). Back up your 25-word seed offline before funding.";
    }
  }
  syncRouteSummaryPreflight();
}

function zeroizeVolatileSession() {
  const pinEl = $<HTMLInputElement>("pin");
  if (pinEl) pinEl.value = "";
  const zkPinEl = $<HTMLInputElement>("zk-pin");
  if (zkPinEl) zkPinEl.value = "";
  lockZkVault();
  clearBackup();
  vault = null;
  lastVaultSpendablePiconeros = null;
  lastVaultConfirmations = 0;
  funding.setBackupVault("");
}

function onVault(v: wasm.Vault) {
  vault = v;
  store.set("xmr-sol-vault", v.sealedHex());
  try { v.journalLoad(store.get("xmr-sol-journal")); } catch (e) { status(`journal: ${(e as Error).message}`, true); }
  const addr = v.address("mainnet");
  $("vault-state").textContent = "unlocked";
  $("xmr-address").textContent = addr;
  $<HTMLButtonElement>("vault-backup").disabled = false;
  resetQuote();
  ui.setVault(true, addr);
  funding.setBackupVault(addr, async (positions, answers) =>
    v.verifySeedWords(Uint32Array.from(positions), [...answers]),
  );
  renderJournal();
  void checkStoragePersistence();
  void refreshReceived();
  void inspectAll();
  startPayoutPoller();
}

async function refreshReceived() {
  if (!vault || !settings.moneroLws) return;
  try {
    const base = settings.moneroLws.replace(/\/$/, "");
    const post = (path: string, body: string) => fetch(base + path, { method: "POST", headers: { "content-type": "application/json" }, body });
    await post("/login", vault.lwsRequest("mainnet", "login"));
    const info = await (await post("/get_address_info", vault.lwsRequest("mainnet", "address_info"))).json();
    $("xmr-received").textContent = `${formatUnits(BigInt(info.total_received ?? "0"), XMR_DECIMALS)} XMR (server-reported)`;
    try {
      const unspent = await (await post("/get_unspent_outs", vault.lwsRequest("mainnet", "unspent_outs"))).json();
      const totalSpendable = (unspent.outputs ?? []).reduce((sum: bigint, o: { amount?: string }) => sum + BigInt(o.amount ?? "0"), 0n);
      lastVaultSpendablePiconeros = totalSpendable;
      ui.setBalance("XMR", formatUnits(totalSpendable, XMR_DECIMALS));
    } catch {
      lastVaultSpendablePiconeros = null;
    }
  } catch (e) {
    $("xmr-received").textContent = `LWS error: ${(e as Error).message}`;
  }
}

async function handleVaultSendReview(req: { to: string; amount: string; sweep: boolean }) {
  pendingVaultSend = null;
  $("send-confirm").hidden = true;
  if (!vault) { $("send-note").textContent = "Unlock your XMR vault first."; return; }
  const to = req.to.trim();
  const addrErr = validateAssetAddress("XMR", to, (a) => { wasm.validateXmrDestination(a); });
  if (addrErr) { $("send-note").textContent = addrErr; return; }
  if (!settings.moneroLws || !settings.moneroNode) {
    $("send-note").textContent = "Configure both Monero LWS URL and Monero node URL in Settings before sending.";
    return;
  }
  try {
    let amountPico: bigint;
    if (req.sweep) {
      if (lastVaultSpendablePiconeros === null) await refreshReceived();
      const bal = lastVaultSpendablePiconeros ?? 0n;
      const feeReserve = 50_000_000n; // 0.00005 XMR conservative reserve; exact fee computed inside signer
      if (bal <= feeReserve) throw new Error("Spendable XMR balance is too small to sweep after network fee.");
      amountPico = bal - feeReserve;
    } else {
      amountPico = parseUnits(req.amount, XMR_DECIMALS);
      if (amountPico <= 0n) throw new Error("Enter a positive XMR amount.");
    }
    pendingVaultSend = { to, amountPiconeros: amountPico, sweep: req.sweep };
    $("send-note").textContent = `Ready to sign inside zero-network WASM worker (1 sorted get_outs, 0 retries): ${formatUnits(amountPico, XMR_DECIMALS)} XMR → ${short(to)}`;
    $("send-confirm").hidden = false;
  } catch (e) {
    $("send-note").textContent = (e as Error).message;
  }
}

async function executeVaultSend() {
  if (!pendingVaultSend || !vault) return;
  const pin = $<HTMLInputElement>("pin").value;
  if (pin.length < 6) { $("send-note").textContent = "Enter your Vault PIN above to authorize signing."; return; }
  const btn = $<HTMLButtonElement>("send-confirm");
  btn.disabled = true;
  try {
    signerPort ??= await startSigner(signerWasmUrl);
    const network: "mainnet" | "stagenet" = settings.moneroNode.includes("stagenet") ? "stagenet" : "mainnet";
    const swapId = `vault-send-${Date.now()}`;
    const tx = await sendXmr({
      swapId,
      intent: { network, kind: "thorchain", destination: pendingVaultSend.to, amount: pendingVaultSend.amountPiconeros.toString() },
      sealedHex: vault.sealedHex(),
      pin,
      unspentRequest: vault.lwsRequest(network, "unspent_outs"),
      io: { lws: (p, b) => moneroPost(settings.moneroLws, p, b), node: (p, b) => moneroPost(settings.moneroNode, p, b) },
      signer: signerPort,
      onStep: (m) => { $("send-note").textContent = m; },
    });
    $("send-note").textContent = `Broadcast OK: ${tx.tx_hash} (fee ${formatUnits(BigInt(tx.fee), XMR_DECIMALS)} XMR)`;
    pendingVaultSend = null;
    btn.hidden = true;
    void refreshReceived();
  } catch (e) {
    $("send-note").textContent = (e as Error).message;
  } finally {
    btn.disabled = false;
  }
}

// ---------------------------------------------------------------- THORChain status + multi-asset quote

async function refreshPool() {
  const pill = $("pool-pill");
  try {
    const [pools, inbound, haltRes] = await Promise.all([
      thorGet(bases(), wasm.thorPoolsPath()),
      thorGet(bases(), wasm.thorInboundPath()),
      thorGet(bases(), "/thorchain/mimir/key/HALTXMRCHAIN").catch(() => null),
    ]);
    haltXmrChain = haltRes && haltRes.status === 200 ? Number(haltRes.body.trim()) : null;
    const s = JSON.parse(wasm.thorPoolStatus(pools.body, inbound.body, "XMR.XMR"));
    xmrPoolState = s.status as "LIVE" | "PAUSED" | "PENDING_LAUNCH";
    const haltTag = haltXmrChain === 1 ? " · HALTXMRCHAIN=1" : "";
    pill.textContent = s.status === "LIVE"
      ? `XMR pool LIVE · depth ${format1e8(s.balance_asset)} XMR`
      : s.status === "PAUSED"
        ? `XMR pool PAUSED (${s.pool_status})${haltTag}`
        : `XMR pool PENDING LAUNCH${haltTag}`;
    ui.setPool(haltXmrChain===1?"Pending":s.status === "LIVE" ? "Live" : s.status === "PAUSED" ? "Paused" : "Pending");
    pill.className = `pill ${s.status === "LIVE" ? "live" : s.status === "PAUSED" ? "paused" : "pending"}`;
    zkUi?.syncMoneroPoolStatus(haltXmrChain, s.status === "LIVE");
    updateRoutePreview();
    return { pools: pools.body, inbound: inbound.body, status: s.status as PoolStatus };
  } catch (e) {
    xmrPoolState = "OFFLINE";
    ui.setPool("Offline");
    pill.textContent = "THORNode unreachable";
    pill.className = "pill paused";
    updateRoutePreview();
    throw e;
  }
}

function affiliate(bpsOverride?: number) {
  return settings.affiliate ? { affiliate: settings.affiliate, affiliate_bps: bpsOverride ?? settings.affiliateBps } : {};
}

let revision = 0;
function resetQuote() {
  revision++;
  document.getElementById("qr")?.remove();
  if (!otcBusy) $("status").textContent = "";
  lastQuote = null;
  $<HTMLButtonElement>("go").disabled = true;
  $("estimate").textContent = "—";
  $("fees").replaceChildren();
  $("route-pill").textContent = "";
}

async function getQuote() {
  resetQuote();
  const request = revision;
  status("");
  $<HTMLButtonElement>("go").disabled = true;
  $("fees").replaceChildren();
  try {
    const { pay, receive } = ui.swapTokens();
    if (pay === receive) throw new Error("Choose two different assets.");
    const payMeta = ASSETS[pay];
    const receiveMeta = ASSETS[receive];
    const amountNative = parseUnits($<HTMLInputElement>("amount").value, payMeta.decimals);
    if (amountNative <= 0n) throw new Error("Enter a positive amount.");
    const dest = $<HTMLInputElement>("dest").value.trim();

    const isSolXmr = (pay === "SOL" && receive === "XMR") || (pay === "XMR" && receive === "SOL");
    if (pay === "XMR" && !vault) throw new Error("Unlock your XMR vault first (required for the mandatory XMR refund address).");
    if (dest) {
      const addrErr = validateAssetAddress(receive, dest, (a) => wasm.thorValidateXmrAddress(a));
      if (addrErr) throw new Error(addrErr);
    }

    const amount1e8 = nativeToThor1e8(pay, amountNative);
    if (amount1e8 <= 0n) throw new Error(`Amount is below THORChain 1e8 precision for ${pay}.`);

    const refund = pay === "SOL" ? account?.address ?? "" : pay === "XMR" ? vault?.address("mainnet") ?? "" : "";
    const otcP = pay === "XMR" && receive === "SOL" && !ui.field("external").checked
      ? loadOtc(amountNative).catch((e) => { otcError = (e as Error).message; return [] as Fill[]; })
      : Promise.resolve([] as Fill[]);
    otcError = "";

    if (pay === "XMR" && receive === "SOL" && !otcBusy) {
      ui.field("size").value = ui.field("amount").value;
    }

    const pool = await refreshPool().catch(() => null);
    if (request !== revision) return;
    if (!pool) {
      const fills = await otcP;
      if (request !== revision) return;
      if (fills.length) return showOtc(fills, "THORNode unreachable");
      throw new Error(`THORNode unreachable${otcError ? `; OTC board: ${otcError}` : ""}`);
    }

    const { pools, inbound } = pool;
    let quoteBody = "", quoteError = "";
    try {
      const path = wasm.thorQuoteSwapPath(JSON.stringify({
        from_asset: payMeta.thorAsset,
        to_asset: receiveMeta.thorAsset,
        amount_1e8: amount1e8.toString(),
        ...(dest ? { destination: dest } : {}),
        ...(refund ? { refund_address: refund } : {}),
        ...affiliate(),
      }));
      const q = await thorGet(bases(), path);
      if (request !== revision) return;
      if (q.status === 200) quoteBody = q.body;
      else quoteError = errorMessage(q.body);
    } catch (e) { quoteError = (e as Error).message; }

    if (request !== revision) return;

    if (isSolXmr) {
      const decision = JSON.parse(wasm.routeDecision(JSON.stringify({
        direction: pay === "SOL" ? "sol_to_xmr" : "xmr_to_sol",
        amount_in: amountNative.toString(), max_slippage_bps: 100,
        destination: dest, refund_address: refund, ...affiliate(),
      }), pools, inbound, quoteBody, quoteError, "", Date.now()));
      const route = $("route-pill");
      route.textContent = decision.venue === "thorchain" ? "Route: THORChain" : "Route: xmr-ptlc P2P fallback";
      route.className = `pill ${decision.venue === "thorchain" ? "live" : "p2p"}`;

      const q = quoteBody ? JSON.parse(wasm.thorSummarizeQuote(quoteBody)) : null;
      const fills = await otcP;
      if (request !== revision) return;
      const thorOut = q && pay === "XMR" ? BigInt(q.expected_amount_out) * 10n : null;
      if (pay === "XMR" && preferOtc(pool.status, decision.venue, thorOut, fills[0] ?? null)) {
        const why = pool.status !== "LIVE" ? `THORChain XMR.XMR is ${pool.status.replace("_", " ")}`
          : decision.venue !== "thorchain" || thorOut === null ? `THORChain not usable (${JSON.stringify(decision.reasons)})`
          : `beats THORChain's ${formatUnits(thorOut, SOL_DECIMALS)} SOL net`;
        return showOtc(fills, why);
      }
      if (decision.venue !== "thorchain" || !quoteBody || !q) {
        status(`THORChain XMR.XMR is unavailable (${haltXmrChain === 1 ? "HALTXMRCHAIN=1" : JSON.stringify(decision.reasons)}).\n` + (pay === "XMR"
          ? `No fillable P2P OTC offer for this amount${settings.otcBoard ? "" : " (set an OTC board URL in Settings)"}${otcError ? ` (board: ${otcError})` : ""}.`
          : "Try an active L1 THORChain pair (SOL → BTC / ETH / USDC / LTC) or P2P OTC for XMR → SOL."));
        return;
      }
      renderQuoteDetails(pay, receive, amountNative, q);
      lastQuote = { pay, receive, body: quoteBody, amountNative, dest };
      $<HTMLButtonElement>("go").disabled = false;
      return;
    }

    // Active multi-asset THORChain L1 pairs (SOL, USDC, BTC, ETH, ZEC, LTC, plus XMR when live)
    const payStatus = JSON.parse(wasm.thorPoolStatus(pools, inbound, payMeta.thorAsset));
    const recStatus = JSON.parse(wasm.thorPoolStatus(pools, inbound, receiveMeta.thorAsset));
    const route = $("route-pill");
    if (payStatus.status !== "LIVE" || recStatus.status !== "LIVE") {
      route.textContent = "Pool unavailable";
      route.className = "pill paused";
      const which = payStatus.status !== "LIVE" ? `${pay} (${payStatus.status})` : `${receive} (${recStatus.status})`;
      status(`THORChain pool not live for ${which}${haltXmrChain === 1 && (pay === "XMR" || receive === "XMR") ? " (HALTXMRCHAIN=1)" : ""}.`, true);
      return;
    }
    if (!quoteBody) {
      route.textContent = "Quote unavailable";
      route.className = "pill paused";
      status(quoteError || "THORChain returned no quote for this amount.", true);
      return;
    }
    const q = JSON.parse(wasm.thorSummarizeQuote(quoteBody));
    route.textContent = `Route: THORChain (${settings.affiliate || "direct"} · ${settings.affiliateBps} bps)`;
    route.className = "pill live";
    renderQuoteDetails(pay, receive, amountNative, q);
    lastQuote = { pay, receive, body: quoteBody, amountNative, dest };
    $<HTMLButtonElement>("go").disabled = false;
  } catch (e) {
    status((e as Error).message, true);
  }
}

function renderQuoteDetails(pay: AssetSymbol, receive: AssetSymbol, amountNative: bigint, q: {
  expected_amount_out: string;
  fees: { liquidity: string; outbound: string; affiliate?: string; total_bps: number };
  total_swap_seconds?: number;
  outbound_delay_seconds?: number;
}) {
  const decimals = ASSETS[pay].decimals;
  const out = receive;
  const rate1e8 = (BigInt(q.expected_amount_out) * 10n ** BigInt(decimals)) / amountNative;
  $("fees").replaceChildren(
    row("Net rate", `1 ${pay} ≈ ${format1e8(rate1e8)} ${out}`),
    row("Expected out", `${format1e8(q.expected_amount_out)} ${out}`),
    row("Liquidity fee", `${format1e8(q.fees.liquidity)} ${out}`),
    row("Outbound fee", `${format1e8(q.fees.outbound)} ${out}`),
    row("Affiliate fee", `${format1e8(q.fees.affiliate ?? "0")} ${out} (${settings.affiliate || "none"} · ${settings.affiliateBps} bps)`),
    row("Total fees", `${q.fees.total_bps} bps`),
    row("Est. time", `${q.total_swap_seconds ?? q.outbound_delay_seconds ?? 0} s`),
  );
  $("estimate").textContent = format1e8(q.expected_amount_out);
}

// ---------------------------------------------------------------- P2P OTC (taker = Alice, XMR_TO_SOL offers)

const PROGRAM_ID_ENV = import.meta.env.VITE_XMR_PTLC_PROGRAM_ID || DEFAULT_XMR_PTLC_PROGRAM_ID;
const OTC_XMR_NET: "mainnet" | "stagenet" = import.meta.env.VITE_OTC_XMR_NETWORK === "stagenet" ? "stagenet" : "mainnet";
const SOL_CHAIN: SolanaChain = import.meta.env.VITE_SOLANA_CHAIN === "solana:devnet" ? "solana:devnet" : "solana:mainnet";
let otcError = "";
let otcBusy = false;
let otcSkew = 0; // board clock - local clock (s); signed timestamps use board time
const nowUnix = () => Math.floor(Date.now() / 1000) + otcSkew;

async function fetchVerifiedBoardOffers(): Promise<{ offers: OfferView[]; programId: string }> {
  if (!settings.otcBoard) throw new Error("Set an OTC board URL in Settings.");
  const board = new OtcBoard(settings.otcBoard);
  const [health, offers] = await Promise.all([board.health(), board.listOffers("XMR_TO_SOL")]);
  otcSkew = health.now_unix - Math.floor(Date.now() / 1000);
  ui.setBoard("Live");
  const verified = await verifiedOffers(offers, (p, m, sg) => wasm.ed25519Verify(p, m, sg));
  const now = nowUnix();
  boardChecked = true;
  lastVerifiedOffers = verified.filter((o) => o.expires_at_unix > now);
  liveOtcOfferCount = lastVerifiedOffers.length;
  updateRoutePreview();
  return { offers: verified, programId: health.program_id };
}

async function loadOtc(xmrPiconeros: bigint): Promise<Fill[]> {
  if (!settings.otcBoard) return [];
  const { offers } = await fetchVerifiedBoardOffers();
  return rankFills(offers, xmrPiconeros, nowUnix());
}

function hideOtc() {
  bookRequest++;
  $("otc-offers").hidden = true;
  $("otc-offers").querySelector("tbody")!.replaceChildren();
  $("empty").hidden = false;
  $("otc-why").textContent = "";
  $("empty-title").textContent = "No offers loaded";
  $("empty-note").textContent = "Enter an XMR amount or click Find offers to check signed offers.";
}

const short = (a: string) => `${a.slice(0, 4)}…${a.slice(-4)}`;

let pendingOtcFill: Fill | null = null;

function openOtcFillConfirm(f: Fill) {
  pendingOtcFill = f;
  const solReceive = formatUnits(f.solLamports, SOL_DECIMALS);
  const xmrSell = formatUnits(f.xmrPiconeros, XMR_DECIMALS);
  const rate = formatUnits(BigInt(f.offer.rate_piconeros_per_sol), XMR_DECIMALS);
  $("otc-fill-body").textContent = [
    `You receive · ${solReceive} SOL`,
    `You sell · ${xmrSell} XMR`,
    `Rate · ${rate} XMR/SOL`,
    `Required XMR confs · ${f.offer.required_xmr_confs}`,
    `Maker · ${f.offer.maker_sol_pubkey}`,
    `Escrow program · ${PROGRAM_ID_ENV}`,
    `Receiving SOL wallet · ${account?.address ?? "Connect Solana wallet first"}`,
  ].join("\n");
  $("otc-fill-note").textContent = !account
    ? "Connect your Solana wallet before confirming."
    : !vault
      ? "Unlock your local Neat XMR Vault before confirming."
      : "Atomic PTLC escrow: maker funds SOL first; XMR locks only after escrow verification.";
  $<HTMLDialogElement>("otc-fill-confirm").showModal();
}

async function confirmAndRunOtcFill() {
  const f = pendingOtcFill;
  if (!f || otcBusy) return;
  pendingOtcFill = null;
  $<HTMLDialogElement>("otc-fill-confirm").close();
  resetQuote();
  ui.setOtcActive(true);
  $("otc-steps").replaceChildren();
  $("otc-steps").hidden = false;
  for (const action of document.querySelectorAll<HTMLButtonElement>("#otc-offers button,#refresh,#size,#quote")) action.disabled = true;
  await takeOtc(f);
  hideOtc();
  ui.field("size").disabled = ui.field("refresh").disabled = false;
  resetQuote();
  ui.setOtcActive(false);
}

function showOtc(fills: Fill[], why: string, fromSwap = true) {
  ui.setBoard("Live");
  if (fromSwap) {
    const route = $("route-pill");
    route.textContent = "Route: P2P OTC";
    route.className = "pill p2p";
    if (!$("swap-card").hidden) ui.selectTab("book");
  }
  $("otc-offers").hidden = !fills.length;
  $("empty").hidden = !!fills.length;
  $("empty-title").textContent = "No active signed offers";
  $("empty-note").textContent = "OTC board is live on mainnet. Post a maker offer or try another XMR size.";
  $("otc-why").textContent = `${why}. Atomic swap against xmr-ptlc (${short(PROGRAM_ID_ENV)}): no pool, no slippage, exact maker quote.`;
  const tbody = $("otc-offers").querySelector("tbody")!;
  tbody.replaceChildren(...fills.map((f, i) => {
    const tr = document.createElement("tr");
    if (i === 0) tr.className = "best";
    const cell = (t: string) => { const td = document.createElement("td"); td.textContent = t; return td; };
    const rate = formatUnits(BigInt(f.offer.rate_piconeros_per_sol), XMR_DECIMALS);
    const size = `${formatUnits(BigInt(f.offer.min_sol_lamports), SOL_DECIMALS)}–${formatUnits(BigInt(f.offer.max_sol_lamports), SOL_DECIMALS)}`;
    const solOut = `${formatUnits(f.solLamports, SOL_DECIMALS)} SOL`;
    const get = `${solOut} for ${formatUnits(f.xmrPiconeros, XMR_DECIMALS)} XMR`;
    const td = document.createElement("td");
    const b = document.createElement("button");
    b.textContent = "Fill";
    b.setAttribute("aria-label", "Fill " + get);
    b.dataset.offer = f.offer.offer_id;
    b.className = i === 0 ? "primary" : "";
    b.disabled = otcBusy;
    b.addEventListener("click", () => {
      if (otcBusy) return;
      openOtcFillConfirm(f);
    });
    td.append(b);
    tr.append(cell("Sell XMR"), cell(solOut), cell(rate), cell(size), cell(String(f.offer.required_xmr_confs)), td);
    const info = document.createElement("tr");
    const terms = cell(get + " · " + short(f.offer.maker_sol_pubkey));
    terms.colSpan = 6;
    info.append(terms);
    const group = document.createDocumentFragment();
    group.append(tr, info);
    return group;
  }));
  if (!fills.length) $("otc-why").textContent = `${why}. No fillable OTC offer right now.`;
  if (!otcBusy) $("otc-steps").hidden = true;
}

const stepState = new Map<TakerStepId, { state: StepState; note: string }>();

function renderSteps() {
  $("otc-steps").replaceChildren(...TAKER_STEPS.map((s) => {
    const li = document.createElement("li");
    const st = stepState.get(s.id);
    if (st) li.dataset.state = st.state;
    li.textContent = s.label;
    if (st?.note) { const n = document.createElement("span"); n.className = "note"; n.textContent = st.note; li.append(n); }
    return li;
  }));
}

function otcStatus(msg: string, bad = false) {
  const el = $("otc-status");
  if (currentPage() === "xmr") {
    $("wallet-status").textContent = msg;
    $("wallet-status").classList.toggle("bad", bad);
  }
  el.textContent = msg;
  el.className = bad ? "status bad" : "status";
}

async function takeOtc(fill: Fill) {
  if (otcBusy) return;
  try {
    if (!wallet || !account) throw new Error("connect a Solana wallet (it receives the SOL and signs the board messages)");
    if (!vault) throw new Error("unlock the vault: the XMR is sent from it");
    if (!settings.moneroLws || !settings.moneroNode) throw new Error("configure your Monero LWS and node URLs in Settings");
    const pin = $<HTMLInputElement>("pin").value;
    if (pin.length < 6) throw new Error("enter the vault PIN (the signer re-unseals the vault for the XMR lock)");
    const board = new OtcBoard(settings.otcBoard);
    const health = await board.health();
    otcSkew = health.now_unix - Math.floor(Date.now() / 1000);
    if (PROGRAM_ID_ENV && health.program_id !== PROGRAM_ID_ENV) throw new Error(`board program ${health.program_id} != configured VITE_XMR_PTLC_PROGRAM_ID ${PROGRAM_ID_ENV}`);
    const programId = PROGRAM_ID_ENV || health.program_id;
    const w = wallet, acct = account, v = vault;
    const rpcUrl = settings.solanaRpc;
    signerPort ??= await startSigner(signerWasmUrl);
    const sp = signerPort;
    otcBusy = true;
    stepState.clear();
    renderSteps();
    otcStatus(`Program ${programId}`);
    const deps: TakerDeps = {
      board,
      signer: { address: acct.address, signMessage: (m) => signMessage(w, acct, m) },
      verify: (p, m, sg) => wasm.ed25519Verify(p, m, sg),
      wasm: {
        newSession: (role, id, a, b) => new wasm.PtlcSession(role, id, a, b),
        escrowPda: (p, id, b) => JSON.parse(wasm.escrowPda(p, id, b)).address,
        decodeEscrow: (d) => wasm.decodeEscrow(d),
        verifyLockClaimPartial: (t, p, a, b, e) => wasm.verifyLockClaimPartial(t, p, a, b, e),
        verifyLockClaimSigned: (t, p, a, b, e) => wasm.verifyLockClaimSigned(t, p, a, b, e),
      },
      solana: {
        getAccountInfo: (a, c) => getAccountInfo(rpcUrl, a, c),
        getSlot: () => getSlot(rpcUrl, "processed"),
        latestBlockhash: () => latestBlockhash(rpcUrl),
        sendTransaction: (t) => sendTransaction(rpcUrl, t),
        signatureStatus: (sg) => signatureStatus(rpcUrl, sg),
      },
      signTransaction: (tx) => signTransaction(w, acct, tx, SOL_CHAIN),
      lockXmr: lockXmrWith(v, pin, sp, (m) => otcStatus(m)),
      journal: (entry) => persistJournal(v.journalRecord(entry)),
      progress: (p) => { store.set(`xmr-sol-otc-${p.swap_id || "new"}`, JSON.stringify(p)); store.set("xmr-sol-otc-last", p.swap_id); },
      nowUnix,
      sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
      randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
      onStep: (id, state, note) => { stepState.set(id, { state, note }); renderSteps(); },
    };
    const res = await runTaker(deps, { ...DEFAULT_TAKER_CONFIG, programId, network: OTC_XMR_NET }, { offer: fill.offer, solLamports: fill.solLamports });
    otcStatus(`Done: ${formatUnits(fill.solLamports, SOL_DECIMALS)} SOL claimed to ${acct.address}\nfinalize_claim ${res.finalizeSig}\nXMR lock ${res.xmrTxHash}`);
    refreshSolBalance(acct.address);
  } catch (e) {
    const a = e instanceof TakerAbort ? e : null;
    otcStatus(`${a ? `Aborted at "${a.step}" (${a.reason}): ` : ""}${(e as Error).message}` + (a?.xmrAtRisk
      ? "\nYour XMR may already be in the shared address. Keep this browser's journal: if the maker refunds, its execute_refund reveals s_b and the XMR becomes recoverable with your journaled share."
      : a ? "\nNothing was sent from your vault." : ""), true);
  } finally {
    otcBusy = false;
  }
}

function lockXmrWith(v: wasm.Vault, pin: string, sp: SignerPort, onStep: (m: string) => void): TakerDeps["lockXmr"] {
  return (intent, onSigned) => sendXmr({
    swapId: intent.swapId,
    intent: { network: intent.network, kind: "ptlc_lock", destination: intent.destination, amount: intent.amount },
    sealedHex: v.sealedHex(), pin, unspentRequest: v.lwsRequest(intent.network, "unspent_outs"),
    io: { lws: (p, b) => moneroPost(settings.moneroLws, p, b), node: (p, b) => moneroPost(settings.moneroNode, p, b) },
    signer: sp, onStep,
    onSigned: (sg) => onSigned?.({ tx_hash: sg.tx_hash, payment_output: sg.payment_output }),
  });
}

// ---------------------------------------------------------------- resume in-flight swaps (crash recovery)

const resumePlans = new Map<string, ResumePlan>();
let resumeBusy = false;

function resumeStatus(msg: string, bad = false) {
  const el = $("resume-status");
  if (currentPage() === "xmr") {
    $("wallet-status").textContent = msg;
    $("wallet-status").classList.toggle("bad", bad);
  }
  el.textContent = msg;
  el.className = bad ? "status bad" : "status";
}

function pendingPtlc(): PendingPtlc[] {
  return vault ? resumableSwaps(JSON.parse(vault.journalPending())) : [];
}

function renderResume() {
  const card = $("resume-card");
  const swaps = pendingPtlc();
  ui.setPending(vault ? JSON.parse(vault.journalPending()).length : 0);
  card.classList.toggle("hidden", swaps.length === 0);
  $("resume-list").replaceChildren(...swaps.map((e) => {
    const div = document.createElement("div");
    div.className = "resume-row";
    const plan = resumePlans.get(e.swap_id);
    const head = document.createElement("div");
    head.className = "mono small";
    head.textContent = `${short(e.swap_id)} · ${e.status} · step ${e.step || "—"} · ${formatUnits(BigInt(e.amount_piconeros || "0"), XMR_DECIMALS)} XMR → ${formatUnits(BigInt(e.amount_lamports || "0"), SOL_DECIMALS)} SOL`;
    const note = document.createElement("div");
    note.className = "small muted";
    note.textContent = plan
      ? `escrow ${plan.escrowState} @ slot ${plan.slot}: ${plan.note}${plan.slotsToT2 !== undefined ? ` (~${Math.max(0, Math.round(Number(plan.slotsToT2) * 0.4 / 60))} min)` : ""}`
      : "not inspected yet";
    const buttons = document.createElement("div");
    buttons.className = "buttons";
    const btn = (label: string, fn: () => void, primary = false) => {
      const b = document.createElement("button");
      b.textContent = label;
      b.disabled = resumeBusy;
      if (primary) b.className = "primary";
      b.addEventListener("click", fn);
      buttons.append(b);
    };
    btn("Check", () => void inspectOne(e));
    if (plan?.action === "continue_or_abort") {
      btn("Continue (lock XMR)", () => void runResume(e, plan, "continue"), true);
      btn("Abort", () => void runResume(e, plan, "abort"));
    } else if (plan && plan.action !== "wait" && plan.action !== "error") {
      btn(plan.label, () => void runResume(e, plan), true);
    }
    div.append(head, note, buttons);
    return div;
  }));
}

function resumeDeps(): ResumeDeps {
  if (!wallet || !account) throw new Error("connect the Solana wallet that took the swap");
  if (!vault) throw new Error("unlock the vault");
  const w = wallet, acct = account, v = vault;
  const rpcUrl = settings.solanaRpc;
  const pin = $<HTMLInputElement>("pin").value;
  const io = { lws: (p: string, b: string) => moneroPost(settings.moneroLws, p, b), node: (p: string, b: string) => moneroPost(settings.moneroNode, p, b) };
  const signer = async () => (signerPort ??= await startSigner(signerWasmUrl));
  return {
    board: new OtcBoard(settings.otcBoard),
    signer: { address: acct.address, signMessage: (m) => signMessage(w, acct, m) },
    verify: (p, m, sg) => wasm.ed25519Verify(p, m, sg),
    wasm: {
      decodeEscrow: (d) => wasm.decodeEscrow(d),
      verifyLockClaimPartial: (t, p, a, b, e) => wasm.verifyLockClaimPartial(t, p, a, b, e),
      verifyLockClaimSigned: (t, p, a, b, e) => wasm.verifyLockClaimSigned(t, p, a, b, e),
      finalizeClaimTx: (id, p, a, e, bh) => {
        const s = wasm.PtlcSession.fromJournal(v, id);
        try { return s.finalizeClaimTx(p, a, e, bh); } finally { s.free(); }
      },
      slashGriefTx: (p, a, e, bh) => wasm.slashGriefTx(p, a, e, bh),
      closeEscrowTx: (p, c, e, bh) => wasm.closeEscrowTx(p, c, e, bh),
    },
    solana: {
      getAccountInfo: (a, c) => getAccountInfo(rpcUrl, a, c),
      getSlot: () => getSlot(rpcUrl, "processed"),
      latestBlockhash: () => latestBlockhash(rpcUrl),
      sendTransaction: (t) => sendTransaction(rpcUrl, t),
      signatureStatus: (sg) => signatureStatus(rpcUrl, sg),
    },
    signTransaction: (tx) => signTransaction(w, acct, tx, SOL_CHAIN),
    progress: (p) => store.set(`xmr-sol-otc-${p.swap_id}`, JSON.stringify(p)),
    nowUnix,
    sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
    pending: () => JSON.parse(v.journalPending()),
    journalUpdate: (id, patch) => persistJournal(v.journalUpdate(id, JSON.stringify(patch))),
    refundSweep: async (req) => {
      if (pin.length < 6) throw new Error("enter the vault PIN (the signer re-unseals the vault and journal for the sweep)");
      if (!settings.moneroNode) throw new Error("configure your Monero node URL in Settings");
      return refundSweep({
        swapId: req.swapId, network: OTC_XMR_NET, sealedHex: v.sealedHex(), pin, journalHex: store.get("xmr-sol-journal"),
        sB: req.sB, lockTxHash: req.lockTxHash, lockOutput: req.lockOutput, io, signer: await signer(),
        onStep: (m) => resumeStatus(m), onSigned: (sg) => req.onSigned(sg.tx_hash),
      });
    },
    lockXmr: (intent, onSigned) => signer().then((sp) => lockXmrWith(v, pin, sp, (m) => resumeStatus(m))(intent, onSigned)),
  };
}

async function inspectOne(e: PendingPtlc) {
  try {
    const { plan } = await inspectSwap(resumeDeps(), e, DEFAULT_TAKER_CONFIG.revealGuardSlots);
    resumePlans.set(e.swap_id, plan);
    resumeStatus("");
  } catch (err) { resumeStatus((err as Error).message, true); }
  renderResume();
}

async function inspectAll() {
  if (!vault || !account || !settings.solanaRpc) return;
  for (const e of pendingPtlc()) await inspectOne(e);
}

async function runResume(e: PendingPtlc, plan: ResumePlan, choice?: "continue" | "abort") {
  if (resumeBusy) return;
  resumeBusy = true;
  renderResume();
  try {
    const out = await executeResume(resumeDeps(), { ...DEFAULT_TAKER_CONFIG, programId: e.program_id || PROGRAM_ID_ENV, network: OTC_XMR_NET }, e, plan, choice);
    resumeStatus(`${short(e.swap_id)}: ${out.action} done${out.sigs.length ? ` (${out.sigs.join(", ")})` : ""}${out.xmrSweepTx ? `\nXMR sweep ${out.xmrSweepTx}` : ""}${out.result ? `\nfinalize_claim ${out.result.finalizeSig}` : ""}`);
    if (account) refreshSolBalance(account.address);
  } catch (err) {
    const a = err instanceof TakerAbort ? err : null;
    resumeStatus(`${short(e.swap_id)}: ${a ? `${a.reason}: ` : ""}${(err as Error).message}`, true);
  } finally {
    resumeBusy = false;
    resumePlans.delete(e.swap_id);
    renderJournal();
    void inspectOne(e);
  }
}

// ---------------------------------------------------------------- Private Route (Strictly XMR-Only 2-Leg + crash-safe resume)

function routeStatus(msg: string, bad = false) {
  const el = $("route-status");
  el.textContent = msg;
  el.classList.toggle("bad", bad);
}

function updateRoutePreview() {
  const draft = ui.routeDraft();
  const rail = selectPrivateRail({
    xmrPoolStatus: xmrPoolState,
    haltXmrChain,
    liveOtcOfferCount,
  });
  const eta = rail.rail==="unavailable"?"XMR only":draft.funding.preset==="instant"?rail.etaBase:draft.delay;
  ui.setPreview(rail.rail==="unavailable"?(xmrPoolState==="OFFLINE"?"XMR.XMR offline":"XMR.XMR pending"):rail.label,eta,rail.rail==="thorchain_xmr"?"thor":rail.rail==="otc_ptlc"?"ptlc":undefined);
  $("rail-wait").hidden=rail.rail==="thorchain_xmr";
  $("wait-title").textContent=rail.rail==="otc_ptlc"?"P2P offers available":"Waiting for XMR liquidity";
  $("wait-note").textContent=waitingText();
}

function renderRoutesList() {
  const routes = activeRoutes(loadRoutes(routeStorage));
  const current = routes.find((r) => r.id === activeRouteId) ?? routes[0];
  const step = current ? routeVisualStep(current.stage) : 0;
  ui.setRoutes(
    routes.map((r) => ({
      label: formatRouteEntryLabel(r),
      active: r.stage === "leg1_sent" || r.stage === "holding" || r.stage === "leg2_sweeping",
      resume: () => {
        if (r.stage === "leg1_pending" && !funding.backupVerified()) {
          $("release-note").textContent = "Verify your 25-word seed backup before funding a new route.";
          funding.openBackup();
          return;
        }
        if (r.delayPreset) {
          $<HTMLDialogElement>("journal-card").close();
          ui.selectTab("route");
          activeRouteId = r.id;
          void resumePrivateRoute(r.id);
          return;
        }
        funding.reviewLegacy(formatRouteEntryLabel(r), () => {
          $<HTMLDialogElement>("journal-card").close();
          ui.selectTab("route");
          activeRouteId = r.id;
          void resumePrivateRoute(r.id);
        });
      },
    })),
    step,
    routes.flatMap((route, idx) =>
      route.recipients.flatMap((recipient, i) => {
        if (recipient.status === "settled" || recipient.status === "broadcast" || recipient.status === "cancelled") {
          return [];
        }
        const legKey = recipient.legId ?? `${route.id}-leg-${i}`;
        // Display only journal-provided metadata. Never derive active rails from the editable preview.
        const exit = "exitRail" in recipient ? recipient.exitRail : undefined;
        const churn = "churnConfs" in route ? route.churnConfs : undefined;
        const priorConfs = i === 0 ? REQUIRED_XMR_CONFIRMATIONS : (legPriorConfs.get(legKey) ?? 0);
        const effConfs =
          route.stage === "leg1_pending" || route.stage === "leg1_sent"
            ? 0
            : Math.min(lastVaultConfirmations, priorConfs);
        const isManual = !!recipient.manual || route.delayPreset === "park";
        const isAuto = !isManual && route.releasePolicy === "auto";
        const legStatus =
          route.stage === "leg1_pending"
            ? "Awaiting source funding"
            : route.stage === "leg1_sent"
              ? "Waiting for Leg 1 into XMR vault"
              : recipient.paused
                ? recipient.note || "Paused: Review Quote"
                : i > 0 && priorConfs < REQUIRED_XMR_CONFIRMATIONS
                  ? `Waiting for prior change output (${priorConfs}/10 XMR confs)`
                  : undefined;
        return [{
          label: `${routes.length > 1 ? `Route ${idx + 1} · ` : ""}Recipient ${i + 1} · ${recipient.percent}%`,
          routeGroup: route.id,
          exitRail: exit === "ptlc" || exit === "thor" ? exit as shield.Rail : undefined,
          churnConfs: typeof churn === "number" && Number.isSafeInteger(churn) && churn >= 0 ? churn : undefined,
          confirmations: effConfs,
          releaseAtUnix: recipient.releaseAtUnix ?? (route.holdUntilUnix || undefined),
          manual: isManual,
          paused: !!recipient.paused,
          auto: isAuto,
          status: legStatus,
          release:
            route.stage === "vault_confirmed" || route.stage === "holding" || route.stage === "leg2_sweeping"
              ? () => void releaseRouteLeg(route.id, i, true)
              : undefined,
          sweep:
            route.stage === "vault_confirmed" || route.stage === "holding" || route.stage === "leg2_sweeping"
              ? () => cancelRouteToVault(route.id)
              : undefined,
          cancel:
            !isManual && (route.stage === "holding" || route.stage === "vault_confirmed" || route.stage === "leg2_sweeping")
              ? () => cancelLegDelay(route.id, i)
              : undefined,
        }];
      }),
    ),
  );
}

function cancelLegDelay(routeId: string, legIndex: number) {
  const rec = loadRoutes(routeStorage).find((r) => r.id === routeId);
  if (!rec) return;
  rec.releasePolicy = "confirm";
  const leg = rec.recipients[legIndex];
  if (leg && leg.status !== "broadcast" && leg.status !== "settled") {
    leg.manual = true;
    leg.releaseAtUnix = null;
    leg.paused = false;
  }
  upsertRoute(routeStorage, rec);
  $("release-note").textContent = `Delay cancelled for Recipient ${legIndex + 1}. Funds stay in your local XMR vault until you click Release Now or Sweep.`;
  renderRoutesList();
}

function cancelRouteToVault(routeId: string) {
  const rec = loadRoutes(routeStorage).find((r) => r.id === routeId);
  if (rec) {
    rec.releasePolicy = "confirm";
    for (const leg of rec.recipients) {
      if (leg.status !== "broadcast" && leg.status !== "settled") {
        leg.status = "cancelled";
        leg.manual = true;
        leg.releaseAtUnix = null;
      }
    }
    rec.stage = "settled";
    upsertRoute(routeStorage, rec);
    renderRoutesList();
  }
  $<HTMLDialogElement>("journal-card").close();
  openXmrVaultPage();
  $("wallet-status").textContent = "Remaining XMR stays in your local vault. Use Send / Sweep XMR below to move it to any address.";
}

function dualThorNodes(): readonly string[] {
  if (settings.thorNet === "mainnet") return DUAL_THORNODE_MAINNET;
  const b = bases();
  return b.length >= 2 ? b : DUAL_THORNODE_MAINNET;
}

async function releaseRouteLeg(routeId: string, legIndex: number, manualOverride: boolean) {
  if (!vault) {
    $("release-note").textContent = "Unlock your local XMR Vault first.";
    renderRoutesList();
    return;
  }
  if (!settings.memolessRelay) {
    $("release-note").textContent = "Configure the Memoless relay URL in Settings.";
    renderRoutesList();
    return;
  }
  if (!settings.moneroLws || !settings.moneroNode) {
    $("release-note").textContent = "Configure Monero LWS and node URLs in Settings.";
    renderRoutesList();
    return;
  }
  const pin = $<HTMLInputElement>("pin").value;
  if (pin.length < 6) {
    $("release-note").textContent = "Enter your Vault PIN in the XMR Vault drawer to sign Leg 2.";
    renderRoutesList();
    return;
  }
  const activeVault = vault;
  const refund = activeVault.address("mainnet");
  const io = {
    lws: (p: string, b: string) => moneroPost(settings.moneroLws, p, b),
    node: (p: string, b: string) => moneroPost(settings.moneroNode, p, b),
  };
  try {
    const outcome = await executeDeferredLeg2({
      routeId,
      legIndex,
      storage: routeStorage,
      manualOverride,
      refundAddress: refund,
      thorNodes: dualThorNodes(),
      getVaultConfirmations: async () => {
        const bal = await getConfirmedVaultBalance(io, activeVault.lwsRequest("mainnet", "unspent_outs"), REQUIRED_XMR_CONFIRMATIONS);
        lastVaultSpendablePiconeros = bal.totalPiconeros;
        lastVaultConfirmations = bal.maxConfirmations;
        return bal.maxConfirmations;
      },
      getTxConfirmations: async (txHash) => getTxConfirmations(io, txHash),
      fetchLiveLeg2Quote: async (leg, amountPiconeros) => {
        const rec = loadRoutes(routeStorage).find((r) => r.id === routeId)!;
        // Untagged streaming quote: NO affiliate / affiliate_bps on Leg 2 exit!
        const qPath = wasm.thorQuoteSwapPath(JSON.stringify({
          from_asset: ASSETS.XMR.thorAsset,
          to_asset: ASSETS[rec.target].thorAsset,
          amount_1e8: wasm.piconerosToThor1e8(amountPiconeros.toString()),
          destination: leg.address,
          refund_address: refund,
          streaming_interval: STREAMING_SWAP_INTERVAL,
          streaming_quantity: STREAMING_SWAP_QUANTITY,
        }));
        const qRes = await thorGet(bases(), qPath);
        if (qRes.status !== 200) throw new Error(errorMessage(qRes.body));
        const q = JSON.parse(wasm.thorSummarizeQuote(qRes.body));
        return {
          slippageBps: Number(q.fees?.total_bps ?? 0),
          expectedOut1e8: BigInt(q.expected_amount_out ?? "0"),
        };
      },
      registerMemoless: async (leg, amountPiconeros) => {
        routeStatus(`Leg 2 (${legIndex + 1}): registering untagged streaming exit (0 bps, 1/0) for ${short(leg.address)}…`);
        const regRes = await fetch(settings.memolessRelay.replace(/\/$/, "") + "/api/memoless/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            sol_destination: leg.address,
            xmr_refund_address: refund,
            amount_piconeros: amountPiconeros.toString(),
            limit_1e8: "0",
            streaming_interval: STREAMING_SWAP_INTERVAL,
            streaming_quantity: STREAMING_SWAP_QUANTITY,
            affiliate_bps: PRIVATE_ROUTE_EXIT_AFFILIATE_BPS,
            turnstile_token: await turnstileToken("route-status"),
          }),
        });
        const reg = await regRes.json();
        if (!regRes.ok) throw new Error(`relay: ${reg.error ?? regRes.status} ${reg.message ?? ""}`);
        return reg;
      },
      executePtlcSolverExit: async (leg, amountPiconeros) => {
        const { offers } = await fetchVerifiedBoardOffers();
        const fills = rankFills(offers, amountPiconeros, nowUnix());
        const picked =
          (leg.solverOfferId ? fills.find((f) => f.offer.offer_id === leg.solverOfferId) : null) ??
          fills[0];
        if (!picked) throw new Error("No live signed xmr-ptlc solver matches this exit leg.");
        await takeOtc(picked);
        return { tx_hash: `ptlc:${picked.offer.offer_id}` };
      },
      onVerifiedBeforeSign: async (verified, reg) => {
        const pf = JSON.parse(wasm.memolessPreflight(
          JSON.stringify(await memolessConfig()),
          verified.registrationBody,
          "XMR.XMR",
          verified.memo,
          verified.checkBody,
          verified.amount1e8.toString(),
          await thorHeight(),
        ));
        persistJournal(activeVault.journalRecord(JSON.stringify({
          kind: "memoless",
          registration_hash: reg.registration_hash,
          reference: verified.reference,
          memo: verified.memo,
          xmr_refund_addr: refund,
          encoded_piconeros: Number(verified.exactPiconeros),
          inbound_addr: verified.inboundAddress,
          expiry_height: pf.expires_at,
          status: "Prepared",
        })));
      },
      signAndBroadcastXmr: async (verified, reg) => {
        signerPort ??= await startSigner(signerWasmUrl);
        const tx = await sendXmr({
          swapId: reg.registration_hash,
          intent: {
            network: "mainnet",
            kind: "thorchain",
            destination: verified.inboundAddress,
            amount: verified.exactPiconeros.toString(),
          },
          sealedHex: activeVault.sealedHex(),
          pin,
          unspentRequest: activeVault.lwsRequest("mainnet", "unspent_outs"),
          io,
          signer: signerPort,
          onStep: (m) => routeStatus(`Leg 2 (${legIndex + 1}): ${m}`),
        });
        persistJournal(activeVault.journalRecord(JSON.stringify({
          kind: "memoless",
          registration_hash: reg.registration_hash,
          reference: verified.reference,
          memo: verified.memo,
          xmr_refund_addr: refund,
          encoded_piconeros: Number(verified.exactPiconeros),
          inbound_addr: verified.inboundAddress,
          expiry_height: verified.expiresAt,
          status: "Broadcast",
        })));
        return tx;
      },
    });
    if (outcome.status === "paused_review_quote") {
      $("release-note").textContent = `Leg ${legIndex + 1} paused for review: ${outcome.reason}`;
      routeStatus(`Leg ${legIndex + 1} paused: ${outcome.reason}`, true);
    } else if (outcome.status === "waiting_churn") {
      $("release-note").textContent = `Waiting for 1-hop local XMR churn (${outcome.churnConfirmations}/10 confs) before Leg ${legIndex + 1} can release.`;
    } else if (outcome.status === "waiting_confirmations") {
      $("release-note").textContent = `Waiting for 10 Monero confirmations before Leg ${legIndex + 1} can release.`;
    } else if (outcome.status === "broadcast") {
      $("release-note").textContent = `Leg ${legIndex + 1} broadcast via ${outcome.rail} (${short(outcome.txHash)}).`;
      routeStatus(`Leg 2 (${legIndex + 1}) broadcast via ${outcome.rail}: ${short(outcome.txHash)}`);
    } else if (outcome.status === "locked_by_other_tab") {
      $("release-note").textContent = `Leg ${legIndex + 1} is currently being executed in another open tab.`;
    }
  } catch (e) {
    const msg = (e as Error).message;
    $("release-note").textContent = msg;
    routeStatus(msg, true);
  } finally {
    renderRoutesList();
  }
}

async function pollRoutePayouts() {
  if (!vault || !settings.moneroLws || !settings.moneroNode) return;
  const routes = activeRoutes(loadRoutes(routeStorage)).filter(
    (r) => r.stage === "vault_confirmed" || r.stage === "churning" || r.stage === "holding" || r.stage === "leg2_sweeping",
  );
  if (!routes.length) return;
  const activeVault = vault;
  const io = {
    lws: (p: string, b: string) => moneroPost(settings.moneroLws, p, b),
    node: (p: string, b: string) => moneroPost(settings.moneroNode, p, b),
  };
  try {
    const bal = await getConfirmedVaultBalance(io, activeVault.lwsRequest("mainnet", "unspent_outs"), REQUIRED_XMR_CONFIRMATIONS);
    lastVaultSpendablePiconeros = bal.totalPiconeros;
    lastVaultConfirmations = bal.maxConfirmations;
  } catch {
    return;
  }
  const pin = $<HTMLInputElement>("pin").value;
  const now = Math.floor(Date.now() / 1000);
  for (const r of routes) {
    // 1-Hop Local XMR Subaddress Churn gate before release timing / Leg 2
    if (r.churnEnabled && !r.churnConfirmed) {
      if (r.churnTxHash || pin.length >= 6) {
        const churnRes = await executeLocalChurn({
          routeId: r.id,
          storage: routeStorage,
          getVaultConfirmations: async () => lastVaultConfirmations,
          getTxConfirmations: async (txHash) => getTxConfirmations(io, txHash),
          allocateSubaddress: () => {
            const index = Math.max(1, activeVault.nextSubaddressIndex());
            return { index, address: activeVault.subaddress("mainnet", 0, index) };
          },
          signAndBroadcastChurn: async ({ subaddress, subaddressIndex, amountPiconeros }) => {
            signerPort ??= await startSigner(signerWasmUrl);
            persistJournal(activeVault.journalRecord(JSON.stringify({
              kind: "churn",
              route_id: r.id,
              subaddress_major: 0,
              subaddress_minor: subaddressIndex,
              subaddress,
              churn_tx_hash: "",
              key_image: "",
              amount_piconeros: Number(amountPiconeros),
              status: "Prepared",
            })));
            return sendChurnXmr({
              routeId: r.id,
              network: "mainnet",
              subaddress,
              subaddressIndex,
              amountPiconeros,
              sealedHex: activeVault.sealedHex(),
              pin,
              unspentRequest: activeVault.lwsRequest("mainnet", "unspent_outs"),
              io,
              signer: signerPort,
              onSigned: (signed) => {
                persistJournal(activeVault.journalRecord(JSON.stringify({
                  kind: "churn",
                  route_id: r.id,
                  subaddress_major: 0,
                  subaddress_minor: subaddressIndex,
                  subaddress,
                  churn_tx_hash: signed.tx_hash,
                  key_image: signed.key_images[0] ?? "",
                  amount_piconeros: Number(amountPiconeros),
                  status: "Broadcast",
                })));
              },
              onStep: (m) => routeStatus(`1-Hop XMR Churn: ${m}`),
            });
          },
          onChurnConfirmedSchedule: (rec, confirmedUnix) => {
            const plan = {
              preset: rec.delayPreset ?? (rec.holdMinutes > 0 ? "custom" as const : "instant" as const),
              stagger: !!rec.stagger,
              windows: rec.recipients.map((_, idx) => ({
                earliest: rec.holdMinutes + (rec.stagger ? idx * 25 : 0),
                latest: rec.holdMinutes + (rec.stagger ? idx * 25 : 0),
              })),
            };
            const sched = sampleDelaySchedule(plan, confirmedUnix);
            rec.recipients.forEach((leg, idx) => {
              leg.manual = sched.manual;
              leg.releaseAtUnix = sched.releaseAtUnix[idx];
            });
            rec.holdUntilUnix = sched.releaseAtUnix[0] ?? 0;
          },
        }).catch(() => null);
        if (churnRes && churnRes.status !== "churn_confirmed") continue;
      } else {
        continue;
      }
    }
    for (let i = 0; i < r.recipients.length; i++) {
      const leg = r.recipients[i];
      if (leg.status === "broadcast" || leg.status === "settled" || leg.status === "cancelled") continue;
      const legKey = leg.legId ?? `${r.id}-leg-${i}`;
      if (i > 0) {
        const prev = r.recipients[i - 1];
        if (prev?.xmrTxHash) {
          const confs = await getTxConfirmations(io, prev.xmrTxHash).catch(() => 0);
          legPriorConfs.set(legKey, confs);
        } else {
          legPriorConfs.set(legKey, 0);
        }
      }
      // Auto-release ONLY when explicitly opted in, not paused, timer elapsed, churn matured, and 10 confs met.
      const readyTime = !leg.manual && r.delayPreset !== "park" && (!leg.releaseAtUnix || now >= leg.releaseAtUnix);
      const priorOk = i === 0 || (legPriorConfs.get(legKey) ?? 0) >= REQUIRED_XMR_CONFIRMATIONS;
      if (r.releasePolicy === "auto" && !leg.paused && readyTime && lastVaultConfirmations >= REQUIRED_XMR_CONFIRMATIONS && priorOk) {
        await releaseRouteLeg(r.id, i, false);
        break;
      }
    }
  }
  renderRoutesList();
}

function startPayoutPoller() {
  window.clearInterval(payoutPoller);
  payoutPoller = window.setInterval(() => void pollRoutePayouts(), 15_000);
  void pollRoutePayouts();
}

function syncRouteSummaryPreflight() {
  if (!pendingRouteDraft || !$<HTMLDialogElement>("summary").open) return;
  const native = pendingRouteDraft.rail.rail === "thorchain_xmr";
  const ephemeralWarn =
    storagePersisted === false
      ? " Browser storage is not persisted — keep your 25-word seed backup offline."
      : "";
  if (!native) {
    $("preflight").textContent = "";
    $<HTMLButtonElement>("route-execute").disabled = routeBusy;
    $("route-execute").textContent = "View P2P OTC";
    return;
  }
  if (!pendingRouteDraft.minCheck.ok) {
    $("preflight").textContent = (pendingRouteDraft.minCheck.error ?? "Split leg below 0.05 XMR minimum.") + ephemeralWarn;
    $<HTMLButtonElement>("route-execute").disabled = true;
    $("route-execute").textContent = "Leg below minimum";
    return;
  }
  if (!funding.backupVerified()) {
    $("preflight").textContent = "Verify two words from your offline 25-word seed backup before funding." + ephemeralWarn;
    $<HTMLButtonElement>("route-execute").disabled = routeBusy;
    $("route-execute").textContent = "Verify seed backup";
    return;
  }
  $("preflight").textContent =
    (pendingRouteDraft.fundingPlan.release === "auto"
      ? "Seed backup verified. Auto-release runs while this tab stays open after 10 XMR confirmations (with slippage guard)."
      : "Seed backup verified. Payouts wait for 10 XMR confirmations and your confirmation to release.") + ephemeralWarn;
  $<HTMLButtonElement>("route-execute").disabled = routeBusy;
  $("route-execute").textContent = "Start standard route";
}

async function handlePrivateRouteReview(draft: ReturnType<typeof ui.routeDraft>, standard:boolean) {
  const previewSnapshot=JSON.stringify(shield.shieldDraft());
  const snapshot = JSON.stringify(draft);
  const input: RouteDraftInput = {
    source: draft.source as AssetSymbol,
    target: draft.target as AssetSymbol,
    amount: draft.amount,
    delay: draft.delay ?? "Instant",
    holdMinutes: draft.holdMinutes,
    recipients: draft.recipients,
    funding: draft.funding,
  };
  const err = validateRouteDraft(input, (a) => wasm.thorValidateXmrAddress(a));
  routeStatus(err ?? "", !!err);
  if (err) return;

  const rail = selectPrivateRail({
    xmrPoolStatus: xmrPoolState,
    haltXmrChain,
    liveOtcOfferCount,
  });
  const srcMeta = ASSETS[input.source];
  let amountNative: bigint;
  try { amountNative = parseUnits(input.amount, srcMeta.decimals); }
  catch { routeStatus("Check the amount precision for " + input.source + ".", true); return; }
  const splits = computeRecipientSplits(amountNative, input.recipients);

  const zeroBelow = splits.map((value) => value === 0n);
  if (zeroBelow.includes(true)) { funding.setLegMinimums(zeroBelow); return; }

  let quoteSummary = "";
  let expectedXmrPiconeros = 0n;
  let outboundDustPiconeros: bigint | undefined;

  if (rail.rail === "thorchain_xmr") {
    routeStatus("Fetching live THORChain XMR streaming entry quote (30 bps)…");
    try {
      const amount1e8 = nativeToThor1e8(input.source, amountNative);
      if (amount1e8 > 0n) {
        const qPath = wasm.thorQuoteSwapPath(JSON.stringify({
          from_asset: srcMeta.thorAsset,
          to_asset: ASSETS.XMR.thorAsset,
          amount_1e8: amount1e8.toString(),
          streaming_interval: STREAMING_SWAP_INTERVAL,
          streaming_quantity: STREAMING_SWAP_QUANTITY,
          ...(vault ? { destination: vault.address("mainnet") } : {}),
          ...(input.source === "SOL" && account ? { refund_address: account.address } : {}),
          ...affiliate(PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS),
        }));
        const [qRes, inRes] = await Promise.all([
          thorGet(bases(), qPath),
          thorGet(bases(), wasm.thorInboundPath()).catch(() => null),
        ]);
        if (inRes && inRes.status === 200) {
          const entries = JSON.parse(inRes.body) as Array<{ chain?: string; dust_threshold?: string }>;
          const xmrIn = entries.find((e) => e.chain === "XMR");
          if (xmrIn?.dust_threshold && /^\d+$/.test(xmrIn.dust_threshold)) {
            outboundDustPiconeros = BigInt(xmrIn.dust_threshold) * 10_000n;
          }
        }
        if (qRes.status === 200) {
          const q = JSON.parse(wasm.thorSummarizeQuote(qRes.body));
          expectedXmrPiconeros = BigInt(q.expected_amount_out ?? "0") * 10_000n;
          quoteSummary = `Leg 1 Streaming est.: ${format1e8(q.expected_amount_out)} XMR · total fees ${q.fees.total_bps} bps (0.30% Entry · 0% Untagged Exit)`;
        } else {
          quoteSummary = `Leg 1 THORChain quote error: ${errorMessage(qRes.body)}`;
        }
      }
    } catch (e) {
      quoteSummary = `Quote error: ${(e as Error).message}`;
    }
    routeStatus("");
  } else if (rail.rail === "otc_ptlc") {
    quoteSummary = `Signed OTC offers on xmr-ptlc (${short(PROGRAM_ID_ENV)}).`;
  } else {
    quoteSummary = "No private funding quote available.";
  }

  if (snapshot !== JSON.stringify(ui.routeDraft()) || $("route-card").hidden || document.querySelector("dialog[open]")) return;

  const shieldPlan = shield.shieldDraft();
  const shareBps =
    !standard && shieldPlan.exits.length === input.recipients.length
      ? shieldPlan.exits.map((e) => e.shareBps)
      : input.recipients.map((r) => r.percent * 100);
  const holdPercent = standard ? 0 : shieldPlan.holdPercent;
  const churnEnabled = standard ? false : shieldPlan.churn;

  const minCheck = validatePerLegMinimums(expectedXmrPiconeros, input.recipients, {
    holdPercent,
    churnEnabled,
    shareBps,
    outboundDustPiconeros,
  });

  const entryVenue = rail.rail === "otc_ptlc" ? "ptlc-solver" as const : "thorchain" as const;
  const exitPlan = resolveAsymmetricExitPlan({
    entryVenue,
    policy: standard ? "auto" : shieldPlan.policy,
    targetAsset: input.target,
    legAmountsXmr: minCheck.legAmounts,
    liveOffers: lastVerifiedOffers,
    xmrPoolLive: xmrPoolState === "LIVE",
    haltXmrChain,
    allowSameVenueFallback: standard,
    nowUnix: nowUnix(),
  });

  pendingRouteDraft = {
    draft: input,
    fundingPlan: draft.funding,
    shieldPlan,
    exitPlan,
    rail,
    quoteSummary,
    expectedXmrPiconeros,
    minCheck,
    allowSameVenueFallback: standard,
  };

  if (!standard) {
    if (previewSnapshot !== JSON.stringify(shield.shieldDraft())) return;
    shield.setEstimate(expectedXmrPiconeros > 0n ? { xmrPiconeros: expectedXmrPiconeros } : undefined);
    if (rail.rail === "thorchain_xmr") funding.setLegMinimums(minCheck.below);
    shield.reviewShield(
      [
        `${input.amount} ${input.source} → Local XMR Vault → ${input.target}`,
        expectedXmrPiconeros > 0n
          ? `Entry quote · ${formatUnits(expectedXmrPiconeros, XMR_DECIMALS)} XMR (0.30% Entry · 0% Untagged Exit)`
          : quoteSummary,
        `Funding delay · ${input.delay}`,
        funding.planSummary(draft.funding),
      ].join("\n"),
      feeText(),
    );
    const execBtn = $<HTMLButtonElement>("shield-execute");
    const downgradeBtn = $<HTMLButtonElement>("shield-allow-same-venue");
    if (rail.rail === "thorchain_xmr" && !minCheck.ok) {
      $("shield-warning").textContent = minCheck.error ?? "Split leg below 0.05 XMR minimum.";
      execBtn.hidden = true;
      downgradeBtn.hidden = true;
    } else if (rail.rail === "thorchain_xmr" && exitPlan.downgradeRequired) {
      $("shield-warning").textContent = `${exitPlan.downgradeRequired.reason} Choose Wait for PTLC Solver or explicitly allow same-venue untagged streaming.`;
      execBtn.hidden = true;
      downgradeBtn.hidden = false;
      downgradeBtn.textContent = exitPlan.downgradeRequired.allowSameVenueOption;
    } else if (rail.rail === "thorchain_xmr" && exitPlan.ok) {
      execBtn.hidden = false;
      downgradeBtn.hidden = true;
    } else {
      execBtn.hidden = true;
      downgradeBtn.hidden = true;
    }
    return;
  }

  if (rail.rail === "thorchain_xmr") {
    funding.setLegMinimums(minCheck.below);
    if (!minCheck.ok) {
      routeStatus(minCheck.error ?? "One or more split legs are below the 0.05 XMR minimum.", true);
      return;
    }
  }

  openRouteSummaryDialog(splits, srcMeta.decimals);
}

function openRouteSummaryDialog(splits?: bigint[], srcDecimals?: number) {
  if (!pendingRouteDraft) return;
  const { draft, fundingPlan, shieldPlan, exitPlan, rail, quoteSummary, minCheck } = pendingRouteDraft;
  const srcMeta = ASSETS[draft.source];
  const amountNative = parseUnits(draft.amount, srcMeta.decimals);
  const s = splits ?? computeRecipientSplits(amountNative, draft.recipients);
  const dec = srcDecimals ?? srcMeta.decimals;
  $("review-body").textContent = [
    `${draft.amount} ${draft.source} → Local Neat XMR Vault → ${draft.target}`,
    `Rail · ${rail.label} · Policy: ${shieldPlan.policy}`,
    quoteSummary,
    `Residual XMR Hold · ${shieldPlan.holdPercent}% · 1-Hop Churn: ${shieldPlan.churn ? "Enabled (+10 confs)" : "Off"}`,
    `Funding delay · ${draft.delay}`,
    funding.planSummary({ ...fundingPlan, windows: [...fundingPlan.windows] }),
    `Fee Schedule · ${feeText()}`,
    ...draft.recipients.map((r, i) => {
      const assigned = exitPlan.assignments[i];
      const railTag = assigned ? (assigned.rail === "ptlc-solver" ? "PTLC Solver" : "Untagged THORChain Streaming") : "Pending";
      const legXmr = minCheck.legAmounts[i] ? `${formatUnits(minCheck.legAmounts[i], XMR_DECIMALS)} XMR` : `${formatUnits(s[i], dec)} ${draft.source} equiv.`;
      return `${r.percent}% (${legXmr}) · ${railTag} · ${r.address}`;
    }),
  ].join("\n\n");
  const native = rail.rail === "thorchain_xmr";
  $("route-summary-note").textContent = native
    ? "Entry uses 0.30% affiliate + streaming; Leg 2 exits completely untagged (0% affiliate) via the assigned rail."
    : waitingText();
  $<HTMLDialogElement>("summary").showModal();
  syncRouteSummaryPreflight();
}

async function startPrivateRoute() {
  if (!pendingRouteDraft || routeBusy) return;
  const { draft, fundingPlan, shieldPlan, exitPlan, rail, expectedXmrPiconeros, minCheck } = pendingRouteDraft;
  if (rail.rail !== "thorchain_xmr") {
    $<HTMLDialogElement>("summary").close();
    ui.selectTab("book");
    void refreshOtcBook(false);
    return;
  }
  if (!funding.backupVerified()) {
    funding.openBackup();
    return;
  }
  const timingErr = funding.timingError();
  if (timingErr) {
    routeStatus(timingErr, true);
    return;
  }
  if (!minCheck.ok) {
    funding.setLegMinimums(minCheck.below);
    routeStatus(minCheck.error ?? "Each split leg must clear 0.05 XMR + fee buffer + outbound dust.", true);
    return;
  }
  if (!exitPlan.ok) {
    routeStatus(exitPlan.error ?? "Exit venue unavailable.", true);
    return;
  }
  const srcMeta = ASSETS[draft.source];
  const amountNative = parseUnits(draft.amount, srcMeta.decimals);
  const splits = computeRecipientSplits(amountNative, draft.recipients);

  if (!vault) {
    routeStatus("Unlock your local Neat XMR Vault first (Leg 1 settles into it).", true);
    $<HTMLDialogElement>("summary").close();
    openXmrVaultPage();
    return;
  }
  if (draft.source === "SOL" && (!wallet || !account)) {
    routeStatus("Requesting Solana wallet approval…");
    const connected = await requestInteractiveSolConnect();
    if (!connected?.connected || !wallet || !account) {
      routeStatus(
        connected?.lastError ||
          getSolanaWalletState().lastError ||
          "Solana wallet not connected — approve Phantom or Solflare and retry.",
        true,
      );
      return;
    }
  }

  const now = Math.floor(Date.now() / 1000);
  const routeId = `route-${now}-${csprngHexId(6)}`;
  const isManual = fundingPlan.preset === "park";
  const rec: RouteRecord = {
    id: routeId,
    createdAtUnix: now,
    source: draft.source,
    target: draft.target,
    amountDisplay: draft.amount,
    amountNative: amountNative.toString(),
    rail: rail.rail,
    railLabel: rail.label,
    affiliate: settings.affiliate,
    affiliateBpsEntry: PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS,
    affiliateBpsExit: PRIVATE_ROUTE_EXIT_AFFILIATE_BPS,
    affiliateBpsPerLeg: PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS,
    exitPolicy: shieldPlan.policy,
    residualHoldPercent: shieldPlan.holdPercent,
    residualHoldPiconeros: minCheck.residualXmrPiconeros.toString(),
    jitterEnabled: shieldPlan.jitter,
    chunkSol: shieldPlan.chunkSol,
    churnEnabled: shieldPlan.churn,
    churnConfs: shieldPlan.churn ? 0 : undefined,
    churnConfirmed: !shieldPlan.churn,
    holdMinutes: fundingPlan.minMinutes ?? 0,
    holdUntilUnix: 0,
    delayPreset: fundingPlan.preset,
    releasePolicy: isManual ? "confirm" : fundingPlan.release,
    stagger: fundingPlan.stagger,
    backupVerified: true,
    expectedXmrPiconeros: expectedXmrPiconeros.toString(),
    stage: "leg1_pending",
    vaultXmrAddress: vault.address("mainnet"),
    recipients: draft.recipients.map((r, i) => {
      const assigned = exitPlan.assignments[i];
      return {
        legId: `${routeId}-leg-${i}`,
        address: r.address,
        percent: r.percent,
        shareBps: shieldPlan.exits[i]?.shareBps ?? r.percent * 100,
        amountUnits: splits[i].toString(),
        amountXmrPiconeros: minCheck.legAmounts[i]?.toString(),
        exitRail: assigned ? toUiRail(assigned.rail) : "thor",
        exitRailKind: assigned?.rail ?? "thorchain-untagged",
        solverOfferId: assigned?.solverOfferId,
        manual: isManual,
        releaseAtUnix: null,
        status: "pending",
      };
    }),
  };

  upsertRoute(routeStorage, rec);
  activeRouteId = rec.id;
  $<HTMLDialogElement>("summary").close();
  renderRoutesList();
  await resumePrivateRoute(rec.id, fundingPlan);
}

async function handleVaultWithdrawalReview(req: { amount: string; destination: string; rail: shield.Rail }) {
  pendingVaultWithdrawal = null;
  $("withdraw-execute").hidden = true;
  if (!vault) {
    $("withdraw-note").textContent = "Unlock your local Neat XMR Vault first.";
    return;
  }
  const amountPico = parseUnits(req.amount, XMR_DECIMALS);
  const minNeeded = MIN_LEG_XMR_PICONEROS + MONERO_FEE_BUFFER_PICONEROS;
  if (amountPico < minNeeded) {
    $("withdraw-note").textContent = `Minimum unlinked exit is ${formatUnits(minNeeded, XMR_DECIMALS)} XMR (0.05 XMR + fee buffer).`;
    return;
  }
  const exitPlan = resolveAsymmetricExitPlan({
    entryVenue: req.rail === "ptlc" ? "thorchain" : "ptlc-solver",
    policy: req.rail === "ptlc" ? "ptlc" : "auto",
    targetAsset: "SOL",
    legAmountsXmr: [amountPico],
    liveOffers: lastVerifiedOffers,
    xmrPoolLive: xmrPoolState === "LIVE",
    haltXmrChain,
    allowSameVenueFallback: req.rail === "thor",
    nowUnix: nowUnix(),
  });
  if (!exitPlan.ok) {
    $("withdraw-note").textContent = exitPlan.error ?? "Selected exit venue is currently unavailable.";
    return;
  }
  const assigned = exitPlan.assignments[0];
  pendingVaultWithdrawal = {
    amountPiconeros: amountPico,
    amountDisplay: req.amount,
    destination: req.destination,
    rail: req.rail,
    solverOfferId: assigned?.solverOfferId,
  };
  $("withdraw-note").textContent = [
    `Unlinked Exit Ready: ${req.amount} XMR → SOL`,
    `Venue: ${shield.railName(req.rail)} (0% affiliate, zero link to past deposits)`,
    `Destination: ${short(req.destination)}`,
  ].join("\n");
  $("withdraw-execute").hidden = false;
}

async function executeVaultWithdrawal() {
  if (!pendingVaultWithdrawal || !vault) return;
  const w = pendingVaultWithdrawal;
  pendingVaultWithdrawal = null;
  $("withdraw-execute").hidden = true;

  const now = Math.floor(Date.now() / 1000);
  const routeId = `vault-exit-${now}-${csprngHexId(6)}`;
  const rec: RouteRecord = {
    id: routeId,
    createdAtUnix: now,
    source: "XMR",
    target: "SOL",
    amountDisplay: w.amountDisplay,
    amountNative: w.amountPiconeros.toString(),
    rail: w.rail === "ptlc" ? "otc_ptlc" : "thorchain_xmr",
    railLabel: shield.railName(w.rail),
    affiliate: "",
    affiliateBpsEntry: 0,
    affiliateBpsExit: 0,
    affiliateBpsPerLeg: 0,
    unlinkedVaultExit: true,
    exitPolicy: w.rail === "ptlc" ? "ptlc" : "auto",
    churnEnabled: false,
    churnConfirmed: true,
    holdMinutes: 0,
    holdUntilUnix: now,
    delayPreset: "instant",
    releasePolicy: "confirm",
    stagger: false,
    backupVerified: true,
    expectedXmrPiconeros: w.amountPiconeros.toString(),
    vaultConfirmedPiconeros: w.amountPiconeros.toString(),
    stage: "vault_confirmed",
    vaultXmrAddress: vault.address("mainnet"),
    recipients: [
      {
        legId: `${routeId}-leg-0`,
        address: w.destination,
        percent: 100,
        shareBps: 10_000,
        amountUnits: w.amountPiconeros.toString(),
        amountXmrPiconeros: w.amountPiconeros.toString(),
        exitRail: w.rail,
        exitRailKind: w.rail === "ptlc" ? "ptlc-solver" : "thorchain-untagged",
        solverOfferId: w.solverOfferId,
        manual: false,
        releaseAtUnix: now,
        status: "pending",
      },
    ],
  };
  upsertRoute(routeStorage, rec);
  activeRouteId = rec.id;
  renderRoutesList();
  $<HTMLDialogElement>("wallet-card").close();
  await releaseRouteLeg(rec.id, 0, true);
}

async function resumePrivateRoute(id: string, activePlan?: FundingPlanInput) {
  if (routeBusy) return;
  const find = () => loadRoutes(routeStorage).find((r) => r.id === id);
  const rec = find();
  if (!rec) return;
  routeBusy = true;
  activeRouteId = id;
  renderRoutesList();

  try {
    // Leg 1: Source -> Local Neat WASM XMR Vault (strictly XMR-only, 20 bps affiliate)
    if (rec.stage === "leg1_pending") {
      if (xmrPoolState !== "LIVE" || haltXmrChain === 1) {
        throw new Error(PRIVATE_ROUTE_WAITING_MESSAGE);
      }
      if (!vault) throw new Error("Unlock your Neat XMR Vault to receive Leg 1.");
      if (rec.backupVerified === false || !funding.backupVerified()) {
        throw new Error("Verify your 25-word seed backup before starting Leg 1.");
      }
      const vaultAddr = rec.vaultXmrAddress || vault.address("mainnet");
      rec.vaultXmrAddress = vaultAddr;
      if (rec.source !== "SOL") {
        throw new Error(`Leg 1 automated signing currently supports SOL source; for ${rec.source}, use Swap to fund your Neat XMR Vault first.`);
      }
      if (!wallet || !account) throw new Error("Connect your Solana wallet to sign Leg 1.");
      const qPath = wasm.thorQuoteSwapPath(JSON.stringify({
        from_asset: ASSETS.SOL.thorAsset,
        to_asset: ASSETS.XMR.thorAsset,
        amount_1e8: wasm.lamportsToThor1e8(rec.amountNative),
        destination: vaultAddr,
        refund_address: account.address,
        streaming_interval: STREAMING_SWAP_INTERVAL,
        streaming_quantity: STREAMING_SWAP_QUANTITY,
        ...affiliate(PRIVATE_ROUTE_ENTRY_AFFILIATE_BPS),
      }));
      const [q, inbound, blockhash] = await Promise.all([
        thorGet(bases(), qPath),
        thorGet(bases(), wasm.thorInboundPath()),
        latestBlockhash(settings.solanaRpc),
      ]);
      if (q.status !== 200) throw new Error(errorMessage(q.body));
      const tx = JSON.parse(wasm.buildSolToXmrTx(
        account.address, rec.amountNative, blockhash, vaultAddr, q.body, inbound.body, Math.floor(Date.now() / 1000),
      ));
      routeStatus(`Sign Leg 1 in ${wallet.name}: ${formatUnits(BigInt(tx.lamports), SOL_DECIMALS)} SOL → local XMR vault via THORChain Streaming (30 bps)`);
      const sig = base58Encode(await signAndSend(wallet, account, base64ToBytes(tx.transaction_base64), SOL_CHAIN, settings.solanaRpc));
      rec.leg1TxId = sig;
      rec.leg1InboundVault = tx.vault;
      rec.leg1Memo = tx.memo;
      rec.stage = "leg1_sent";
      upsertRoute(routeStorage, rec);
      renderRoutesList();
      refreshSolBalance(account.address);
    }

    // Track Leg 1 confirmation on THORChain; start 1-hop churn (if enabled) or sample CSPRNG per-leg delay schedule.
    if (rec.stage === "leg1_sent" && rec.leg1TxId) {
      routeStatus(`Leg 1 sent (${short(rec.leg1TxId)}). Waiting for THORChain confirmation into local XMR vault…`);
      for (let i = 0; i < 240; i++) {
        const r = await thorGet(bases(), `/thorchain/tx/status/${rec.leg1TxId}`).catch(() => null);
        if (r && r.status === 200) {
          const s = JSON.parse(r.body);
          if (s.stages?.outbound_signed?.completed) {
            const confirmedAt = Math.floor(Date.now() / 1000);
            if (rec.churnEnabled && !rec.churnConfirmed) {
              rec.stage = "churning";
              rec.churnConfs = 0;
              upsertRoute(routeStorage, rec);
              renderRoutesList();
              break;
            }
            const plan = activePlan ?? {
              preset: rec.delayPreset ?? (rec.holdMinutes > 0 ? "custom" : "instant"),
              stagger: !!rec.stagger,
              windows: rec.recipients.map((_, idx) => ({
                earliest: rec.holdMinutes + (rec.stagger ? idx * 25 : 0),
                latest: rec.holdMinutes + (rec.stagger ? idx * 25 : 0),
              })),
            };
            const sched = sampleDelaySchedule(plan, confirmedAt);
            rec.recipients.forEach((leg, idx) => {
              leg.manual = sched.manual;
              leg.releaseAtUnix = sched.releaseAtUnix[idx];
            });
            rec.holdUntilUnix = sched.releaseAtUnix[0] ?? 0;
            rec.stage = sched.manual || (rec.holdUntilUnix > confirmedAt) ? "holding" : "vault_confirmed";
            upsertRoute(routeStorage, rec);
            renderRoutesList();
            break;
          }
        }
        await new Promise((res) => setTimeout(res, 15_000));
      }
    }

    // Deferred Leg 2 execution: NEVER quotes, calls relay, or signs early.
    if (rec.stage === "vault_confirmed" || rec.stage === "churning" || rec.stage === "holding" || rec.stage === "leg2_sweeping") {
      if (rec.vaultConfirmedPiconeros === undefined && vault && settings.moneroLws) {
        await refreshReceived();
        if (lastVaultSpendablePiconeros && lastVaultSpendablePiconeros >= MIN_LEG_XMR_PICONEROS) {
          rec.vaultConfirmedPiconeros = lastVaultSpendablePiconeros.toString();
          const holdPct = rec.residualHoldPercent ?? 0;
          const exitable = lastVaultSpendablePiconeros - (lastVaultSpendablePiconeros * BigInt(holdPct)) / 100n;
          const bpsList = rec.recipients.map((r) => r.shareBps ?? r.percent * 100);
          const splitPico =
            bpsList.reduce((a, b) => a + b, 0) === 10_000
              ? computeSplitsFromBps(exitable, bpsList)
              : computeRecipientSplits(exitable, rec.recipients.map((r) => ({ address: r.address, percent: r.percent })));
          rec.recipients.forEach((leg, idx) => {
            if (!leg.amountXmrPiconeros || BigInt(leg.amountXmrPiconeros) < MIN_LEG_XMR_PICONEROS) {
              leg.amountXmrPiconeros = splitPico[idx].toString();
            }
          });
          upsertRoute(routeStorage, rec);
        }
      }
      routeStatus(
        rec.releasePolicy === "auto"
          ? "Vault funded. Deferred Leg 2 auto-release armed (waits for 10 XMR confs + delay + slippage check)."
          : "Vault funded. Open Activity after 10 XMR confs and your delay window to confirm & release each leg.",
      );
      startPayoutPoller();
    }
  } catch (e) {
    const latest = find();
    if (latest) {
      latest.lastError = (e as Error).message;
      upsertRoute(routeStorage, latest);
    }
    routeStatus((e as Error).message, true);
    renderRoutesList();
  } finally {
    routeBusy = false;
    renderRoutesList();
  }
}

// ---------------------------------------------------------------- execute Swap

async function executeSwap() {
  if (!lastQuote) throw new Error("Get a quote first.");
  const { pay, receive, amountNative } = lastQuote;
  const dest = $<HTMLInputElement>("dest").value.trim();
  const addrErr = validateAssetAddress(receive, dest, (a) => wasm.thorValidateXmrAddress(a));
  if (addrErr) throw new Error(addrErr);

  if (pay === "SOL") {
    if (!wallet || !account) {
      const connected = await requestInteractiveSolConnect();
      if (!connected?.connected || !wallet || !account) {
        throw new Error(getSolanaWalletState().lastError || "Connect a Solana wallet first.");
      }
    }
    const path = wasm.thorQuoteSwapPath(JSON.stringify({
      from_asset: ASSETS.SOL.thorAsset,
      to_asset: ASSETS[receive].thorAsset,
      amount_1e8: wasm.lamportsToThor1e8(amountNative.toString()),
      destination: dest,
      refund_address: account.address,
      ...affiliate(),
    }));
    const [q, inbound, blockhash] = await Promise.all([
      thorGet(bases(), path),
      thorGet(bases(), wasm.thorInboundPath()),
      latestBlockhash(settings.solanaRpc),
    ]);
    if (q.status !== 200) throw new Error(errorMessage(q.body));
    const tx = JSON.parse(receive === "XMR"
      ? wasm.buildSolToXmrTx(account.address, amountNative.toString(), blockhash, dest, q.body, inbound.body, Math.floor(Date.now() / 1000))
      : wasm.buildSolInboundSwapTx(account.address, amountNative.toString(), blockhash, ASSETS[receive].thorAsset, dest, q.body, inbound.body, Math.floor(Date.now() / 1000)));
    status(`Sign in ${wallet.name}: ${formatUnits(BigInt(tx.lamports), SOL_DECIMALS)} SOL to THORChain vault ${tx.vault}\nmemo ${tx.memo}`);
    const sig = base58Encode(await signAndSend(wallet, account, base64ToBytes(tx.transaction_base64), SOL_CHAIN, settings.solanaRpc));
    status(`Sent ${sig}. Tracking on THORChain…`);
    refreshSolBalance(account.address);
    void track(sig, receive);
    return;
  }

  if (pay === "XMR" && receive === "SOL") {
    await swapXmrToSol();
    return;
  }

  // Other L1 source assets (BTC, ETH, USDC, ZEC, LTC): fetch fresh THORChain inbound vault + memo
  const path = wasm.thorQuoteSwapPath(JSON.stringify({
    from_asset: ASSETS[pay].thorAsset,
    to_asset: ASSETS[receive].thorAsset,
    amount_1e8: nativeToThor1e8(pay, amountNative).toString(),
    destination: dest,
    ...affiliate(),
  }));
  const qRes = await thorGet(bases(), path);
  if (qRes.status !== 200) throw new Error(errorMessage(qRes.body));
  const q = JSON.parse(wasm.thorSummarizeQuote(qRes.body));
  status(`Send ${formatUnits(amountNative, ASSETS[pay].decimals)} ${pay} to THORChain inbound:\n${q.inbound_address}\nMemo: ${q.memo}\n(Quote expires ${new Date(Number(q.expiry) * 1000).toLocaleTimeString()})`);
}

async function track(txid: string, receive: AssetSymbol) {
  for (let i = 0; i < 240; i++) {
    await new Promise((r) => setTimeout(r, 15_000));
    try {
      const r = await thorGet(bases(), `/thorchain/tx/status/${txid}`);
      if (r.status !== 200) continue;
      const s = JSON.parse(r.body);
      const done = s.stages?.outbound_signed?.completed;
      status(`THORChain: ${done ? `outbound signed. ${receive} is on its way.` : "processing…"}\n${txid}`);
      if (done) {
        if (receive === "XMR") void refreshReceived();
        if (receive === "SOL" && account) refreshSolBalance(account.address);
        return;
      }
    } catch { /* keep polling */ }
  }
}

let signerPort: SignerPort | null = null;

async function moneroPost(base: string, path: string, body: string): Promise<string> {
  if (!base) throw new Error("configure your Monero node / LWS URL in Settings");
  const r = await fetch(base.replace(/\/$/, "") + path, { method: "POST", headers: { "content-type": "application/json" }, body });
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
  return r.text();
}

/** Lazy-loaded Cloudflare Turnstile challenge (loaded ONLY when submitting to a Turnstile-protected relay). */
async function turnstileToken(anchorId = "status"): Promise<string> {
  const sitekey = import.meta.env.VITE_TURNSTILE_SITEKEY;
  if (!sitekey) return "dev-bypass-token-0000"; // accepted only by a relay running RELAY_MODE=dev
  const w = window as unknown as { turnstile?: { render(el: HTMLElement, o: object): string; remove?(id: string): void } };
  if (!w.turnstile) {
    await new Promise<void>((resolve, reject) => {
      const sc = document.createElement("script");
      sc.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      sc.async = true;
      sc.onload = () => resolve();
      sc.onerror = () => reject(new Error("Turnstile script failed to load (check CSP_TURNSTILE=1)."));
      document.head.append(sc);
    });
  }
  document.getElementById("turnstile")?.remove();
  const host = document.createElement("div");
  host.id = "turnstile";
  $(anchorId).before(host);
  return new Promise<string>((resolve, reject) => {
    w.turnstile!.render(host, {
      sitekey,
      callback: (token: string) => { host.remove(); resolve(token); },
      "error-callback": () => { host.remove(); reject(new Error("Turnstile verification failed. Please retry.")); },
      "expired-callback": () => { host.remove(); reject(new Error("Turnstile challenge expired. Please retry.")); },
    });
  });
}

function showQr(address: string, piconeros: bigint, seconds: number) {
  const uri = `monero:${address}?tx_amount=${formatUnits(piconeros, XMR_DECIMALS)}`;
  const qr = qrcode(0, "M");
  qr.addData(uri);
  qr.make();
  if (!ui.field("external").checked || ui.swapTokens().pay !== "XMR") return;
  document.getElementById("qr")?.remove();
  const img = new Image();
  img.alt = "Monero payment QR";
  img.id = "qr";
  img.dataset.testid = "qr";
  const until = Date.now() + seconds * 1000;
  if (!(until > Date.now())) return;
  const request = revision;
  img.onload = () => {
    if (request !== revision || !ui.field("external").checked || Date.now() >= until) return;
    $("status").before(img);
    window.setTimeout(() => {
      if (!img.isConnected) return;
      img.remove();
      status("Deposit window expired. Request a new quote.", true);
    }, until - Date.now());
  };
  img.src = qr.createDataURL(6, 24);
}

async function swapXmrToSol() {
  if (!vault) throw new Error("unlock the vault");
  if (!lastQuote) throw new Error("get a quote first");
  if (!settings.memolessRelay) throw new Error("configure the memoless registration relay in Settings");
  const dest = $<HTMLInputElement>("dest").value.trim();
  const refund = vault.address("mainnet");
  const external = $<HTMLInputElement>("external").checked;
  const pin = $<HTMLInputElement>("pin").value;

  status("Registering a memoless streaming reference (the relay pays the RUNE fee; affiliate 30 bps set server-side)…");
  const r = await fetch(settings.memolessRelay.replace(/\/$/, "") + "/api/memoless/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      sol_destination: dest, xmr_refund_address: refund, amount_piconeros: lastQuote.amountNative.toString(),
      limit_1e8: "0", streaming_interval: STREAMING_SWAP_INTERVAL, streaming_quantity: STREAMING_SWAP_QUANTITY,
      affiliate_bps: 30, turnstile_token: await turnstileToken("status"),
    }),
  });
  const reg = await r.json();
  if (!r.ok) throw new Error(`relay: ${reg.error ?? r.status} ${reg.message ?? ""}`);

  // Zero-trust dual-THORNode verification before showing QR or invoking the zero-network WASM signer.
  status("Verifying memoless registration independently on Liquify + Cosmos Directory…");
  const verified = await verifyMemolessRegistrationZeroTrust({
    relay: reg,
    expectedToAsset: ASSETS.SOL.thorAsset,
    expectedDestination: dest,
    expectedRefundAddress: refund,
    intendedPiconeros: lastQuote.amountNative,
    expectedAffiliate: settings.affiliate || undefined,
    expectedAffiliateBps: settings.affiliate ? settings.affiliateBps : undefined,
    expectedStreamingInterval: STREAMING_SWAP_INTERVAL,
    thorNodes: dualThorNodes(),
  });

  // Additional WASM memoless preflight (height / TTL / max_use).
  const pf = JSON.parse(wasm.memolessPreflight(
    JSON.stringify(await memolessConfig()),
    verified.registrationBody,
    "XMR.XMR",
    verified.memo,
    verified.checkBody,
    verified.amount1e8.toString(),
    await thorHeight(),
  ));
  persistJournal(vault.journalRecord(JSON.stringify({
    kind: "memoless", registration_hash: reg.registration_hash, reference: verified.reference, memo: verified.memo,
    xmr_refund_addr: refund, encoded_piconeros: Number(verified.exactPiconeros), inbound_addr: verified.inboundAddress,
    expiry_height: pf.expires_at, status: "Prepared",
  })));
  const pico = verified.exactPiconeros;
  if (external) {
    showQr(verified.inboundAddress, pico, pf.remaining_secs);
    status(`Send EXACTLY ${formatUnits(pico, XMR_DECIMALS)} XMR to\n${verified.inboundAddress}\nfrom Feather / Cake Wallet within ~${Math.floor(pf.remaining_secs / 60)} min. Any other amount breaks the reference.`);
    return;
  }
  signerPort ??= await startSigner(signerWasmUrl);
  const tx = await sendXmr({
    swapId: reg.registration_hash, intent: { network: "mainnet", kind: "thorchain", destination: verified.inboundAddress, amount: pico.toString() },
    sealedHex: vault.sealedHex(), pin, unspentRequest: vault.lwsRequest("mainnet", "unspent_outs"),
    io: { lws: (p, b) => moneroPost(settings.moneroLws, p, b), node: (p, b) => moneroPost(settings.moneroNode, p, b) },
    signer: signerPort, onStep: (m) => status(m),
  });
  persistJournal(vault.journalRecord(JSON.stringify({
    kind: "memoless", registration_hash: reg.registration_hash, reference: verified.reference, memo: verified.memo,
    xmr_refund_addr: refund, encoded_piconeros: Number(verified.exactPiconeros), inbound_addr: verified.inboundAddress,
    expiry_height: pf.expires_at, status: "Broadcast",
  })));
  status(`XMR sent: ${tx.tx_hash} (fee ${formatUnits(BigInt(tx.fee), XMR_DECIMALS)} XMR). Waiting for SOL at ${dest}…`);
  void trackSol(dest);
}

async function trackSol(dest: string) {
  const before = await balanceLamports(settings.solanaRpc, dest).catch(() => 0n);
  for (let i = 0; i < 480; i++) {
    await new Promise((r) => setTimeout(r, 15_000));
    const now = await balanceLamports(settings.solanaRpc, dest).catch(() => before);
    if (now > before) {
      status(`SOL arrived: +${formatUnits(now - before, SOL_DECIMALS)} SOL at ${dest}`);
      if (account?.address === dest) ui.setBalance("SOL", formatUnits(now, SOL_DECIMALS));
      return;
    }
  }
}

async function memolessConfig() {
  const consts = JSON.parse((await thorGet(bases(), "/thorchain/constants")).body).int_64_values ?? {};
  const eff = async (k: string) => {
    const m = Number((await thorGet(bases(), `/thorchain/mimir/key/${k}`)).body);
    return m >= 0 ? m : Number(consts[k]);
  };
  return {
    ttl_blocks: await eff("MemolessTxnTTL"), ref_count: await eff("MemolessTxnRefCount"),
    max_use: await eff("MemolessTxnMaxUse"),
    halted: Number((await thorGet(bases(), "/thorchain/mimir/key/HaltMemoless")).body) > 0,
  };
}

async function thorHeight(): Promise<number> {
  const lb = JSON.parse((await thorGet(bases(), wasm.thorLastblockPath())).body);
  return Number(lb[0]?.thorchain ?? 0);
}

// ---------------------------------------------------------------- OTC Book auto-refresh

let bookRequest = 0;
async function refreshOtcBook(requireAmount = false) {
  hideOtc();
  const request = bookRequest;
  if (dir === "xmr_to_sol" && !lastQuote) revision++;
  $("otc-status").textContent = "";
  $("otc-steps").hidden = true;
  if (!settings.otcBoard) {
    boardChecked=false;
    liveOtcOfferCount = 0;
    ui.setBoard("Off");
    updateRoutePreview();
    $("empty-note").textContent = "Set an OTC board URL in Settings to load signed offers.";
    return;
  }
  try {
    const rawSize = ui.field("size").value.trim();
    if (requireAmount && rawSize) {
      const amount = parseUnits(rawSize, XMR_DECIMALS);
      if (amount <= 0n) throw new Error("Enter a positive XMR amount.");
      $("otc-why").textContent = "Checking signatures…";
      const fills = await loadOtc(amount);
      if (request !== bookRequest) return;
      showOtc(fills, "Verified offers", false);
      return;
    }
    $("otc-why").textContent = "Loading live signed offers…";
    const { offers } = await fetchVerifiedBoardOffers();
    if (request !== bookRequest) return;
    if (rawSize) {
      const amount = parseUnits(rawSize, XMR_DECIMALS);
      const fills = amount > 0n ? rankFills(offers, amount, nowUnix()) : [];
      showOtc(fills, "Verified offers", false);
    } else {
      // Display all active verified offers priced at their min_sol_lamports bound
      const now = nowUnix();
      const fills: Fill[] = offers
        .filter((o) => o.expires_at_unix > now)
        .map((offer) => {
          const solLamports = BigInt(offer.min_sol_lamports);
          const xmrPiconeros = (solLamports * BigInt(offer.rate_piconeros_per_sol) + 999_999_999n) / 1_000_000_000n;
          return { offer, solLamports, xmrPiconeros };
        });
      showOtc(fills, "Live signed offers", false);
    }
  } catch (e) {
    if (request !== bookRequest) return;
    boardChecked=false;
    liveOtcOfferCount = 0;
    ui.setBoard("Offline");
    updateRoutePreview();
    $("otc-why").textContent = (e as Error).message;
  }
}

// ---------------------------------------------------------------- wiring

function renderSettings() {
  updateRoutePreview();
  ui.setBoard(settings.otcBoard ? "Configured" : "Off");
  $("net").textContent = `THORChain ${settings.thorNet}`;
  $<HTMLInputElement>("s-rpc").value = settings.solanaRpc;
  $<HTMLInputElement>("s-lws").value = settings.moneroLws;
  $<HTMLInputElement>("s-relay").value = settings.memolessRelay;
  $<HTMLInputElement>("s-node").value = settings.moneroNode;
  $<HTMLInputElement>("s-otc").value = settings.otcBoard;
  $("s-aff").textContent = settings.affiliate ? `${settings.affiliate} · ${settings.affiliateBps} bps` : "none";
}

function bindSettings() {
  const apply = () => {
    const next = {
      ...settings,
      solanaRpc: $<HTMLInputElement>("s-rpc").value.trim(),
      moneroLws: $<HTMLInputElement>("s-lws").value.trim(),
      moneroNode: $<HTMLInputElement>("s-node").value.trim(),
      memolessRelay: $<HTMLInputElement>("s-relay").value.trim(),
      otcBoard: $<HTMLInputElement>("s-otc").value.trim(),
    };
    const err = settingsMod.validate(next);
    $("settings-error").textContent = err ?? "";
    if (!err) {
      const rpcChanged = next.solanaRpc !== settings.solanaRpc;
      const otcChanged = next.otcBoard !== settings.otcBoard;
      settings = next;
      settingsMod.save(settings);
      if (rpcChanged) {
        ui.setBalance("SOL");
        if (account) refreshSolBalance(account.address);
      }
      resetQuote();
      if (otcChanged) {
        hideOtc();
        boardChecked=false;
        liveOtcOfferCount = 0;
        ui.setBoard(next.otcBoard ? "Configured" : "Off");
      }
      void refreshReceived();
      if (otcChanged) updateRoutePreview();
      if (otcChanged && next.otcBoard) void refreshOtcBook(false);
    }
  };
  for (const id of ["s-rpc", "s-lws", "s-node", "s-relay", "s-otc"]) $(id).addEventListener("change", apply);
  $("s-node-stagenet").addEventListener("click", () => {
    $<HTMLInputElement>("s-node").value = MONERO_STAGENET_NODE_PRESET;
    apply();
  });
  $("net").addEventListener("click", () => {
    settings = { ...settings, thorNet: settings.thorNet === "mainnet" ? "stagenet" : "mainnet" };
    settingsMod.save(settings);
    resetQuote();
    renderSettings();
    void refreshPool().catch(() => {});
  });
}

async function main() {
  await init();
  ui.initialized(!!store.get("xmr-sol-vault"));
  renderSettings();
  bindSettings();
  zkUi = mountZkUi({
    getSolWallet: () => {
      const st = getSolanaWalletState();
      return { wallet: st.wallet, account: st.account };
    },
    getSolBalance: () => getSolanaWalletState().balanceExact ?? lastSolBalanceExact,
    getSolanaRpc: () => settings.solanaRpc,
    openSolConnect: openSolModal,
    ensureSolConnected: requestInteractiveSolConnect,
    openVaultDrawer: () => $<HTMLDialogElement>("wallet-card").showModal(),
  });
  v2Ui = mountV2Ui({
    getSolWallet: () => {
      const st = getSolanaWalletState();
      return { wallet: st.wallet, account: st.account };
    },
    getSolanaRpc: () => settings.solanaRpc,
    ensureSolConnected: requestInteractiveSolConnect,
    openV1VaultRecovery: () => zkUi?.openZkVaultTab(),
    onRailChanged: (rail) => {
      if (rail === "zk") zkUi?.setPrivateRail("zk");
      else if (rail === "monero") zkUi?.setPrivateRail("monero");
    },
  });
  void v2Ui;
  // Passive auto-reconnect only if the wallet already pre-authorized this origin (strictly { silent: true }).
  void trySilentAutoReconnect();

  $("vault-create").addEventListener("click", () => {
    try { onVault(wasm.Vault.create($<HTMLInputElement>("pin").value, new Uint8Array())); status("Vault created. Back up the seed now."); }
    catch (e) { status((e as Error).message, true); }
  });
  $("vault-unlock").addEventListener("click", () => {
    const sealed = store.get("xmr-sol-vault");
    if (!sealed) return status("no vault on this device: create one or import a backup", true);
    try { onVault(wasm.Vault.unlock(sealed, $<HTMLInputElement>("pin").value, new Uint8Array())); }
    catch (e) { status((e as Error).message, true); }
  });
  $("vault-backup").addEventListener("click", () => {
    if (!vault) return;
    const el = $("backup");
    if (!el.classList.contains("hidden")) return clearBackup();
    el.textContent = [
      "25-WORD MONERO SEED (store offline, never share):",
      vault.exportMnemonic(),
      "",
      "NEAT RECOVERY HEX (vault + journal):",
      vault.exportRecoveryHex(),
    ].join("\n");
    el.classList.remove("hidden");
    $("vault-backup").textContent = "Hide recovery key";
  });
  funding.onBackupVerified(() => syncRouteSummaryPreflight());
  shield.onWithdrawReview((req) => void handleVaultWithdrawalReview(req));
  $("withdraw-execute").addEventListener("click", () => void executeVaultWithdrawal());
  $("shield-execute").addEventListener("click", () => {
    if (!pendingRouteDraft) return;
    $<HTMLDialogElement>("shield-review").close();
    openRouteSummaryDialog();
  });
  $("shield-allow-same-venue").addEventListener("click", () => {
    if (!pendingRouteDraft) return;
    const { draft, shieldPlan, rail, minCheck } = pendingRouteDraft;
    const entryVenue = rail.rail === "otc_ptlc" ? "ptlc-solver" as const : "thorchain" as const;
    const resolved = resolveAsymmetricExitPlan({
      entryVenue,
      policy: shieldPlan.policy,
      targetAsset: draft.target,
      legAmountsXmr: minCheck.legAmounts,
      liveOffers: lastVerifiedOffers,
      xmrPoolLive: xmrPoolState === "LIVE",
      haltXmrChain,
      allowSameVenueFallback: true,
      nowUnix: nowUnix(),
    });
    pendingRouteDraft.exitPlan = resolved;
    pendingRouteDraft.allowSameVenueFallback = true;
    $<HTMLDialogElement>("shield-review").close();
    if (resolved.ok) openRouteSummaryDialog();
    else routeStatus(resolved.error ?? "Exit venue unavailable.", true);
  });
  window.addEventListener("pagehide", zeroizeVolatileSession);
  window.addEventListener("beforeunload", zeroizeVolatileSession);
  $("otc-fill-go").addEventListener("click", () => void confirmAndRunOtcFill());
  $("otc-fill-confirm").addEventListener("close", () => { pendingOtcFill = null; });
  $("send-confirm").addEventListener("click", () => void executeVaultSend());
  $("route-execute").addEventListener("click", () => {
    if (!pendingRouteDraft) return;
    if (pendingRouteDraft.rail.rail !== "thorchain_xmr") return void startPrivateRoute();
    if (!funding.backupVerified()) return funding.openBackup();
    void startPrivateRoute();
  });
  $("quote").addEventListener("click", () => {
    if (!ui.supported() || otcBusy) return;
    // Open vault drawer when paying to local Neat XMR vault and vault isn't unlocked yet
    if ($("address").hidden && !vault) {
      openXmrVaultPage();
      return;
    }
    void getQuote();
  });
  $("go").addEventListener("click", async () => {
    if (!ui.supported() || !lastQuote || otcBusy) return;
    ui.setExecuting(true);
    const controls = Array.from(document.querySelectorAll<HTMLInputElement>("#swap-card input, #swap-card button, nav button, [role=tab]"));
    const enabled = controls.filter((c) => !c.disabled);
    enabled.forEach((c) => { c.disabled = true; });
    try { await executeSwap(); }
    catch (e) { status((e as Error).message, true); }
    finally {
      enabled.forEach((c) => { c.disabled = false; });
      ui.field("go").disabled = true;
      ui.setExecuting(false);
    }
  });
  renderJournal();
  void refreshPool().catch(() => {});
  if (settings.otcBoard) void refreshOtcBook(false);
}

function clearBackup() {
  $("backup").classList.add("hidden");
  $("backup").textContent = "";
  $("vault-backup").textContent = "Reveal recovery key";
}
$("seed").ontoggle = () => { if (!$<HTMLDetailsElement>("seed").open) clearBackup(); };
function resetXmrVaultTransient() {
  clearBackup();
  $("wallet-status").textContent = "";
  pendingVaultSend = null;
  $("send-confirm").hidden = true;
}
$("wallet-card").addEventListener("close", resetXmrVaultTransient);
// Leaving the Monero page clears revealed seeds / pending sends, like closing the old drawer did.
window.addEventListener(PAGE_EVENT, (ev) => {
  if ((ev as CustomEvent<PageEventDetail>).detail?.page !== "xmr") resetXmrVaultTransient();
});
$("size").oninput = () => {
  const raw = $<HTMLInputElement>("size").value.trim();
  if (!raw) {
    if (lastVerifiedOffers.length) {
      const now = nowUnix();
      const fills: Fill[] = lastVerifiedOffers
        .filter((o) => o.expires_at_unix > now)
        .map((offer) => {
          const solLamports = BigInt(offer.min_sol_lamports);
          const xmrPiconeros = (solLamports * BigInt(offer.rate_piconeros_per_sol) + 999_999_999n) / 1_000_000_000n;
          return { offer, solLamports, xmrPiconeros };
        });
      showOtc(fills, "Live signed offers", false);
    } else {
      hideOtc();
    }
    return;
  }
  try {
    const xmr = parseUnits(raw, XMR_DECIMALS);
    if (xmr > 0n && lastVerifiedOffers.length) {
      const fills = rankFills(lastVerifiedOffers, xmr, nowUnix());
      showOtc(fills, fills.length ? `Live payout for ${raw} XMR` : `No offer matches ${raw} XMR`, false);
      return;
    }
  } catch { /* fall through */ }
  hideOtc();
};
$("refresh").addEventListener("click", () => void refreshOtcBook(true));

ui.mount(
  () => {
    dir = ui.swapTokens().pay === "XMR" ? "xmr_to_sol" : "sol_to_xmr";
    resetQuote();
  },
  !!store.get("xmr-sol-vault"),
  {
    onTabChange: (name) => {
      if (name === "book" && settings.otcBoard && !otcBusy) void refreshOtcBook(false);
      if (name === "route") updateRoutePreview();
    },
    onDraftChange: () => {
      updateRoutePreview();
      const draft = ui.routeDraft();
      if (draft.recipients.length<2 || !draft.amount) return;
      // A leg smaller than one source base unit is already too small before quoting.
      try {
        const amount=parseUnits(draft.amount, ASSETS[draft.source].decimals);
        if(amount>0n) funding.setLegMinimums(computeRecipientSplits(amount,draft.recipients).map(value=>value===0n?true:null));
      } catch { /* Let the existing review validator report incomplete input. */ }
    },
    onReview: (draft,standard) => void handlePrivateRouteReview(draft,standard),
    onSendReview: (req) => void handleVaultSendReview(req),
  },
);
for (const id of ["amount", "dest"]) $(id).addEventListener("input", resetQuote);

// Bind unified Solana wallet controls & start discovery immediately (BEFORE WASM init!)
// so early wallet-standard:register-wallet events are never missed and Connect works immediately.
subscribeSolanaWallet(applySolanaWalletState);
discoverWallets(renderWallets);
$("connect").addEventListener("click", () => {
  if (getSolanaWalletState().connected) {
    renderWallets(scanAvailableWallets());
    openSolModal();
  } else {
    void requestInteractiveSolConnect();
  }
});
$("sol-retry").addEventListener("click", () => {
  const found = scanAvailableWallets();
  renderWallets(found);
  setSolStatus(
    found.length
      ? `Detected ${found.map((w) => w.name).join(", ")}. Choose a wallet to connect.`
      : "No Solana wallet detected — install or unlock Phantom or Solflare and retry.",
    found.length === 0,
  );
});
$("sol-disconnect").addEventListener("click", async () => {
  await disconnectSolanaWallet();
  const dlg = $<HTMLDialogElement>("sol-card");
  if (dlg.open) dlg.close();
});
$("sol-card").addEventListener("close", () => {
  flushPendingConnect(getSolanaWalletState().connected ? getSolanaWalletState() : null);
});

void main().catch(() => { $("wallet-status").textContent = $("route-status").textContent = "Vault module unavailable. Reload to retry."; });
