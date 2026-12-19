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
import { refundSweep, sendXmr, startSigner, type SignerPort } from "./xmr-send";
import { executeResume, inspectSwap, resumableSwaps, type PendingPtlc, type ResumeDeps, type ResumePlan } from "./resume";
import { ASSETS, nativeToThor1e8, validateAssetAddress, type AssetSymbol } from "./thor-assets";
import {
  activeRoutes, computeRecipientSplits, formatRouteEntryLabel, loadRoutes, routeVisualStep, selectPrivateRail,
  upsertRoute, validateRouteDraft, type RouteDraftInput, type RouteRecord,
} from "./private-route";
import signerWasmUrl from "./signer-wasm/xmr_signer_wasm_bg.wasm?url";
import qrcode from "qrcode-generator";
import { errorMessage, thorGet } from "./thornode";
import { connect, discoverWallets, signAndSend, signMessage, signTransaction, type SolanaChain, type StdAccount, type StdWallet } from "./wallet";

type Dir = "sol_to_xmr" | "xmr_to_sol";
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const store = {
  get: (k: string) => { try { return localStorage.getItem(k) ?? ""; } catch { return ""; } },
  set: (k: string, v: string) => { try { localStorage.setItem(k, v); } catch { /* memory only */ } },
};
const routeStorage = {
  getItem: (k: string) => store.get(k) || null,
  setItem: (k: string, v: string) => store.set(k, v),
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
let zecPoolLive = false;
let haltXmrChain: number | null = null;
let otcBoardLive = false;

// Private route state
let pendingRouteDraft: { draft: RouteDraftInput; rail: ReturnType<typeof selectPrivateRail>; quoteSummary: string } | null = null;
let activeRouteId: string | null = null;
let routeBusy = false;

// Standalone vault send state
let pendingVaultSend: { to: string; amountPiconeros: bigint; sweep: boolean } | null = null;
let lastVaultSpendablePiconeros: bigint | null = null;

const bases = () => THORNODE[settings.thorNet];

function status(msg: string, bad = false) {
  const el = $("status");
  if ($<HTMLDialogElement>("wallet-card").open) {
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

// ---------------------------------------------------------------- wallets (Solana Wallet Standard only; zero MetaMask)

function refreshSolBalance(pubkey: string) {
  void balanceLamports(settings.solanaRpc, pubkey).then((n) => {
    if (account?.address === pubkey) ui.setBalance("SOL", formatUnits(n, SOL_DECIMALS));
  }).catch(() => {});
}

function renderWallets(ws: StdWallet[]) {
  const box = $("wallet-buttons");
  const primary = ["Phantom", "Solflare", "Backpack"];
  const extras = ws.filter((w) => !primary.some((n) => n.toLowerCase() === w.name.toLowerCase()));
  const entries: Array<{ name: string; wallet?: StdWallet }> = [
    ...primary.map((name) => ({ name, wallet: ws.find((item) => item.name.toLowerCase() === name.toLowerCase()) })),
    ...extras.map((w) => ({ name: w.name, wallet: w })),
  ];
  box.replaceChildren(...entries.map(({ name, wallet: w }) => {
    const b = document.createElement("button");
    b.textContent = name + (w ? " · Connect" : " · Not detected");
    b.dataset.provider = name;
    if (!w) { b.disabled = true; return b; }
    b.onclick = async () => {
      try {
        $("sol-status").textContent = "";
        account = await connect(w);
        resetQuote();
        wallet = w;
        $("sol-account").textContent = account.address;
        void inspectAll();
        const pubkey = account.address;
        ui.setAccount(pubkey);
        $<HTMLDialogElement>("sol-card").close();
        refreshSolBalance(pubkey);
      } catch (e) { $("sol-status").textContent = (e as Error).message; }
    };
    return b;
  }));
}

// ---------------------------------------------------------------- vault

function onVault(v: wasm.Vault) {
  vault = v;
  store.set("xmr-sol-vault", v.sealedHex());
  try { v.journalLoad(store.get("xmr-sol-journal")); } catch (e) { status(`journal: ${(e as Error).message}`, true); }
  $("vault-state").textContent = "unlocked";
  $("xmr-address").textContent = v.address("mainnet");
  $<HTMLButtonElement>("vault-backup").disabled = false;
  resetQuote();
  ui.setVault(true, v.address("mainnet"));
  renderJournal();
  void refreshReceived();
  void inspectAll();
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
    const zec = JSON.parse(wasm.thorPoolStatus(pools.body, inbound.body, ASSETS.ZEC.thorAsset));
    zecPoolLive = zec.status === "LIVE";
    xmrPoolState = s.status as "LIVE" | "PAUSED" | "PENDING_LAUNCH";
    const haltTag = haltXmrChain === 1 ? " · HALTXMRCHAIN=1" : "";
    pill.textContent = s.status === "LIVE"
      ? `XMR pool LIVE · depth ${format1e8(s.balance_asset)} XMR`
      : s.status === "PAUSED"
        ? `XMR pool PAUSED (${s.pool_status})${haltTag}`
        : `XMR pool PENDING LAUNCH${haltTag}`;
    ui.setPool(s.status === "LIVE" ? "Live" : s.status === "PAUSED" ? "Paused" : "Pending");
    pill.className = `pill ${s.status === "LIVE" ? "live" : s.status === "PAUSED" ? "paused" : "pending"}`;
    updateRoutePreview();
    return { pools: pools.body, inbound: inbound.body, status: s.status as PoolStatus };
  } catch (e) {
    xmrPoolState = "OFFLINE";
    zecPoolLive = false;
    ui.setPool("Offline");
    pill.textContent = "THORNode unreachable";
    pill.className = "pill paused";
    updateRoutePreview();
    throw e;
  }
}

function affiliate() {
  return settings.affiliate ? { affiliate: settings.affiliate, affiliate_bps: settings.affiliateBps } : {};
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
          : "Try a live THORChain pair (SOL → BTC / ZEC / ETH / USDC / LTC) or P2P OTC for XMR → SOL."));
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
  otcBoardLive = health.ok;
  ui.setBoard("Live");
  updateRoutePreview();
  const verified = await verifiedOffers(offers, (p, m, sg) => wasm.ed25519Verify(p, m, sg));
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

function showOtc(fills: Fill[], why: string, fromSwap = true) {
  otcBoardLive = true;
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
    const get = `${formatUnits(f.solLamports, SOL_DECIMALS)} SOL for ${formatUnits(f.xmrPiconeros, XMR_DECIMALS)} XMR`;
    const td = document.createElement("td");
    const b = document.createElement("button");
    b.textContent = "Fill";
    b.setAttribute("aria-label", "Fill " + get);
    b.dataset.offer = f.offer.offer_id;
    b.className = i === 0 ? "primary" : "";
    b.disabled = otcBusy;
    b.onclick = async () => {
      if (otcBusy) return;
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
    };
    td.append(b);
    tr.append(cell("Sell XMR"), cell(rate), cell(size), cell(String(f.offer.required_xmr_confs)), td);
    const info = document.createElement("tr");
    const terms = cell(get + " · " + short(f.offer.maker_sol_pubkey));
    terms.colSpan = 5;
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
  if ($<HTMLDialogElement>("wallet-card").open) {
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
  if ($<HTMLDialogElement>("wallet-card").open) {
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
      b.onclick = fn;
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

// ---------------------------------------------------------------- Private Route (2-leg self-custodial + crash-safe resume)

function routeStatus(msg: string, bad = false) {
  const el = $("route-status");
  el.textContent = msg;
  el.classList.toggle("bad", bad);
}

function preferZecRail(): boolean {
  return $<HTMLInputElement>("route-use-zec").checked;
}

function updateRoutePreview() {
  const draft = ui.routeDraft();
  const rail = selectPrivateRail({
    xmrPoolStatus: xmrPoolState,
    zecPoolLive,
    otcBoardLive,
    preferZecRail: preferZecRail(),
  });
  const eta = draft.holdMinutes > 0 ? `${rail.etaBase} + ${draft.holdMinutes}m hold` : rail.etaBase;
  ui.setPreview(rail.label, eta, settings.affiliate ? settings.affiliateBps : 0);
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
        $<HTMLDialogElement>("journal-card").close();
        ui.selectTab("route");
        activeRouteId = r.id;
        void resumePrivateRoute(r.id);
      },
    })),
    step,
  );
}

async function handlePrivateRouteReview(draft: ReturnType<typeof ui.routeDraft>) {
  const input: RouteDraftInput = {
    source: draft.source as AssetSymbol,
    target: draft.target as AssetSymbol,
    amount: draft.amount,
    delay: draft.delay ?? "Instant",
    holdMinutes: draft.holdMinutes,
    recipients: draft.recipients,
  };
  const err = validateRouteDraft(input, (a) => wasm.thorValidateXmrAddress(a));
  routeStatus(err ?? "", !!err);
  if (err) return;

  const rail = selectPrivateRail({
    xmrPoolStatus: xmrPoolState,
    zecPoolLive,
    otcBoardLive,
    preferZecRail: preferZecRail(),
  });
  const srcMeta = ASSETS[input.source];
  const amountNative = parseUnits(input.amount, srcMeta.decimals);
  const splits = computeRecipientSplits(amountNative, input.recipients);

  $("zec-rail-option").hidden = xmrPoolState === "LIVE" || !zecPoolLive;
  routeStatus("Fetching live THORChain route quote…");

  let quoteSummary = `Rail: ${rail.label}`;
  try {
    const leg1Asset = rail.rail === "thorchain_zec" ? ASSETS.ZEC.thorAsset : ASSETS.XMR.thorAsset;
    const leg1OutSym = rail.rail === "thorchain_zec" ? "ZEC" : "XMR";
    const amount1e8 = nativeToThor1e8(input.source, amountNative);
    if (amount1e8 > 0n && (rail.rail === "thorchain_zec" || xmrPoolState === "LIVE")) {
      const qPath = wasm.thorQuoteSwapPath(JSON.stringify({
        from_asset: srcMeta.thorAsset,
        to_asset: leg1Asset,
        amount_1e8: amount1e8.toString(),
        ...affiliate(),
      }));
      const qRes = await thorGet(bases(), qPath);
      if (qRes.status === 200) {
        const q = JSON.parse(wasm.thorSummarizeQuote(qRes.body));
        quoteSummary = `Leg 1 est.: ${format1e8(q.expected_amount_out)} ${leg1OutSym} · fees ${q.fees.total_bps} bps (incl. ${settings.affiliate || "none"} ${settings.affiliateBps} bps)`;
      } else {
        quoteSummary = `Leg 1 quote note: ${errorMessage(qRes.body)}`;
      }
    } else if (xmrPoolState !== "LIVE") {
      quoteSummary = `XMR.XMR halted (HALTXMRCHAIN=${haltXmrChain ?? 1}). Toggle ZEC Live Rail below for immediate THORChain routing, or use P2P OTC.`;
    }
  } catch (e) {
    quoteSummary = `Quote unavailable: ${(e as Error).message}`;
  }

  routeStatus("");
  pendingRouteDraft = { draft: input, rail, quoteSummary };
  const hopLabel = rail.rail === "thorchain_zec" ? "ZEC (THORChain Live Rail)" : "Local XMR Vault";
  $("review-body").textContent = [
    `${input.amount} ${input.source} → ${hopLabel} → ${input.target}`,
    `Rail · ${rail.label}`,
    quoteSummary,
    `Hold delay · ${input.delay}`,
    `Affiliate · ${settings.affiliate || "none"} (${settings.affiliateBps} bps)`,
    ...input.recipients.map((r, i) => `${r.percent}% (${formatUnits(splits[i], srcMeta.decimals)} ${input.source} equiv.) · ${r.address}`),
  ].join("\n\n");
  $("route-summary-note").textContent = rail.note;
  $<HTMLButtonElement>("route-execute").disabled = routeBusy;
  $<HTMLButtonElement>("route-execute").textContent = rail.availableNow
    ? "Start private route"
    : rail.rail === "otc_ptlc" ? "Open P2P OTC book" : "Start private route";
  $<HTMLDialogElement>("summary").showModal();
}

async function startPrivateRoute() {
  if (!pendingRouteDraft || routeBusy) return;
  const { draft, rail } = pendingRouteDraft;
  if (!rail.availableNow && rail.rail === "otc_ptlc") {
    $<HTMLDialogElement>("summary").close();
    ui.selectTab("book");
    void refreshOtcBook(true);
    return;
  }
  const srcMeta = ASSETS[draft.source];
  const amountNative = parseUnits(draft.amount, srcMeta.decimals);
  const splits = computeRecipientSplits(amountNative, draft.recipients);

  if (rail.rail === "thorchain_xmr" && !vault) {
    routeStatus("Unlock your local Neat XMR Vault first (Leg 1 settles into it).", true);
    $<HTMLDialogElement>("summary").close();
    $<HTMLDialogElement>("wallet-card").showModal();
    return;
  }
  if (draft.source === "SOL" && (!wallet || !account)) {
    routeStatus("Connect your Solana wallet first to sign Leg 1.", true);
    $<HTMLDialogElement>("summary").close();
    $<HTMLDialogElement>("sol-card").showModal();
    return;
  }

  const now = Math.floor(Date.now() / 1000);
  const rec: RouteRecord = {
    id: `route-${now}-${Math.random().toString(16).slice(2, 8)}`,
    createdAtUnix: now,
    source: draft.source,
    target: draft.target,
    amountDisplay: draft.amount,
    amountNative: amountNative.toString(),
    rail: rail.rail,
    railLabel: rail.label,
    affiliate: settings.affiliate,
    affiliateBps: settings.affiliateBps,
    holdMinutes: draft.holdMinutes,
    holdUntilUnix: 0,
    stage: "leg1_pending",
    vaultXmrAddress: vault ? vault.address("mainnet") : undefined,
    recipients: draft.recipients.map((r, i) => ({
      address: r.address,
      percent: r.percent,
      amountUnits: splits[i].toString(),
      status: "pending",
    })),
  };

  upsertRoute(routeStorage, rec);
  activeRouteId = rec.id;
  $<HTMLDialogElement>("summary").close();
  renderRoutesList();
  await resumePrivateRoute(rec.id);
}

async function resumePrivateRoute(id: string) {
  if (routeBusy) return;
  const find = () => loadRoutes(routeStorage).find((r) => r.id === id);
  let rec = find();
  if (!rec) return;
  routeBusy = true;
  activeRouteId = id;
  renderRoutesList();

  try {
    // Leg 1: Source -> Local XMR Vault (or explicit THORChain ZEC Live Rail)
    if (rec.stage === "leg1_pending") {
      if (rec.rail === "thorchain_zec") {
        if (rec.source !== "SOL") {
          const leg1Path = wasm.thorQuoteSwapPath(JSON.stringify({
            from_asset: ASSETS[rec.source].thorAsset,
            to_asset: ASSETS.ZEC.thorAsset,
            amount_1e8: nativeToThor1e8(rec.source, BigInt(rec.amountNative)).toString(),
            ...affiliate(),
          }));
          const q = await thorGet(bases(), leg1Path);
          if (q.status !== 200) throw new Error(errorMessage(q.body));
          const parsed = JSON.parse(wasm.thorSummarizeQuote(q.body));
          rec.leg1InboundVault = parsed.inbound_address;
          rec.leg1Memo = parsed.memo;
          rec.stage = "leg1_sent";
          upsertRoute(routeStorage, rec);
          renderRoutesList();
          routeStatus(`ZEC Live Rail Leg 1 ready: send ${rec.amountDisplay} ${rec.source} to ${parsed.inbound_address} with memo ${parsed.memo}`);
          return;
        }
        if (!wallet || !account) throw new Error("Connect your Solana wallet to sign Leg 1.");
        const targetAsset = rec.target === "ZEC" ? ASSETS.ZEC.thorAsset : ASSETS[rec.target].thorAsset;
        for (let i = 0; i < rec.recipients.length; i++) {
          const destRec = rec.recipients[i];
          if (destRec.status === "broadcast" || destRec.status === "settled") continue;
          const qPath = wasm.thorQuoteSwapPath(JSON.stringify({
            from_asset: ASSETS.SOL.thorAsset,
            to_asset: targetAsset,
            amount_1e8: nativeToThor1e8("SOL", BigInt(destRec.amountUnits)).toString(),
            destination: destRec.address,
            refund_address: account.address,
            ...affiliate(),
          }));
          const [q, inbound, blockhash] = await Promise.all([
            thorGet(bases(), qPath),
            thorGet(bases(), wasm.thorInboundPath()),
            latestBlockhash(settings.solanaRpc),
          ]);
          if (q.status !== 200) throw new Error(errorMessage(q.body));
          const tx = JSON.parse(wasm.buildSolInboundSwapTx(
            account.address, destRec.amountUnits, blockhash, targetAsset, destRec.address, q.body, inbound.body, Math.floor(Date.now() / 1000),
          ));
          routeStatus(`Sign split ${i + 1}/${rec.recipients.length} (${rec.railLabel}) in ${wallet.name}: ${formatUnits(BigInt(tx.lamports), SOL_DECIMALS)} SOL → ${short(destRec.address)}`);
          const sig = base58Encode(await signAndSend(wallet, account, base64ToBytes(tx.transaction_base64), SOL_CHAIN));
          destRec.solOrDestTx = sig;
          destRec.status = "broadcast";
          rec.leg1TxId = sig;
          rec.leg1InboundVault = tx.vault;
          rec.leg1Memo = tx.memo;
          rec.stage = "leg1_sent";
          upsertRoute(routeStorage, rec);
          renderRoutesList();
        }
        refreshSolBalance(account.address);
      } else {
        // THORChain Native XMR Vault rail
        if (xmrPoolState !== "LIVE") {
          throw new Error("THORChain XMR.XMR is currently halted (HALTXMRCHAIN=1). Enable ZEC Live Rail or use P2P OTC.");
        }
        if (!vault) throw new Error("Unlock your Neat XMR Vault to receive Leg 1.");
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
          ...affiliate(),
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
        routeStatus(`Sign Leg 1 in ${wallet.name}: ${formatUnits(BigInt(tx.lamports), SOL_DECIMALS)} SOL → local XMR vault via THORChain`);
        const sig = base58Encode(await signAndSend(wallet, account, base64ToBytes(tx.transaction_base64), SOL_CHAIN));
        rec.leg1TxId = sig;
        rec.leg1InboundVault = tx.vault;
        rec.leg1Memo = tx.memo;
        rec.stage = "leg1_sent";
        upsertRoute(routeStorage, rec);
        renderRoutesList();
        refreshSolBalance(account.address);
      }
    }

    // Track Leg 1 confirmation on THORChain
    if (rec.stage === "leg1_sent" && rec.leg1TxId) {
      routeStatus(`Leg 1 sent (${short(rec.leg1TxId)}). Waiting for THORChain confirmation…`);
      for (let i = 0; i < 240; i++) {
        const r = await thorGet(bases(), `/thorchain/tx/status/${rec.leg1TxId}`).catch(() => null);
        if (r && r.status === 200) {
          const s = JSON.parse(r.body);
          if (s.stages?.outbound_signed?.completed) {
            if (rec.rail === "thorchain_zec") {
              rec.stage = "settled";
              rec.recipients.forEach((x) => { x.status = "settled"; x.solOrDestTx = rec!.leg1TxId; });
              upsertRoute(routeStorage, rec);
              renderRoutesList();
              routeStatus(`Route settled via ${rec.railLabel}: ${rec.leg1TxId}`);
              return;
            }
            rec.stage = rec.holdMinutes > 0 ? "holding" : "vault_confirmed";
            rec.holdUntilUnix = Math.floor(Date.now() / 1000) + rec.holdMinutes * 60;
            upsertRoute(routeStorage, rec);
            renderRoutesList();
            break;
          }
        }
        await new Promise((res) => setTimeout(res, 15_000));
      }
    }

    // Optional Hold Delay (persisted across reloads)
    if (rec.stage === "holding") {
      while (Math.floor(Date.now() / 1000) < rec.holdUntilUnix) {
        const left = rec.holdUntilUnix - Math.floor(Date.now() / 1000);
        routeStatus(`Vault confirmed. Holding ${Math.ceil(left / 60)}m (${left}s) before Leg 2 sweep…`);
        await new Promise((res) => setTimeout(res, Math.min(10_000, left * 1000)));
      }
      rec.stage = "vault_confirmed";
      upsertRoute(routeStorage, rec);
      renderRoutesList();
    }

    // Leg 2: Zero-network WASM CLSAG+BP+ sweep -> memoless-relay (Turnstile) -> 1-4 destination splits
    if (rec.stage === "vault_confirmed" || rec.stage === "leg2_sweeping") {
      if (!vault) throw new Error("Unlock your Neat XMR Vault to run Leg 2 sweep.");
      if (!settings.memolessRelay) throw new Error("Configure the Memoless relay URL in Settings.");
      if (!settings.moneroLws || !settings.moneroNode) throw new Error("Configure Monero LWS and node URLs in Settings.");
      const pin = $<HTMLInputElement>("pin").value;
      if (pin.length < 6) throw new Error("Enter your Vault PIN in the XMR Vault drawer to sign Leg 2.");

      rec.stage = "leg2_sweeping";
      upsertRoute(routeStorage, rec);
      renderRoutesList();

      await refreshReceived();
      const spendable = lastVaultSpendablePiconeros ?? 0n;
      if (spendable <= 0n) throw new Error("Waiting for spendable XMR outputs in LWS before Leg 2 sweep.");
      const splitPiconeros = computeRecipientSplits(
        spendable,
        rec.recipients.map((r) => ({ address: r.address, percent: r.percent })),
      );
      signerPort ??= await startSigner(signerWasmUrl);

      for (let i = 0; i < rec.recipients.length; i++) {
        const destRec = rec.recipients[i];
        if (destRec.status === "broadcast" || destRec.status === "settled") continue;
        routeStatus(`Leg 2 (${i + 1}/${rec.recipients.length}): registering memoless reference for ${short(destRec.address)}…`);
        const refund = vault.address("mainnet");
        const regRes = await fetch(settings.memolessRelay.replace(/\/$/, "") + "/api/memoless/register", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            sol_destination: destRec.address,
            xmr_refund_address: refund,
            amount_piconeros: splitPiconeros[i].toString(),
            limit_1e8: "0",
            streaming_interval: 0,
            streaming_quantity: 0,
            turnstile_token: await turnstileToken("route-status"),
          }),
        });
        const reg = await regRes.json();
        if (!regRes.ok) throw new Error(`relay: ${reg.error ?? regRes.status} ${reg.message ?? ""}`);
        destRec.registrationHash = reg.registration_hash;
        destRec.status = "registered";
        upsertRoute(routeStorage, rec);

        const memo = wasm.xmrToSolMemo(destRec.address, refund, "0", 0, 0, settings.affiliate, settings.affiliateBps);
        const registration = await thorGet(bases(), wasm.thorMemoByHashPath(reg.registration_hash));
        const check = await thorGet(bases(), wasm.thorMemoCheckPath("XMR.XMR", reg.amount_1e8));
        const pf = JSON.parse(wasm.memolessPreflight(
          JSON.stringify(await memolessConfig()),
          registration.body,
          "XMR.XMR",
          JSON.parse(registration.body).memo ?? memo,
          check.body,
          reg.amount_1e8,
          await thorHeight(),
        ));
        persistJournal(vault.journalRecord(JSON.stringify({
          kind: "memoless",
          registration_hash: reg.registration_hash,
          reference: reg.reference,
          memo: JSON.parse(registration.body).memo ?? memo,
          xmr_refund_addr: refund,
          encoded_piconeros: Number(reg.exact_piconeros),
          inbound_addr: reg.inbound_address,
          expiry_height: pf.expires_at,
          status: "Prepared",
        })));

        const tx = await sendXmr({
          swapId: reg.registration_hash,
          intent: { network: "mainnet", kind: "thorchain", destination: reg.inbound_address, amount: reg.exact_piconeros },
          sealedHex: vault.sealedHex(),
          pin,
          unspentRequest: vault.lwsRequest("mainnet", "unspent_outs"),
          io: { lws: (p, b) => moneroPost(settings.moneroLws, p, b), node: (p, b) => moneroPost(settings.moneroNode, p, b) },
          signer: signerPort,
          onStep: (m) => routeStatus(`Leg 2 (${i + 1}/${rec!.recipients.length}): ${m}`),
        });
        destRec.xmrTxHash = tx.tx_hash;
        destRec.status = "broadcast";
        upsertRoute(routeStorage, rec);
        persistJournal(vault.journalRecord(JSON.stringify({
          kind: "memoless",
          registration_hash: reg.registration_hash,
          reference: reg.reference,
          memo: JSON.parse(registration.body).memo ?? memo,
          xmr_refund_addr: refund,
          encoded_piconeros: Number(reg.exact_piconeros),
          inbound_addr: reg.inbound_address,
          expiry_height: pf.expires_at,
          status: "Broadcast",
        })));
      }

      rec.stage = "settled";
      upsertRoute(routeStorage, rec);
      renderRoutesList();
      routeStatus(`Private route complete (${rec.recipients.length} recipient${rec.recipients.length > 1 ? "s" : ""} swept).`);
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
    if (!wallet || !account) throw new Error("Connect a Solana wallet first.");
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
    const sig = base58Encode(await signAndSend(wallet, account, base64ToBytes(tx.transaction_base64), SOL_CHAIN));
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

  status("Registering a memoless reference (the relay pays the RUNE fee; affiliate is set server-side)…");
  const r = await fetch(settings.memolessRelay.replace(/\/$/, "") + "/api/memoless/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({
      sol_destination: dest, xmr_refund_address: refund, amount_piconeros: lastQuote.amountNative.toString(),
      limit_1e8: "0", streaming_interval: 0, streaming_quantity: 0, turnstile_token: await turnstileToken("status"),
    }),
  });
  const reg = await r.json();
  if (!r.ok) throw new Error(`relay: ${reg.error ?? r.status} ${reg.message ?? ""}`);
  const memo = wasm.xmrToSolMemo(dest, refund, "0", 0, 0, settings.affiliate, settings.affiliateBps);

  // Client-side pre-flight right before paying (do not trust the relay's verdict alone).
  const registration = await thorGet(bases(), wasm.thorMemoByHashPath(reg.registration_hash));
  const check = await thorGet(bases(), wasm.thorMemoCheckPath("XMR.XMR", reg.amount_1e8));
  const pf = JSON.parse(wasm.memolessPreflight(JSON.stringify(await memolessConfig()), registration.body, "XMR.XMR",
    JSON.parse(registration.body).memo ?? memo, check.body, reg.amount_1e8, await thorHeight()));
  persistJournal(vault.journalRecord(JSON.stringify({
    kind: "memoless", registration_hash: reg.registration_hash, reference: reg.reference, memo: JSON.parse(registration.body).memo ?? memo,
    xmr_refund_addr: refund, encoded_piconeros: Number(reg.exact_piconeros), inbound_addr: reg.inbound_address,
    expiry_height: pf.expires_at, status: "Prepared",
  })));
  const pico = BigInt(reg.exact_piconeros);
  if (external) {
    showQr(reg.inbound_address, pico, pf.remaining_secs);
    status(`Send EXACTLY ${formatUnits(pico, XMR_DECIMALS)} XMR to\n${reg.inbound_address}\nfrom Feather / Cake Wallet within ~${Math.floor(pf.remaining_secs / 60)} min. Any other amount breaks the reference.`);
    return;
  }
  signerPort ??= await startSigner(signerWasmUrl);
  const tx = await sendXmr({
    swapId: reg.registration_hash, intent: { network: "mainnet", kind: "thorchain", destination: reg.inbound_address, amount: pico.toString() },
    sealedHex: vault.sealedHex(), pin, unspentRequest: vault.lwsRequest("mainnet", "unspent_outs"),
    io: { lws: (p, b) => moneroPost(settings.moneroLws, p, b), node: (p, b) => moneroPost(settings.moneroNode, p, b) },
    signer: signerPort, onStep: (m) => status(m),
  });
  persistJournal(vault.journalRecord(JSON.stringify({
    kind: "memoless", registration_hash: reg.registration_hash, reference: reg.reference, memo: JSON.parse(registration.body).memo ?? memo,
    xmr_refund_addr: refund, encoded_piconeros: Number(reg.exact_piconeros), inbound_addr: reg.inbound_address,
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
    otcBoardLive = false;
    ui.setBoard("Off");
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
    otcBoardLive = false;
    ui.setBoard("Offline");
    $("otc-why").textContent = (e as Error).message;
  }
}

// ---------------------------------------------------------------- wiring

function renderSettings() {
  updateRoutePreview();
  ui.setBoard(settings.otcBoard ? (otcBoardLive ? "Live" : "Configured") : "Off");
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
      if (rpcChanged) {
        ui.setBalance("SOL");
        if (account) refreshSolBalance(account.address);
      }
      resetQuote();
      if (otcChanged) {
        hideOtc();
        otcBoardLive = false;
        ui.setBoard(next.otcBoard ? "Configured" : "Off");
      }
      settings = next;
      settingsMod.save(settings);
      void refreshReceived();
      if (otcChanged && next.otcBoard) void refreshOtcBook(false);
    }
  };
  for (const id of ["s-rpc", "s-lws", "s-node", "s-relay", "s-otc"]) $(id).addEventListener("change", apply);
  $("s-node-stagenet").onclick = () => {
    $<HTMLInputElement>("s-node").value = MONERO_STAGENET_NODE_PRESET;
    apply();
  };
  $("net").onclick = () => {
    settings = { ...settings, thorNet: settings.thorNet === "mainnet" ? "stagenet" : "mainnet" };
    settingsMod.save(settings);
    resetQuote();
    renderSettings();
    void refreshPool().catch(() => {});
  };
}

async function main() {
  await init();
  ui.initialized(!!store.get("xmr-sol-vault"));
  renderSettings();
  bindSettings();
  renderWallets([]);
  discoverWallets(renderWallets);

  $("vault-create").onclick = () => {
    try { onVault(wasm.Vault.create($<HTMLInputElement>("pin").value, new Uint8Array())); status("Vault created. Back up the seed now."); }
    catch (e) { status((e as Error).message, true); }
  };
  $("vault-unlock").onclick = () => {
    const sealed = store.get("xmr-sol-vault");
    if (!sealed) return status("no vault on this device: create one or import a backup", true);
    try { onVault(wasm.Vault.unlock(sealed, $<HTMLInputElement>("pin").value, new Uint8Array())); }
    catch (e) { status((e as Error).message, true); }
  };
  $("vault-backup").onclick = () => {
    if (!vault) return;
    const el = $("backup");
    if (!el.classList.contains("hidden")) return clearBackup();
    el.textContent = `RECOVERY (store offline, never share):\n${vault.exportRecoveryHex()}`;
    el.classList.remove("hidden");
    $("vault-backup").textContent = "Hide recovery key";
  };
  $("send-confirm").onclick = () => void executeVaultSend();
  $("route-use-zec").onchange = () => {
    updateRoutePreview();
    if (pendingRouteDraft) void handlePrivateRouteReview(ui.routeDraft());
  };
  $("route-execute").onclick = () => void startPrivateRoute();
  $("quote").onclick = () => {
    if (!ui.supported() || otcBusy) return;
    // Open vault drawer when paying to local Neat XMR vault and vault isn't unlocked yet
    if ($("address").hidden && !vault) return $<HTMLDialogElement>("wallet-card").showModal();
    void getQuote();
  };
  $("go").onclick = async () => {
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
  };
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
$("wallet-card").addEventListener("close", () => {
  clearBackup();
  $("wallet-status").textContent = "";
  pendingVaultSend = null;
  $("send-confirm").hidden = true;
});
$("size").oninput = () => { hideOtc(); };
$("refresh").onclick = () => void refreshOtcBook(true);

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
    onDraftChange: () => updateRoutePreview(),
    onReview: (draft) => void handlePrivateRouteReview(draft),
    onSendReview: (req) => void handleVaultSendReview(req),
  },
);
for (const id of ["amount", "dest"]) $(id).addEventListener("input", resetQuote);
void main().catch(() => { $("wallet-status").textContent = $("route-status").textContent = "Vault module unavailable. Reload to retry."; });
