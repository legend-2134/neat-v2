import init, * as wasm from "./wasm/xmr_wasm.js";
import { formatUnits, format1e8, parseUnits, SOL_DECIMALS, XMR_DECIMALS } from "./amounts";
import { base58Encode, base64ToBytes } from "./base58";
import * as settingsMod from "./settings";
import { MONERO_STAGENET_NODE_PRESET, THORNODE, type Settings } from "./settings";
import { balanceLamports, getAccountInfo, getSlot, latestBlockhash, sendTransaction, signatureStatus } from "./solana-rpc";
import {
  OtcBoard, preferOtc, rankFills, runTaker, TAKER_STEPS, TakerAbort, verifiedOffers, DEFAULT_TAKER_CONFIG,
  type Fill, type PoolStatus, type StepState, type TakerDeps, type TakerStepId,
} from "./otc";
import { refundSweep, sendXmr, startSigner, type SignerPort } from "./xmr-send";
import { executeResume, inspectSwap, resumableSwaps, type PendingPtlc, type ResumeDeps, type ResumePlan } from "./resume";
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

let settings: Settings = settingsMod.load();
let dir: Dir = "sol_to_xmr";
let vault: wasm.Vault | null = null;
let wallet: StdWallet | null = null;
let account: StdAccount | null = null;
let lastQuote: { body: string; amountNative: bigint } | null = null;

const bases = () => THORNODE[settings.thorNet];

function status(msg: string, bad = false) {
  const el = $("status");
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

// ---------------------------------------------------------------- wallets

function renderWallets(ws: StdWallet[]) {
  const box = $("wallet-buttons");
  box.replaceChildren(...ws.map((w) => {
    const b = document.createElement("button");
    b.textContent = `Connect ${w.name}`;
    b.onclick = async () => {
      try {
        account = await connect(w);
        wallet = w;
        $("sol-account").textContent = account.address;
        void inspectAll();
        if (dir === "xmr_to_sol" && !$<HTMLInputElement>("dest").value) $<HTMLInputElement>("dest").value = account.address;
      } catch (e) { status((e as Error).message, true); }
    };
    return b;
  }));
  if (ws.length === 0) box.textContent = "No Solana wallet detected (install Phantom, Solflare or Backpack).";
}

// ---------------------------------------------------------------- vault

function onVault(v: wasm.Vault) {
  vault = v;
  store.set("xmr-sol-vault", v.sealedHex());
  try { v.journalLoad(store.get("xmr-sol-journal")); } catch (e) { status(`journal: ${(e as Error).message}`, true); }
  $("vault-state").textContent = "unlocked";
  $("xmr-address").textContent = v.address("mainnet");
  $<HTMLButtonElement>("vault-backup").disabled = false;
  if (dir === "sol_to_xmr") $<HTMLInputElement>("dest").value = v.address("mainnet");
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
  } catch (e) {
    $("xmr-received").textContent = `LWS error: ${(e as Error).message}`;
  }
}

// ---------------------------------------------------------------- THORChain status + quote

async function refreshPool() {
  const pill = $("pool-pill");
  try {
    const [pools, inbound] = await Promise.all([thorGet(bases(), wasm.thorPoolsPath()), thorGet(bases(), wasm.thorInboundPath())]);
    const s = JSON.parse(wasm.thorPoolStatus(pools.body, inbound.body, "XMR.XMR"));
    pill.textContent = s.status === "LIVE"
      ? `XMR pool LIVE · depth ${format1e8(s.balance_asset)} XMR`
      : s.status === "PAUSED" ? `XMR pool PAUSED (${s.pool_status})` : "XMR pool PENDING LAUNCH";
    pill.className = `pill ${s.status === "LIVE" ? "live" : s.status === "PAUSED" ? "paused" : "pending"}`;
    return { pools: pools.body, inbound: inbound.body, status: s.status as PoolStatus };
  } catch (e) {
    pill.textContent = "THORNode unreachable";
    pill.className = "pill paused";
    throw e;
  }
}

function affiliate() {
  return settings.affiliate ? { affiliate: settings.affiliate, affiliate_bps: settings.affiliateBps } : {};
}

async function getQuote() {
  status("");
  $<HTMLButtonElement>("go").disabled = true;
  $("fees").replaceChildren();
  try {
    const decimals = dir === "sol_to_xmr" ? SOL_DECIMALS : XMR_DECIMALS;
    const amountNative = parseUnits($<HTMLInputElement>("amount").value, decimals);
    const dest = $<HTMLInputElement>("dest").value.trim();
    const refund = dir === "sol_to_xmr" ? account?.address ?? "" : vault?.address("mainnet") ?? "";
    if (dir === "xmr_to_sol" && !vault) throw new Error("unlock the vault first: it supplies the mandatory XMR refund address");
    const amount1e8 = dir === "sol_to_xmr" ? wasm.lamportsToThor1e8(amountNative.toString()) : wasm.piconerosToThor1e8(amountNative.toString());
    // Live P2P OTC offers are fetched in parallel (XMR -> SOL taker side only).
    const otcP = dir === "xmr_to_sol" ? loadOtc(amountNative).catch((e) => { otcError = (e as Error).message; return [] as Fill[]; }) : Promise.resolve([] as Fill[]);
    otcError = "";
    hideOtc();
    const pool = await refreshPool().catch(() => null);
    if (!pool) {
      const fills = await otcP;
      if (fills.length) return showOtc(fills, "THORNode unreachable");
      throw new Error(`THORNode unreachable${otcError ? `; OTC board: ${otcError}` : ""}`);
    }
    const { pools, inbound } = pool;
    let quoteBody = "", quoteError = "";
    try {
      const path = wasm.thorQuoteSwapPath(JSON.stringify({
        from_asset: dir === "sol_to_xmr" ? "SOL.SOL" : "XMR.XMR",
        to_asset: dir === "sol_to_xmr" ? "XMR.XMR" : "SOL.SOL",
        amount_1e8: amount1e8, destination: dest, refund_address: refund, ...affiliate(),
      }));
      const q = await thorGet(bases(), path);
      if (q.status === 200) quoteBody = q.body; else quoteError = errorMessage(q.body);
    } catch (e) { quoteError = (e as Error).message; }

    const decision = JSON.parse(wasm.routeDecision(JSON.stringify({
      direction: dir, amount_in: amountNative.toString(), max_slippage_bps: 100,
      destination: dest, refund_address: refund, ...affiliate(),
    }), pools, inbound, quoteBody, quoteError, "", Date.now()));
    const route = $("route-pill");
    route.textContent = decision.venue === "thorchain" ? "Route: THORChain" : "Route: xmr-ptlc P2P fallback";
    route.className = `pill ${decision.venue === "thorchain" ? "live" : "p2p"}`;

    const q = quoteBody ? JSON.parse(wasm.thorSummarizeQuote(quoteBody)) : null;
    const fills = await otcP;
    // THORChain 1e8 SOL units -> lamports (x10).
    const thorOut = q && dir === "xmr_to_sol" ? BigInt(q.expected_amount_out) * 10n : null;
    if (dir === "xmr_to_sol" && preferOtc(pool.status, decision.venue, thorOut, fills[0] ?? null)) {
      const why = pool.status !== "LIVE" ? `THORChain XMR.XMR is ${pool.status.replace("_", " ")}`
        : decision.venue !== "thorchain" || thorOut === null ? `THORChain not usable (${JSON.stringify(decision.reasons)})`
        : `beats THORChain's ${formatUnits(thorOut, SOL_DECIMALS)} SOL net`;
      return showOtc(fills, why);
    }
    if (decision.venue !== "thorchain" || !quoteBody || !q) {
      status(`THORChain not usable for this swap: ${JSON.stringify(decision.reasons)}\n` + (dir === "xmr_to_sol"
        ? `No fillable P2P OTC offer for this amount${settings.otcBoard ? "" : " (set an OTC board URL in Settings)"}${otcError ? ` (board: ${otcError})` : ""}.`
        : "SOL -> XMR P2P needs the maker-side flow (SOL_TO_XMR taker), which this build does not run."));
      return;
    }
    const out = dir === "sol_to_xmr" ? "XMR" : "SOL";
    $("fees").replaceChildren(
      row("Expected out", `${format1e8(q.expected_amount_out)} ${out}`),
      row("Liquidity fee", format1e8(q.fees.liquidity)),
      row("Outbound fee", format1e8(q.fees.outbound)),
      row("Affiliate fee", `${format1e8(q.fees.affiliate)} (${settings.affiliateBps} bps)`),
      row("Total fees", `${q.fees.total_bps} bps`),
      row("Est. time", `${q.total_swap_seconds ?? q.outbound_delay_seconds ?? 0} s`),
    );
    lastQuote = { body: quoteBody, amountNative };
    $<HTMLButtonElement>("go").disabled = false;
  } catch (e) {
    status((e as Error).message, true);
  }
}

// ---------------------------------------------------------------- P2P OTC (taker = Alice, XMR_TO_SOL offers)

const PROGRAM_ID_ENV = import.meta.env.VITE_XMR_PTLC_PROGRAM_ID ?? "";
const OTC_XMR_NET: "mainnet" | "stagenet" = import.meta.env.VITE_OTC_XMR_NETWORK === "stagenet" ? "stagenet" : "mainnet";
const SOL_CHAIN: SolanaChain = import.meta.env.VITE_SOLANA_CHAIN === "solana:devnet" ? "solana:devnet" : "solana:mainnet";
let otcError = "";
let otcBusy = false;
let otcSkew = 0; // board clock - local clock (s); signed timestamps use board time
const nowUnix = () => Math.floor(Date.now() / 1000) + otcSkew;

async function loadOtc(xmrPiconeros: bigint): Promise<Fill[]> {
  if (!settings.otcBoard) return [];
  const board = new OtcBoard(settings.otcBoard);
  const [health, offers] = await Promise.all([board.health(), board.listOffers("XMR_TO_SOL")]);
  otcSkew = health.now_unix - Math.floor(Date.now() / 1000);
  // The board is untrusted: drop any offer whose maker signature does not verify.
  return rankFills(await verifiedOffers(offers, (p, m, sg) => wasm.ed25519Verify(p, m, sg)), xmrPiconeros, nowUnix());
}

function hideOtc() {
  $("otc").classList.add("hidden");
}

const short = (a: string) => `${a.slice(0, 4)}…${a.slice(-4)}`;

function showOtc(fills: Fill[], why: string) {
  const route = $("route-pill");
  route.textContent = "Route: P2P OTC";
  route.className = "pill p2p";
  $("otc").classList.remove("hidden");
  $("otc-why").textContent = `${why}. Atomic swap against the xmr-ptlc escrow: no pool, no slippage, the maker's quote is exact.`;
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
    b.textContent = i === 0 ? "Take (best)" : "Take";
    b.className = i === 0 ? "primary" : "";
    b.disabled = otcBusy;
    b.onclick = () => void takeOtc(f);
    td.append(b);
    tr.append(cell(rate), cell(size), cell(get), cell(`${f.offer.required_xmr_confs} conf`), cell(short(f.offer.maker_sol_pubkey)), td);
    return tr;
  }));
  if (!fills.length) $("otc-why").textContent = `${why}. No fillable OTC offer for this amount.`;
  renderSteps();
  status("");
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
    otcStatus(`Program ${programId}${PROGRAM_ID_ENV ? "" : " (from the board; set VITE_XMR_PTLC_PROGRAM_ID to pin it)"}`);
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
    // Journals the lock tx hash + output BEFORE the broadcast.
    onSigned: (sg) => onSigned?.({ tx_hash: sg.tx_hash, payment_output: sg.payment_output }),
  });
}

// ---------------------------------------------------------------- resume in-flight swaps (crash recovery)

const resumePlans = new Map<string, ResumePlan>();
let resumeBusy = false;

function resumeStatus(msg: string, bad = false) {
  const el = $("resume-status");
  el.textContent = msg;
  el.className = bad ? "status bad" : "status";
}

function pendingPtlc(): PendingPtlc[] {
  return vault ? resumableSwaps(JSON.parse(vault.journalPending())) : [];
}

function renderResume() {
  const card = $("resume-card");
  const swaps = pendingPtlc();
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

// ---------------------------------------------------------------- execute

async function swapSolToXmr() {
  if (!wallet || !account) throw new Error("connect a Solana wallet");
  if (!lastQuote) throw new Error("get a quote first");
  const dest = $<HTMLInputElement>("dest").value.trim();
  wasm.thorValidateXmrAddress(dest);
  // Fresh quote + fresh inbound immediately before signing; vaults rotate.
  const path = wasm.thorQuoteSwapPath(JSON.stringify({
    from_asset: "SOL.SOL", to_asset: "XMR.XMR", amount_1e8: wasm.lamportsToThor1e8(lastQuote.amountNative.toString()),
    destination: dest, refund_address: account.address, ...affiliate(),
  }));
  const [q, inbound, blockhash] = await Promise.all([thorGet(bases(), path), thorGet(bases(), wasm.thorInboundPath()), latestBlockhash(settings.solanaRpc)]);
  if (q.status !== 200) throw new Error(errorMessage(q.body));
  const tx = JSON.parse(wasm.buildSolToXmrTx(account.address, lastQuote.amountNative.toString(), blockhash, dest, q.body, inbound.body, Math.floor(Date.now() / 1000)));
  status(`Sign in ${wallet.name}: ${formatUnits(BigInt(tx.lamports), SOL_DECIMALS)} SOL to THORChain vault ${tx.vault}\nmemo ${tx.memo}`);
  const sig = base58Encode(await signAndSend(wallet, account, base64ToBytes(tx.transaction_base64), "solana:mainnet"));
  status(`Sent ${sig}. Tracking on THORChain…`);
  void track(sig);
}

async function track(txid: string) {
  for (let i = 0; i < 240; i++) {
    await new Promise((r) => setTimeout(r, 15_000));
    try {
      const r = await thorGet(bases(), `/thorchain/tx/status/${txid}`);
      if (r.status !== 200) continue;
      const s = JSON.parse(r.body);
      const done = s.stages?.outbound_signed?.completed;
      status(`THORChain: ${done ? "outbound signed. XMR is on its way to your vault." : "processing…"}\n${txid}`);
      if (done) { void refreshReceived(); return; }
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

async function turnstileToken(): Promise<string> {
  const sitekey = import.meta.env.VITE_TURNSTILE_SITEKEY;
  if (!sitekey) return "dev-bypass-token-0000"; // accepted only by a relay running RELAY_MODE=dev
  const w = window as unknown as { turnstile?: { render(el: HTMLElement, o: object): void } };
  if (!w.turnstile) {
    await new Promise<void>((resolve, reject) => {
      const sc = document.createElement("script");
      sc.src = "https://challenges.cloudflare.com/turnstile/v0/api.js";
      sc.onload = () => resolve();
      sc.onerror = () => reject(new Error("Turnstile failed to load"));
      document.head.append(sc);
    });
  }
  return new Promise((resolve) => w.turnstile!.render($("turnstile"), { sitekey, callback: resolve }));
}

function showQr(address: string, piconeros: bigint) {
  const uri = `monero:${address}?tx_amount=${formatUnits(piconeros, XMR_DECIMALS)}`;
  const qr = qrcode(0, "M");
  qr.addData(uri);
  qr.make();
  const img = $<HTMLImageElement>("qr");
  img.src = qr.createDataURL(6, 2);
  img.classList.remove("hidden");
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
      limit_1e8: "0", streaming_interval: 0, streaming_quantity: 0, turnstile_token: await turnstileToken(),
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
    showQr(reg.inbound_address, pico);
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
    if (now > before) { status(`SOL arrived: +${formatUnits(now - before, SOL_DECIMALS)} SOL at ${dest}`); return; }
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

// ---------------------------------------------------------------- wiring

function renderSettings() {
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
    const next = { ...settings, solanaRpc: $<HTMLInputElement>("s-rpc").value.trim(), moneroLws: $<HTMLInputElement>("s-lws").value.trim(), moneroNode: $<HTMLInputElement>("s-node").value.trim(), memolessRelay: $<HTMLInputElement>("s-relay").value.trim(), otcBoard: $<HTMLInputElement>("s-otc").value.trim() };
    const err = settingsMod.validate(next);
    $("settings-error").textContent = err ?? "";
    if (!err) { settings = next; settingsMod.save(settings); void refreshReceived(); }
  };
  for (const id of ["s-rpc", "s-lws", "s-node", "s-relay", "s-otc"]) $(id).addEventListener("change", apply);
  $("s-node-stagenet").onclick = () => {
    $<HTMLInputElement>("s-node").value = MONERO_STAGENET_NODE_PRESET;
    apply();
  };
  $("net").onclick = () => {
    settings = { ...settings, thorNet: settings.thorNet === "mainnet" ? "stagenet" : "mainnet" };
    settingsMod.save(settings);
    renderSettings();
    void refreshPool().catch(() => {});
  };
}

async function main() {
  await init();
  renderSettings();
  bindSettings();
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
    el.textContent = `RECOVERY (store offline, never share):\n${vault.exportRecoveryHex()}`;
    el.classList.toggle("hidden");
  };
  $("dir").onclick = () => {
    dir = dir === "sol_to_xmr" ? "xmr_to_sol" : "sol_to_xmr";
    $("dir").textContent = dir === "sol_to_xmr" ? "SOL → XMR" : "XMR → SOL";
    $("amount-unit").textContent = dir === "sol_to_xmr" ? "SOL" : "XMR";
    $<HTMLInputElement>("dest").value = dir === "sol_to_xmr" ? vault?.address("mainnet") ?? "" : account?.address ?? "";
    lastQuote = null;
    $<HTMLButtonElement>("go").disabled = true;
    hideOtc();
  };
  $("quote").onclick = () => void getQuote();
  $("go").onclick = async () => {
    try { await (dir === "sol_to_xmr" ? swapSolToXmr() : swapXmrToSol()); }
    catch (e) { status((e as Error).message, true); }
  };
  renderJournal();
  void refreshPool().catch(() => {});
}

void main();
