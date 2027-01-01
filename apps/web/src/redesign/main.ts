// Neat Live Redesign Application Entry
// - Auto-decided randomized non-round exit legs (no manual leg override weakening user privacy)
// - Multi-wallet destination splitting (1 to 100 wallets, Random or Equal shares, >= 30 min apart!)
// - 1-click atomic multi-transfer Solana funding from connected Wallet Standard wallet OR manual QR/addresses
// - Live Zcash Ironwood v4.3 (m374, 0.50% immutable SBF fee) + Shielded ZEC u1 + Monero m372 v3.6.2
// Pure DOM construction throughout.

import qrcode from "qrcode-generator";
import { PublicKey } from "@solana/web3.js";
import {
  DEFAULT_SAPPHIRE_JOB_QUEUE,
  DEFAULT_SAPPHIRE_RPC_URL,
  DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
  DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
  DEFAULT_XMR_ROFL_RELAY_URL,
  DEFAULT_ZEC_ROFL_RELAY_URL,
  NEAT_TOKEN_MINT,
} from "../v2/config";
import {
  awaitSolanaTxConfirmed,
  buildAtomicNeatHeliusShieldTx,
  fetchHeliusPoolTvlSol,
  fetchSolanaBalanceLamports,
  fetchSolanaLatestBlockhash,
  HELIUS_PAYER_FEE_RENT_BUFFER_LAMPORTS,
  lookupHeliusUserRecord,
} from "../v2/helius-ring";
import type { RoflEnclaveMetadata } from "../v2/rofl";
import {
  fetchAndVerifyRailgunHealth,
  quoteRailgunPrivateSend,
  submitRailgunPrivateSend,
} from "./railgun-route";
import {
  fetchAndVerifyZecEnclaveHealth,
  fetchLiveZecHybridQuote,
  submitSealedZecSwapJob,
  validateShieldedIronwoodU1Format,
  WSOL_MINT,
  type ZecEnclaveHealth,
  type ZecRecoveryKeyExport,
} from "../v2/zec-rofl";
import {
  fetchAndVerifyXmrEnclaveHealth,
  submitSealedXmrSwapJob,
  type XmrEnclaveHealth,
  type XmrRecoveryKeyExport,
} from "../v2/xmr-rofl";
import { validateMainnetMoneroAddress } from "../v2/xmr-settings";
import {
  connectSolanaWallet,
  disconnectSolanaWallet,
  scanAvailableWallets,
  signAndSend,
  signatureBytesToBase58,
  subscribeSolanaWallet,
  type StdAccount,
  type StdWallet,
} from "../wallet";
import { latestBlockhash } from "../solana-rpc";
import { base58Decode } from "../base58";
import { initVisualSections, pressGroup } from "./visuals";
import { initAdvanced, type AdvancedHandle } from "./advanced";

type Mode = "send" | "zec" | "xmr" | "xmr-send" | "railgun" | "helius-unlink" | "helius-shield";
type SplitMode = "random" | "equal";
type PaceMode = "normal" | "longer";

const $ = <T extends HTMLElement = HTMLElement>(s: string) => document.querySelector(s) as T;
const SOL_RPC_URL = "https://solana-rpc.publicnode.com";
const USDC_SOL_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MAX_MULTI_WALLETS = 100;
const MAX_TRANSFERS_PER_SOL_TX = 18; // keeps legacy Solana tx safely under 1232 bytes!
const MIN_SOL_PER_ZEC_WALLET = 0.11;
const MIN_SOL_XMR = 0.15;

const shortAddr = (a: string) => (a.length > 10 ? `${a.slice(0, 4)}...${a.slice(-4)}` : a);
const fmtUsd = (n: number) =>
  "$" + n.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });

function isSolAddr(s: string): boolean {
  if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s)) return false;
  let n = 0n;
  let b = 0;
  for (const c of s) n = n * 58n + BigInt(B58.indexOf(c));
  for (; n > 0n; n >>= 8n) b++;
  const leadOnes = s.match(/^1*/)?.[0].length ?? 0;
  return b + leadOnes === 32;
}

function isXmrAddr(s: string): boolean {
  return validateMainnetMoneroAddress(s).ok;
}

function csprngFloat01(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] / 0x1_0000_0000;
}

function encodeCompactU16(val: number): number[] {
  const out: number[] = [];
  let v = val;
  while (true) {
    let b = v & 0x7f;
    v >>= 7;
    if (v === 0) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

/**
 * Builds an unsigned Solana legacy transaction containing 1..N SystemProgram::Transfer instructions
 * so multi-wallet sends fund ALL attested deposit addresses in ONE single atomic wallet signature!
 */
function buildUnsignedMultiSolTransferTx(
  fromBase58: string,
  transfers: { toBase58: string; lamports: bigint }[],
  recentBlockhashBase58: string,
): Uint8Array {
  const fromPk = base58Decode(fromBase58);
  const sysPk = new Uint8Array(32);
  const bh = base58Decode(recentBlockhashBase58);

  const uniqueDestMap = new Map<string, number>();
  const destPks: Uint8Array[] = [];
  for (const t of transfers) {
    if (!uniqueDestMap.has(t.toBase58)) {
      uniqueDestMap.set(t.toBase58, 1 + destPks.length);
      destPks.push(base58Decode(t.toBase58));
    }
  }
  const sysIdx = 1 + destPks.length;
  const totalAccounts = sysIdx + 1;

  const parts: number[] = [];
  // 1 empty 64-byte signature slot (filled by wallet adapter)
  parts.push(...encodeCompactU16(1), ...new Array(64).fill(0));
  // Header: numRequiredSignatures=1, numReadonlySigned=0, numReadonlyUnsigned=1 (SystemProgram)
  parts.push(1, 0, 1);
  // Account keys: [from, ...uniqueDests, SystemProgram]
  parts.push(...encodeCompactU16(totalAccounts), ...fromPk);
  for (const pk of destPks) parts.push(...pk);
  parts.push(...sysPk);
  // Recent blockhash
  parts.push(...bh);
  // Instructions: one SystemProgram::Transfer per deposit address
  parts.push(...encodeCompactU16(transfers.length));
  for (const t of transfers) {
    const destIdx = uniqueDestMap.get(t.toBase58)!;
    const data = new Uint8Array(12);
    const dv = new DataView(data.buffer);
    dv.setUint32(0, 2, true);
    dv.setBigUint64(4, t.lamports, true);
    parts.push(sysIdx, ...encodeCompactU16(2), 0, destIdx, ...encodeCompactU16(data.length), ...data);
  }
  return Uint8Array.from(parts);
}

// Pure DOM element helpers
function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  ...children: (Node | string)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children);
  return node;
}

function iconMask(name: string): HTMLElement {
  const i = el("i");
  i.style.setProperty("--i", `url(/i/${name}.svg)`);
  return i;
}

function mkBtn(className: string, onClick: () => void, ...children: (Node | string)[]): HTMLButtonElement {
  const b = el("button", className, ...children);
  b.type = "button";
  b.onclick = onClick;
  return b;
}

function makeQrDataUrl(text: string): string {
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  return qr.createDataURL(6, 4);
}

function downloadJson(filename: string, obj: unknown) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Splits `totalSol` across `n` destination wallets respecting `MIN_SOL_PER_ZEC_WALLET` per wallet,
 * using CSPRNG non-round weights (`random`) or equal shares (`equal`).
 */
function computeWalletSolShares(totalSol: number, n: number, splitMode: SplitMode, seedWeights: number[]): number[] {
  if (n <= 1) return [totalSol];
  const minTotal = n * MIN_SOL_PER_ZEC_WALLET;
  if (totalSol <= minTotal) {
    return Array.from({ length: n }, () => Number((totalSol / n).toFixed(4)));
  }
  if (splitMode === "equal") {
    const each = Math.floor((totalSol / n) * 1e4) / 1e4;
    const shares = Array.from({ length: n }, () => each);
    const rem = Number((totalSol - each * n).toFixed(4));
    shares[0] = Number((shares[0] + rem).toFixed(4));
    return shares;
  }
  const extra = totalSol - minTotal;
  const ws = Array.from({ length: n }, (_, i) => seedWeights[i] ?? 1);
  const wSum = ws.reduce((a, b) => a + b, 0);
  const shares: number[] = [];
  let allocated = 0;
  for (let i = 0; i < n; i++) {
    if (i === n - 1) {
      shares.push(Number(Math.max(MIN_SOL_PER_ZEC_WALLET, totalSol - allocated).toFixed(4)));
    } else {
      const s = Number((MIN_SOL_PER_ZEC_WALLET + (extra * ws[i]) / wSum).toFixed(4));
      shares.push(s);
      allocated += s;
    }
  }
  return shares;
}

// Application state
let mode: Mode = "send";
let splitMode: SplitMode = "random";
let paceMode: PaceMode = "normal"; // 1w: normal (30-90m) vs longer (8-24h); multi: normal (no gap, spread ~1-2h) vs longer (30-40m gap each)
const MULTI_GAP_SECS: [number, number] = [30 * 60, 40 * 60];
let destAddresses: string[] = [""];
let randomWeights: number[] = [0.65 + csprngFloat01() * 0.7];

let solUsdPrice = 60.0;
let zecUsdPrice = 1020.0;
let ltcUsdPrice = 40.0;
let xmrUsdPrice = 400.0;
let liveXmrPriceLoaded = false;
let zecHealth: ZecEnclaveHealth | null = null;
let xmrHealth: XmrEnclaveHealth | null = null;
let railgunHealth: RoflEnclaveMetadata | null = null;
let heliusTvlSol: number | null = null;
let connectedWallet: { wallet: StdWallet; account: StdAccount; address: string; name: string; icon?: string } | null =
  null;
let quoteTimer: number | null = null;
let quoteSeq = 0;
let activePollTimer: number | null = null;
let activePollGeneration = 0;
let depositDialogActive = false;
let depositBackupDownloaded = false;
let adv: AdvancedHandle | null = null;

function csprngShuffle<T>(arr: T[]): T[] {
  const out = arr.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(csprngFloat01() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

// Guard against accidental tab close before saving PQ recovery backup
window.addEventListener("beforeunload", (e) => {
  if (depositDialogActive && !depositBackupDownloaded) {
    e.preventDefault();
    e.returnValue = "";
  }
});

// Keep connectedWallet synchronized with Phantom/Solflare account switch & disconnect events (fixes P1!)
subscribeSolanaWallet((ws) => {
  if (ws.connected && ws.wallet && ws.account && ws.pubkey) {
    connectedWallet = {
      wallet: ws.wallet,
      account: ws.account,
      address: ws.pubkey,
      name: ws.providerName || ws.wallet.name || "Wallet",
      icon: ws.wallet.icon,
    };
  } else if (!ws.connected && connectedWallet) {
    connectedWallet = null;
  }
  if (document.querySelector("#cw")) {
    paintConnectBtn();
  }
});

// Modal dialog
const dlg = el("dialog", "dlg");
document.body.append(dlg);
function confirmCloseDepositDialog(): boolean {
  if (!depositDialogActive || depositBackupDownloaded) return true;
  return window.confirm(
    "You haven't downloaded your Post-Quantum Recovery Backup yet. Closing destroys your in-browser recovery keys. Close anyway?",
  );
}
dlg.addEventListener("cancel", (e) => {
  // Prevent Escape key from silently destroying PQ recovery keys (fixes WEB-P1-3!)
  if (depositDialogActive && !depositBackupDownloaded) {
    e.preventDefault();
    if (confirmCloseDepositDialog()) dlg.close();
  }
});
dlg.onclick = (e) => {
  // Never destroy active deposit recovery keys on an accidental backdrop click (fixes P1!)
  if (e.target === dlg && !depositDialogActive) dlg.close();
};
dlg.onclose = () => {
  depositDialogActive = false;
  depositBackupDownloaded = false;
  activePollGeneration++;
  if (activePollTimer !== null) {
    clearTimeout(activePollTimer);
    activePollTimer = null;
  }
};

function showDialog(title: string, ...body: (Node | string)[]) {
  const closeBtn = mkBtn(
    "sq up x",
    () => {
      if (confirmCloseDepositDialog()) dlg.close();
    },
    iconMask("plus"),
  );
  closeBtn.setAttribute("aria-label", "Close");
  const h = el("h2", "", title);
  h.id = "dt";
  dlg.setAttribute("aria-labelledby", "dt");
  dlg.replaceChildren(el("div", "dh", h, closeBtn), ...body);
  if (!dlg.open) dlg.showModal();
}

// Wallet UI
function paintConnectBtn() {
  const cw = $("#cw");
  cw.textContent = "";
  cw.classList.toggle("go", !connectedWallet);
  if (connectedWallet) {
    const img = el("img");
    img.alt = "";
    img.src =
      connectedWallet.icon && /^data:image\//.test(connectedWallet.icon)
        ? connectedWallet.icon
        : "/i/w/phantom.svg";
    cw.append(img, shortAddr(connectedWallet.address));
  } else {
    cw.append("Connect wallet");
  }
}

function openWalletDialog() {
  if (connectedWallet) {
    const copyBtn = mkBtn("up", async () => {
      await navigator.clipboard.writeText(connectedWallet!.address).catch(() => {});
      copyBtn.textContent = "Copied";
      setTimeout(() => (copyBtn.textContent = "Copy"), 1400);
    }, "Copy");
    showDialog(
      "Connected wallet",
      el(
        "div",
        "who2",
        el("div", "", el("b", "", shortAddr(connectedWallet.address)), el("span", "", connectedWallet.name)),
      ),
      el("div", "to down", el("span", "ad", connectedWallet.address), copyBtn),
      mkBtn("btn up wide", async () => {
        try {
          await disconnectSolanaWallet();
        } catch {}
        connectedWallet = null;
        paintConnectBtn();
        dlg.close();
      }, "Disconnect"),
    );
    return;
  }

  const wallets = scanAvailableWallets();
  const box = el("div", "ws");
  if (wallets.length === 0) {
    box.append(
      el(
        "div",
        "dlg-note",
        "No Solana browser wallet detected. Install Phantom or Solflare — or simply submit and fund the one-time deposit address from any wallet or exchange.",
      ),
    );
  } else {
    for (const w of wallets) {
      const img = el("img");
      img.alt = "";
      img.src = w.icon && /^data:image\//.test(w.icon) ? w.icon : "/i/w/phantom.svg";
      box.append(
        mkBtn(
          "wr up",
          async () => {
            showDialog(
              `Connect ${w.name}`,
              el("div", "mid3", `Approve the connection request in ${w.name}.`),
            );
            try {
              const res = await connectSolanaWallet(w);
              if (!res.account) throw new Error("No Solana account returned");
              connectedWallet = {
                wallet: w,
                account: res.account,
                address: res.account.address,
                name: w.name,
                icon: w.icon,
              };
              paintConnectBtn();
              dlg.close();
            } catch {
              openWalletDialog();
            }
          },
          img,
          el("b", "", w.name),
          el("span", "has", "Installed"),
        ),
      );
    }
  }
  showDialog(
    "Connect Solana wallet",
    box,
    el(
      "div",
      "safe",
      iconMask("lock-simple"),
      "Connecting only shares your public address. You can also fund any Neat send manually from an exchange.",
    ),
  );
}

$("#cw").onclick = () => openWalletDialog();

// Visual sections
const visuals = initVisualSections((solAmt) => {
  setMode("xmr");
  $<HTMLInputElement>("#amt").value = solAmt;
  scheduleQuote();
  scrollTo({ top: 0, behavior: "smooth" });
});

function getAmountSol(): number {
  const raw = $<HTMLInputElement>("#amt").value.trim();
  if (!raw) return 0;
  // Properly handle European comma decimals ("0,25" -> 0.25 instead of 25 SOL — fixes P1 100x bug!)
  let normalized = raw;
  if (normalized.includes(",") && !normalized.includes(".")) {
    const parts = normalized.split(",");
    if (parts.length === 2 && parts[1].length !== 3) {
      normalized = `${parts[0]}.${parts[1]}`;
    } else {
      normalized = normalized.replace(/,/g, "");
    }
  } else {
    normalized = normalized.replace(/,/g, "");
  }
  const n = Number(normalized);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function setErr(msg = "") {
  const errEl = $("#err");
  errEl.textContent = msg;
  errEl.hidden = !msg;
}

function formatDurationRange(minMins: number, maxMins: number): string {
  if (maxMins < 120) return `${minMins} to ${maxMins} minutes`;
  if (minMins >= 24 * 60) {
    const loD = (minMins / (24 * 60)).toFixed(1).replace(/\.0$/, "");
    const hiD = (maxMins / (24 * 60)).toFixed(1).replace(/\.0$/, "");
    return `${loD} to ${hiD} days`;
  }
  const loH = (minMins / 60).toFixed(1).replace(/\.0$/, "");
  const hiH = (maxMins / 60).toFixed(1).replace(/\.0$/, "");
  return `${loH} to ${hiH} hours`;
}

function updateTimingText() {
  const tookTxt = $("#took-txt");
  const supportsMulti = mode === "send" || mode === "railgun";
  const isMulti = supportsMulti && destAddresses.length > 1;
  $("#add-row").hidden = !supportsMulti;
  $("#multi-ctl").hidden = !isMulti;
  $("#when").hidden = mode !== "send" && mode !== "helius-unlink" && mode !== "railgun";

  // Reuse the exact 2-button #when toggle, adapting labels cleanly for 1 vs multi-wallet
  const whenBtns = $("#when").querySelectorAll<HTMLButtonElement>("button");
  if (whenBtns.length >= 2) {
    if (adv?.isActive()) {
      // Advanced: explicit two-line dwell policy labels
      const labels: [string, string][] = isMulti
        ? [["No gap", "~1–2h random spread"], ["Staggered", "30–40m random gap"]]
        : [["Normal", "30–90 min"], ["Longer · Better privacy", "8–24h dwell"]];
      labels.forEach(([main, sub], i) => whenBtns[i].replaceChildren(el("b", "", main), el("small", "", sub)));
    } else {
      whenBtns[0].textContent = isMulti ? "No gap" : "Normal";
      whenBtns[1].textContent = isMulti ? "Staggered · Better privacy" : "Longer · Better privacy";
    }
  }

  if (mode === "zec") {
    tookTxt.textContent = "Lands in your shielded u1 address in ~3 minutes";
    return;
  }
  if (mode === "xmr") {
    tookTxt.textContent = "Arrives in 35 to 45 minutes · P2P atomic swap";
    return;
  }
  if (mode === "xmr-send") {
    tookTxt.textContent = "Arrives in 60 to 120 minutes · Monero RingCT churn + P2P PTLC";
    return;
  }
  if (mode === "helius-shield") {
    tookTxt.textContent = "Direct atomic deposit in ~400ms · entry public, post-deposit Ring balance confidential";
    return;
  }
  if (mode === "helius-unlink") {
    tookTxt.textContent =
      paceMode === "longer"
        ? "Arrives in 8 to 24 hours · Zcash Ironwood unlink + jitter → Helius Privacy Ring (Recommended)"
        : "Arrives in 30 to 90 minutes · Zcash Ironwood unlink + jitter → Helius Privacy Ring";
    return;
  }
  if (mode === "railgun") {
    tookTxt.textContent =
      paceMode === "longer"
        ? "Arrives in 45 to 90 minutes · Arbitrum Railgun ZK deeper dwell"
        : "Arrives in 15 to 45 minutes · Arbitrum Railgun ZK (burned admin)";
    return;
  }
  if (isMulti) {
    const n = destAddresses.length;
    if (paceMode === "longer") {
      const minM = 30 + (n - 1) * 30;
      const maxM = 90 + (n - 1) * 40;
      tookTxt.textContent = `${n} wallets · 30–40m gap each · ${formatDurationRange(minM, maxM)}`;
    } else {
      tookTxt.textContent = `${n} wallets · spread randomly across ~1–2 hours`;
    }
    return;
  }
  if (paceMode === "longer") {
    tookTxt.textContent = "Arrives in 8 to 24 hours · deeper shielded dwell";
  } else {
    tookTxt.textContent = "Arrives in 30 to 90 minutes";
  }
}

function renderDestList() {
  const container = $("#dest-list");
  const isSend = mode === "send" || mode === "railgun";
  const maxWallets = mode === "railgun" ? 8 : MAX_MULTI_WALLETS;
  if (!isSend && destAddresses.length > 1) {
    destAddresses = [destAddresses[0] || ""];
    randomWeights = [randomWeights[0] ?? 1];
  } else if (destAddresses.length > maxWallets) {
    destAddresses = destAddresses.slice(0, maxWallets);
    randomWeights = randomWeights.slice(0, maxWallets);
  }
  const n = destAddresses.length;
  const shares = isSend && n > 1 ? computeWalletSolShares(getAmountSol(), n, splitMode, randomWeights) : [];

  const placeholder =
    mode === "zec"
      ? "Your shielded Zcash u1... address"
      : mode === "xmr"
        ? "Your Monero address (4... or 8...)"
        : mode === "helius-unlink" || mode === "helius-shield"
          ? "Helius-registered Solana wallet address"
          : n > 1
            ? "Receiver Solana address"
            : "Receiver's Solana address";

  const frag = document.createDocumentFragment();
  destAddresses.forEach((val, idx) => {
    const input = el("input");
    input.value = val;
    input.placeholder = n > 1 ? `Wallet #${idx + 1} Solana address` : placeholder;
    input.setAttribute("aria-label", input.placeholder);
    input.spellcheck = false;
    input.oninput = () => {
      destAddresses[idx] = input.value;
      setErr();
    };

    const pasteBtn = mkBtn("up", async () => {
      try {
        const text = (await navigator.clipboard.readText()).trim().slice(0, 300);
        input.value = text;
        destAddresses[idx] = text;
        setErr();
      } catch {
        input.focus();
      }
    }, "Paste");

    const toBox = el("div", "to down", input);
    if (n > 1 && shares[idx] !== undefined) {
      toBox.append(el("span", "dest-share", `${shares[idx].toFixed(2)} SOL`));
    }
    toBox.append(pasteBtn);

    if (n > 1) {
      const rmBtn = mkBtn("dest-rm up", () => {
        destAddresses.splice(idx, 1);
        randomWeights.splice(idx, 1);
        renderDestList();
        scheduleQuote();
      }, iconMask("plus"));
      rmBtn.setAttribute("aria-label", `Remove wallet ${idx + 1}`);
      frag.append(el("div", "dest-row", el("span", "dest-idx", `#${idx + 1}`), toBox, rmBtn));
    } else {
      frag.append(toBox);
    }
  });
  container.replaceChildren(frag);

  const addBtn = $<HTMLButtonElement>("#add-wallet");
  addBtn.disabled = n >= MAX_MULTI_WALLETS;
  $("#add-hint").textContent =
    n > 1
      ? `${n}/${MAX_MULTI_WALLETS} wallets`
      : `Split up to ${MAX_MULTI_WALLETS} wallets`;

  updateTimingText();
}

// Refresh live spot prices (Jupiter SOL->USDC, 1Click tokens SOL/ZEC/LTC, and BasicSwap live XMR->LTC orderbook!)
async function refreshSpotPrices() {
  await Promise.allSettled([
    (async () => {
      const r = await fetch(
        `https://lite-api.jup.ag/swap/v1/quote?inputMint=${WSOL_MINT}&outputMint=${USDC_SOL_MINT}&amount=1000000000&slippageBps=50`,
        { signal: AbortSignal.timeout(10_000) },
      );
      if (r.ok) {
        const j = (await r.json()) as { outAmount?: string };
        const px = Number(j.outAmount || "0") / 1e6;
        if (px > 1 && px < 10_000) solUsdPrice = px;
      }
    })(),
    (async () => {
      const r = await fetch("https://1click.chaindefuser.com/v0/tokens", {
        signal: AbortSignal.timeout(10_000),
      });
      if (r.ok) {
        const toks = (await r.json()) as Array<{ symbol?: string; price?: number }>;
        for (const t of toks) {
          const sym = (t.symbol || "").toUpperCase();
          const p = Number(t.price || 0);
          if (!Number.isFinite(p) || p <= 0) continue;
          if (sym === "ZEC" && p > 10 && p < 100_000) {
            zecUsdPrice = p;
          } else if (sym === "LTC" && p > 5 && p < 10_000) {
            ltcUsdPrice = p;
          } else if (sym === "SOL" && p > 1 && p < 10_000 && solUsdPrice === 60.0) {
            solUsdPrice = p;
          }
        }
      }
    })(),
  ]);
  try {
    const obRes = await fetch("/api/xmr-orderbook", { signal: AbortSignal.timeout(8_000) });
    if (obRes.ok) {
      const ob = (await obRes.json()) as { pairs?: Record<string, Array<{ rate?: number }>> };
      const bestRate = Number(ob.pairs?.["XMR->LTC"]?.[0]?.rate || 0);
      if (Number.isFinite(bestRate) && bestRate > 0.1 && bestRate < 1000 && ltcUsdPrice > 5) {
        xmrUsdPrice = bestRate * ltcUsdPrice;
        liveXmrPriceLoaded = true;
      }
    }
  } catch {}
  visuals.updateSpotPrices(solUsdPrice, xmrUsdPrice);
  scheduleQuote();
}

// Verify live Intel TDX enclaves on Oasis Sapphire 2-RPC quorum
async function verifyEnclaves() {
  const txt = $("#enclave-text");
  try {
    zecHealth = await fetchAndVerifyZecEnclaveHealth({
      relayUrl: DEFAULT_ZEC_ROFL_RELAY_URL,
      sapphireRpcUrl: DEFAULT_SAPPHIRE_RPC_URL,
      sapphireZecJobQueue: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
    });
    if (zecHealth.zingoReady && zecHealth.workerHealthy) {
      txt.textContent = "Intel TDX Attested · Zcash Ironwood v4.3 Live";
    } else {
      txt.textContent = "Intel TDX Enclave Syncing...";
    }
  } catch {
    txt.textContent = "Enclave check retrying on submit";
  }
  adv?.healthChanged();

  fetchAndVerifyXmrEnclaveHealth({
    relayUrl: DEFAULT_XMR_ROFL_RELAY_URL,
    sapphireRpcUrl: DEFAULT_SAPPHIRE_RPC_URL,
    sapphireXmrJobQueue: DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
  })
    .then((h) => {
      xmrHealth = h;
      adv?.healthChanged();
    })
    .catch(() => {});

  fetchAndVerifyRailgunHealth()
    .then((h) => {
      railgunHealth = h;
      adv?.healthChanged();
    })
    .catch(() => {});

  fetchHeliusPoolTvlSol()
    .then((tvl) => {
      heliusTvlSol = tvl;
      adv?.healthChanged();
    })
    .catch(() => {});
}

function setMode(m: Mode) {
  mode = m;
  const tabTarget = $(`#mode [data-m="${m === "xmr-send" ? "xmr" : m}"]`);
  if (tabTarget) pressGroup($("#mode"), tabTarget);
  for (const a of Array.from(document.querySelectorAll<HTMLElement>("nav [data-m]"))) {
    a.classList.toggle("at", a.dataset.m === (m === "xmr-send" ? "xmr" : m));
  }

  const h1Spans = document.querySelectorAll<HTMLElement>("h1 span");
  const heroSub = $("#hero-sub");
  const gl = $("#gl");
  const gcImg = $<HTMLImageElement>("#gc img");
  const gcTxt = $("#gc b");
  const goBtn = $("#go");

  if (m === "send") {
    h1Spans[0].textContent = "Send SOL without";
    h1Spans[1].textContent = "linking your wallet";
    heroSub.textContent =
      "Routes through Zcash's $4B+ shielded pool inside attested Intel TDX enclaves. Immutable 0.50% on-chain fee — half buys and permanently burns $Neat.";
    gl.textContent = "Receiver gets";
    gcImg.src = "/i/sol.png";
    gcTxt.textContent = "SOL";
    goBtn.textContent = "Send privately";
  } else if (m === "zec") {
    h1Spans[0].textContent = "Bridge SOL straight";
    h1Spans[1].textContent = "into shielded Zcash";
    heroSub.textContent =
      "Direct SOL into your shielded Zcash Ironwood address (u1...) in ~3 minutes. Immutable 0.50% fee — half buys and permanently burns $Neat.";
    gl.textContent = "You get (Shielded)";
    gcImg.src = "/i/zec.svg";
    gcTxt.textContent = "ZEC";
    goBtn.textContent = "Bridge to shielded ZEC";
  } else if (m === "xmr-send") {
    h1Spans[0].textContent = "Send SOL privately";
    h1Spans[1].textContent = "through Monero";
    heroSub.textContent =
      "Routes SOL through native Monero RingCT with on-chain subaddress churn & BasicSwap P2P atomic swaps inside Intel TDX. Immutable 0.50% on-chain fee — half buys & burns $Neat.";
    gl.textContent = "Receiver gets (Estimated)";
    gcImg.src = "/i/sol.png";
    gcTxt.textContent = "SOL";
    goBtn.textContent = "Send privately via Monero";
  } else if (m === "helius-unlink") {
    // Default Unlink + Shield to Longer (8–24h) dwell to defeat low-traffic timing correlation (P0-4).
    paceMode = "longer";
    const longerBtn = $("#when").querySelector<HTMLElement>('button[data-pace="longer"]');
    if (longerBtn) pressGroup($("#when"), longerBtn);
    h1Spans[0].textContent = "Unlink and shield into";
    h1Spans[1].textContent = "Helius Privacy Rings";
    heroSub.textContent =
      "Breaks the wallet link through Zcash's $4B+ shielded pool (1–3h+ multi-leg dwell & rounded SOL denominations), then deposits straight into Helius Privacy Rings. Note: Helius records your destination address on deposit (view_tag) and hides all future spends via ZK proofs — never register your destination wallet from your sender wallet.";
    gl.textContent = "Receiver gets (Shielded)";
    gcImg.src = "/i/sol.png";
    gcTxt.textContent = "SOL";
    goBtn.textContent = "Unlink & shield into Helius";
  } else if (m === "helius-shield") {
    h1Spans[0].textContent = "Shield SOL directly";
    h1Spans[1].textContent = "into Helius Privacy Rings";
    heroSub.textContent =
      "Single atomic Solana tx (~400ms): 0.50% SBF fee router + direct proofless deposit into Helius Privacy Rings (entry public; post-deposit balances & transfers confidential).";
    gl.textContent = "Shielded in Helius Ring";
    gcImg.src = "/i/sol.png";
    gcTxt.textContent = "SOL";
    goBtn.textContent = "Shield SOL in 1 tx (~400ms)";
  } else if (m === "railgun") {
    h1Spans[0].textContent = "Send SOL privately";
    h1Spans[1].textContent = "through Railgun ZK";
    heroSub.textContent =
      "Routes SOL through Arbitrum Railgun Groth16 shielded pool inside dual burned-admin Intel TDX enclaves (m369/m370).";
    gl.textContent = "Receiver gets (Estimated)";
    gcImg.src = "/i/sol.png";
    gcTxt.textContent = "SOL";
    goBtn.textContent = "Send privately via Railgun";
  } else {
    h1Spans[0].textContent = "Swap SOL into";
    h1Spans[1].textContent = "native Monero";
    heroSub.textContent =
      "Non-custodial BasicSwap P2P atomic swaps inside attested Intel TDX enclaves — immutable 0.50% on-chain fee, zero logs, ~35–45 minutes.";
    gl.textContent = "You get (Estimated)";
    gcImg.src = "/i/xmr.png";
    gcTxt.textContent = "XMR";
    goBtn.textContent = "Swap to Monero";
  }

  destAddresses = [""];
  randomWeights = [0.65 + csprngFloat01() * 0.7];
  setErr();
  renderDestList();
  scheduleQuote();
  adv?.modeChanged();
}

function scheduleQuote() {
  if (quoteTimer !== null) clearTimeout(quoteTimer);
  const amt = getAmountSol();
  const usdVal = amt * solUsdPrice;
  $("#usd").textContent = fmtUsd(usdVal);
  $("#rate").textContent = `1 SOL ≈ ${fmtUsd(solUsdPrice)}`;

  // Update per-wallet share labels live without recreating inputs
  if ((mode === "send" || mode === "railgun") && destAddresses.length > 1) {
    const shares = computeWalletSolShares(amt, destAddresses.length, splitMode, randomWeights);
    const badges = document.querySelectorAll<HTMLElement>(".dest-share");
    badges.forEach((b, i) => {
      if (shares[i] !== undefined) b.textContent = `${shares[i].toFixed(2)} SOL`;
    });
  }

  const nWallets = mode === "send" || mode === "railgun" ? destAddresses.length : 1;
  const minSol =
    mode === "xmr" || mode === "xmr-send"
      ? MIN_SOL_XMR
      : mode === "helius-shield"
        ? 0.01
        : mode === "railgun"
          ? Number((0.25 * nWallets).toFixed(2))
          : Number((MIN_SOL_PER_ZEC_WALLET * nWallets).toFixed(2));
  const tooLow = amt < minSol;
  $("#go").setAttribute("aria-disabled", String(tooLow));
  if (tooLow) {
    $("#get").textContent = "0.0000";
    $("#net").textContent =
      nWallets > 1
        ? `Minimum for ${nWallets} wallets is ${minSol} SOL (${MIN_SOL_PER_ZEC_WALLET} SOL each)`
        : `Minimum send is ${minSol} SOL`;
    $("#fee").textContent = mode === "xmr" || mode === "xmr-send" ? "0.50% SBF fee + P2P spread" : "0.50% immutable fee";
    return;
  }

  $("#net").textContent = "Quoting live liquidity...";
  quoteTimer = window.setTimeout(() => void runLiveQuote(amt, nWallets), 220);
}

async function runLiveQuote(amtSol: number, nWallets: number) {
  const mySeq = ++quoteSeq;
  if (mode === "xmr" || mode === "xmr-send") {
    const grossUsd = amtSol * solUsdPrice;
    const estCostPct = mode === "xmr-send" ? 0.038 : 0.017;
    const estFeeUsd = grossUsd * estCostPct;
    const netUsd = Math.max(0, grossUsd - estFeeUsd);
    if (mySeq !== quoteSeq) return;
    if (mode === "xmr-send") {
      const estSol = amtSol * (1 - estCostPct);
      $("#get").textContent = estSol.toFixed(4);
      $("#net").textContent = `~${fmtUsd(netUsd)} via Monero RingCT churn`;
      $("#fee").textContent = `0.50% SBF fee + P2P (~${fmtUsd(estFeeUsd)})`;
      $("#rate").textContent = `1 SOL ≈ ${fmtUsd(solUsdPrice)}`;
    } else {
      const estXmr = netUsd / xmrUsdPrice;
      $("#get").textContent = estXmr.toFixed(4);
      $("#net").textContent = `~${fmtUsd(netUsd)} after P2P spread`;
      $("#fee").textContent = `0.50% SBF fee + P2P (~${fmtUsd(estFeeUsd)})`;
      $("#rate").textContent = `1 SOL ≈ ${(solUsdPrice / xmrUsdPrice).toFixed(4)} XMR`;
    }
    return;
  }

  if (mode === "helius-shield") {
    const netSol = amtSol * 0.995;
    const feeUsd = amtSol * 0.005 * solUsdPrice;
    $("#get").textContent = netSol.toFixed(4);
    $("#net").textContent = `~${fmtUsd(netSol * solUsdPrice)} direct into Helius Privacy Ring (~400ms)`;
    $("#fee").textContent = `0.50% immutable SBF fee (~${fmtUsd(feeUsd)})`;
    $("#rate").textContent = `1 SOL ≈ ${fmtUsd(solUsdPrice)}`;
    return;
  }

  if (mode === "railgun") {
    try {
      const rq = await quoteRailgunPrivateSend(amtSol, nWallets);
      if (mySeq !== quoteSeq) return;
      $("#get").textContent = rq.estimatedSolOut.toFixed(4);
      $("#net").textContent = `~${fmtUsd(rq.estimatedSolOut * solUsdPrice)} via ${rq.chainLabel} Railgun ZK`;
      $("#fee").textContent = `${rq.allInFeePct}% all-in (0.30% protocol + bridge)`;
      $("#rate").textContent = `1 SOL ≈ ${fmtUsd(solUsdPrice)}`;
    } catch {
      if (mySeq !== quoteSeq) return;
      const fallback = amtSol * 0.99;
      $("#get").textContent = fallback.toFixed(4);
      $("#net").textContent = "Estimated · Arbitrum Railgun ZK";
      $("#fee").textContent = "0.30% protocol + bridge";
    }
    return;
  }

  try {
    const perWalletSol = amtSol / Math.max(1, nWallets);
    const q = await fetchLiveZecHybridQuote({
      mode: mode === "zec" ? "sol_to_zec" : "sol_zec_sol",
      amountSol: perWalletSol,
    });
    if (mySeq !== quoteSeq) return;
    const totalOut = q.estimatedOutput * nWallets;
    $("#get").textContent = totalOut.toFixed(4);
    const feePct = (q.estimatedCostBps / 100).toFixed(2);
    if (q.shieldedZats > 0) {
      zecUsdPrice = (perWalletSol * solUsdPrice * 0.995) / (q.shieldedZats / 1e8);
    }
    if (mode === "zec") {
      $("#net").textContent = `~${fmtUsd(totalOut * zecUsdPrice)} shielded ZEC`;
      $("#fee").textContent = `${feePct}% all-in (incl. 0.50% SBF fee)`;
      $("#rate").textContent = `1 ZEC ≈ ${fmtUsd(zecUsdPrice)}`;
    } else {
      $("#net").textContent =
        mode === "helius-unlink"
          ? `~${fmtUsd(totalOut * solUsdPrice)} net · unlinked → Helius Privacy Ring`
          : nWallets > 1
            ? `~${fmtUsd(totalOut * solUsdPrice)} across ${nWallets} wallets · auto-legs`
            : `~${fmtUsd(totalOut * solUsdPrice)} net · auto-randomized legs`;
      $("#fee").textContent = `${feePct}% all-in (incl. 0.50% SBF fee)`;
      $("#rate").textContent = `1 SOL ≈ ${fmtUsd(solUsdPrice)}`;
      visuals.updateTotalSol(totalOut);
    }
  } catch {
    if (mySeq !== quoteSeq) return;
    const fallbackOut = mode === "zec" ? (amtSol * solUsdPrice * 0.993) / zecUsdPrice : amtSol * 0.991;
    $("#get").textContent = fallbackOut.toFixed(4);
    $("#net").textContent = "Estimated (live quote retrying)";
    $("#fee").textContent = "0.50% SBF fee + bridge";
  }
}

async function fetchSolBalance(addr: string): Promise<number> {
  const r = await fetch(SOL_RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "getBalance", params: [addr] }),
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
  });
  if (!r.ok) throw new Error(`Solana RPC HTTP ${r.status}`);
  const j = (await r.json()) as { result?: { value?: number }; error?: unknown };
  if (j.error || typeof j.result?.value !== "number") throw new Error("Solana balance RPC error");
  return j.result.value;
}

async function fetchSolAddressHasAnyTx(addr: string): Promise<boolean> {
  const r = await fetch(SOL_RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "getSignaturesForAddress",
      params: [addr, { limit: 1, commitment: "confirmed" }],
    }),
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
  });
  if (!r.ok) throw new Error(`Solana RPC HTTP ${r.status}`);
  const j = (await r.json()) as { result?: unknown[]; error?: unknown };
  if (j.error || !Array.isArray(j.result)) throw new Error("Solana tx history RPC error");
  return j.result.length > 0;
}

async function fetchSapphireJobStatus(
  queueAddr: string,
  jobIdHex: string,
): Promise<{ status: number; leaseEpoch: number; walEpoch: number }> {
  const cleanId = jobIdHex.replace(/^0x/i, "").padStart(64, "0");
  const r = await fetch(DEFAULT_SAPPHIRE_RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_call",
      params: [{ to: queueAddr, data: `0x2081f4c8${cleanId}` }, "latest"],
    }),
    cache: "no-store",
    credentials: "omit",
    signal: AbortSignal.timeout(10_000),
  });
  if (!r.ok) throw new Error(`Sapphire RPC HTTP ${r.status}`);
  const j = (await r.json()) as { result?: string; error?: unknown };
  if (j.error) throw new Error("Sapphire job status RPC error");
  const hex = (j.result || "").replace(/^0x/i, "");
  // Support both 2-word NeatJobQueue (Railgun) and 7-word NeatXmrJobQueue (ZEC/XMR) ABI returns (fixes P2!)
  if (hex.length < 64 * 2) return { status: 0, leaseEpoch: 0, walEpoch: 0 };
  const status = Number(BigInt(`0x${hex.slice(0, 64)}`));
  const leaseEpoch = hex.length >= 64 * 3 ? Number(BigInt(`0x${hex.slice(64 * 2, 64 * 3)}`)) : 0;
  const walEpoch = hex.length >= 64 * 6 ? Number(BigInt(`0x${hex.slice(64 * 5, 64 * 6)}`)) : 0;
  return { status, leaseEpoch, walEpoch };
}

interface DepositTarget {
  amountSol: number;
  depositAddr: string;
  destAddr: string;
  jobId: string;
  delayMins: number;
  recovery: ZecRecoveryKeyExport | XmrRecoveryKeyExport | Record<string, unknown>;
}

function openDepositDialog(params: {
  targets: DepositTarget[];
  totalSol: number;
  queueAddr: string;
  railLabel: string;
}) {
  const isMulti = params.targets.length > 1;
  const first = params.targets[0];
  depositDialogActive = true;
  depositBackupDownloaded = false;

  const statusText = el("b", "", isMulti ? `Waiting for ${params.targets.length} deposits...` : "Waiting for your SOL deposit...");
  const statusDetail = el(
    "span",
    "",
    isMulti
      ? `Pay all ${params.targets.length} attested addresses in 1 click below, or fund each address manually.`
      : `Send exact ${first.amountSol} SOL to the attested one-time address above.`,
  );
  const statusBox = el("div", "status-box down", statusText, statusDetail);

  const actions = el("div", "dlg-actions");

  // Place PQ recovery backup export FIRST so users save recovery keys before funding (fixes WEB-P1-3!)
  const backupBtn = mkBtn(
    "btn up wide",
    () => {
      const payload = isMulti
        ? { version: 1, bundleCount: params.targets.length, createdAtIso: new Date().toISOString(), jobs: params.targets.map((t) => t.recovery) }
        : first.recovery;
      downloadJson(`neat-pq-recovery-${first.jobId.slice(2, 10)}.json`, payload);
      depositBackupDownloaded = true;
      backupBtn.textContent = "Recovery backup downloaded";
    },
    isMulti
      ? `1. Download Bundled PQ Recovery Backup (${params.targets.length} jobs)`
      : "1. Download Post-Quantum Recovery Backup (.json)",
  );
  actions.append(backupBtn);

  if (connectedWallet) {
    const txChunks = Math.ceil(params.targets.length / MAX_TRANSFERS_PER_SOL_TX);
    const paidTargetIndices = new Set<number>();
    const sentSigs: string[] = [];
    const computePayLabel = () => {
      const rem = params.targets.length - paidTargetIndices.size;
      if (rem <= 0) return `Sent all ${sentSigs.length} tx(s)`;
      if (paidTargetIndices.size > 0) return `Retry remaining ${rem}/${params.targets.length} wallets`;
      return isMulti
        ? txChunks > 1
          ? `2. Pay all ${params.targets.length} wallets (${params.totalSol.toFixed(4)} SOL in ${txChunks} txs)`
          : `2. Pay all ${params.targets.length} wallets (${params.totalSol.toFixed(4)} SOL) in 1 tx`
        : `2. Pay ${first.amountSol} SOL with ${connectedWallet!.name}`;
    };
    const payBtn = mkBtn(
      "btn up go wide",
      async () => {
        const activeWallet = connectedWallet;
        if (!activeWallet) {
          statusDetail.textContent = "Wallet disconnected — reconnect your Solana wallet first.";
          return;
        }
        payBtn.disabled = true;
        try {
          // Fail-closed pre-flight check across BOTH Solana & Sapphire so retrying after an enclave
          // sweep can NEVER double-spend SOL into an already-used one-time ingress address (fixes WEB-P0-1!)
          payBtn.textContent = "Verifying unpaid addresses on-chain...";
          const unpaid: { idx: number; toBase58: string; lamports: bigint }[] = [];
          for (let i = 0; i < params.targets.length; i++) {
            if (paidTargetIndices.has(i)) continue;
            const lamports = BigInt(Math.round(params.targets[i].amountSol * 1e9));
            const [curBal, hasAnyTx, sap] = await Promise.all([
              fetchSolBalance(params.targets[i].depositAddr),
              fetchSolAddressHasAnyTx(params.targets[i].depositAddr),
              fetchSapphireJobStatus(params.queueAddr, params.targets[i].jobId),
            ]);
            if (
              BigInt(curBal) >= (lamports * 95n) / 100n ||
              hasAnyTx ||
              sap.leaseEpoch > 0 ||
              sap.walEpoch > 0 ||
              sap.status >= 2
            ) {
              paidTargetIndices.add(i);
              continue;
            }
            unpaid.push({ idx: i, toBase58: params.targets[i].depositAddr, lamports });
          }
          if (unpaid.length === 0) {
            payBtn.textContent = "All wallets already funded";
            statusDetail.textContent = "Every deposit address already has on-chain activity — refusing duplicate send.";
            return;
          }
          // Fisher-Yates shuffle funding transfer order so Solana tx order never leaks delay/share order (WEB-P1-1!)
          const shuffledUnpaid = csprngShuffle(unpaid);
          const remainingChunks = Math.ceil(shuffledUnpaid.length / MAX_TRANSFERS_PER_SOL_TX);
          const neededLamports =
            shuffledUnpaid.reduce((acc, t) => acc + t.lamports, 0n) +
            BigInt(remainingChunks) * 15_000n +
            890_880n;
          payBtn.textContent = "Checking wallet SOL balance...";
          const payerBal = await fetchSolanaBalanceLamports(activeWallet.address);
          if (payerBal < neededLamports) {
            throw new Error(
              `Insufficient SOL balance (${(Number(payerBal) / 1e9).toFixed(4)} SOL) — need at least ${(Number(neededLamports) / 1e9).toFixed(4)} SOL including Solana fees & rent floor.`,
            );
          }

          for (let start = 0; start < shuffledUnpaid.length; start += MAX_TRANSFERS_PER_SOL_TX) {
            const chunk = shuffledUnpaid.slice(start, start + MAX_TRANSFERS_PER_SOL_TX);
            const cIdx = Math.floor(start / MAX_TRANSFERS_PER_SOL_TX) + 1;
            payBtn.textContent =
              remainingChunks > 1
                ? `Approve tx ${cIdx}/${remainingChunks} in ${activeWallet.name}...`
                : `Approve in ${activeWallet.name}...`;
            const blockhash = await latestBlockhash(SOL_RPC_URL);
            const unsigned = buildUnsignedMultiSolTransferTx(
              activeWallet.address,
              chunk.map((c) => ({ toBase58: c.toBase58, lamports: c.lamports })),
              blockhash,
            );
            const sigBytes = await signAndSend(
              activeWallet.wallet,
              activeWallet.account,
              unsigned,
              "solana:mainnet",
              SOL_RPC_URL,
            );
            const sig = signatureBytesToBase58(sigBytes);
            sentSigs.push(sig);
            for (const c of chunk) paidTargetIndices.add(c.idx);
          }
          payBtn.textContent = sentSigs.length > 1 ? `Sent all ${sentSigs.length} txs` : `Sent (${sentSigs[0].slice(0, 8)}...)`;
          statusText.textContent = "Deposit transaction(s) broadcast — awaiting confirmation...";
          statusDetail.textContent = `Latest Solana tx: ${sentSigs[sentSigs.length - 1]}`;
        } catch (err) {
          payBtn.disabled = false;
          payBtn.textContent = computePayLabel();
          statusDetail.textContent = (err as Error).message || "Wallet signature canceled.";
        }
      },
      computePayLabel(),
    );
    actions.append(payBtn);
  }

  const line = (k: string, v: string) => el("div", "", el("span", "", k), el("b", "", v));

  if (!isMulti) {
    const qrImg = el("img");
    qrImg.alt = "Solana deposit QR";
    qrImg.src = makeQrDataUrl(`solana:${first.depositAddr}?amount=${first.amountSol}`);
    const copyAddrBtn = mkBtn("up", async () => {
      await navigator.clipboard.writeText(first.depositAddr).catch(() => {});
      copyAddrBtn.textContent = "Copied";
      setTimeout(() => (copyAddrBtn.textContent = "Copy"), 1400);
    }, "Copy");

    showDialog(
      "Fund your attested deposit address",
      el("div", "qr-wrap", qrImg),
      el("div", "to down", el("span", "ad", first.depositAddr), copyAddrBtn),
      el(
        "div",
        "sum down",
        line("Send exactly", `${first.amountSol} SOL`),
        line("Rail", params.railLabel),
        line("Destination", shortAddr(first.destAddr)),
        line("Job ID", shortAddr(first.jobId)),
      ),
      statusBox,
      actions,
      el(
        "div",
        "dlg-note",
        "Ed25519 enclave attestation verified. Fund within 60 minutes from a self-custody wallet (avoid slow exchange withdrawals — expired/aborted refunds return to the sender). Save your recovery backup before closing.",
      ),
    );
  } else {
    const listWrap = el("div", "multi-deps");
    params.targets.forEach((t, i) => {
      const cBtn = mkBtn("up", async () => {
        await navigator.clipboard.writeText(t.depositAddr).catch(() => {});
        cBtn.textContent = "Copied";
        setTimeout(() => (cBtn.textContent = "Copy"), 1400);
      }, "Copy");
      const pace = t.delayMins <= 0 ? "Window 1 (30–90m)" : `+${t.delayMins}m staggered`;
      listWrap.append(
        el(
          "div",
          "multi-dep-item down",
          el("div", "multi-dep-head", el("span", "", `Wallet #${i + 1} (${shortAddr(t.destAddr)}) · ${pace}`), el("b", "", `${t.amountSol} SOL`)),
          el("div", "to down", el("span", "ad", t.depositAddr), cBtn),
        ),
      );
    });
    showDialog(
      `Fund ${params.targets.length} attested deposit addresses`,
      listWrap,
      el(
        "div",
        "sum down",
        line("Total send", `${params.totalSol.toFixed(4)} SOL`),
        line(
          "Wallets",
          `${params.targets.length} (${paceMode === "longer" ? "30–40m random gap" : "spread across ~1–2h"})`,
        ),
        line("Rail", params.railLabel),
      ),
      statusBox,
      actions,
      el(
        "div",
        "dlg-note",
        "All Ed25519 enclave attestations verified. Fund within 60 minutes (1-click funding batches transfers from your wallet; for maximum unlinkability, fund separately). Download your bundled recovery backup before closing.",
      ),
    );
  }

  // Guarded chained setTimeout poller (prevents overlapping RPC storms on N=100 & handles STATUS_ABORTED_TO_ORIGIN!)
  const myPollGen = ++activePollGeneration;
  const knownStates = new Map<string, { funded: boolean; wal: boolean; done: boolean; aborted: boolean }>();
  const pollOnce = async () => {
    if (myPollGen !== activePollGeneration || !depositDialogActive) return;
    try {
      const unresolved = params.targets.filter((t) => {
        const s = knownStates.get(t.jobId);
        return !s || (!s.done && !s.aborted);
      });
      const sample = unresolved.length > 12 ? csprngShuffle(unresolved).slice(0, 12) : csprngShuffle(unresolved);
      for (const t of sample) {
        if (myPollGen !== activePollGeneration || !depositDialogActive) return;
        try {
          const [inBal, sap] = await Promise.all([
            fetchSolBalance(t.depositAddr),
            fetchSapphireJobStatus(params.queueAddr, t.jobId),
          ]);
          const aborted = sap.status === 3;
          const done = sap.status === 2;
          const wal = sap.walEpoch > 0 || done;
          const funded = inBal >= Math.round(t.amountSol * 1e9 * 0.95) || sap.leaseEpoch > 0 || wal || aborted;
          knownStates.set(t.jobId, { funded, wal, done, aborted });
        } catch {}
      }
      let fundedCount = 0;
      let walCount = 0;
      let doneCount = 0;
      let abortedCount = 0;
      for (const t of params.targets) {
        const s = knownStates.get(t.jobId);
        if (!s) continue;
        if (s.funded) fundedCount++;
        if (s.wal) walCount++;
        if (s.done) doneCount++;
        if (s.aborted) abortedCount++;
      }
      if (doneCount + abortedCount === params.targets.length) {
        if (abortedCount > 0) {
          statusText.textContent = isMulti
            ? `Settled: ${doneCount} completed, ${abortedCount} refunded to sender (${params.railLabel})`
            : `Transfer refunded to sender wallet (${params.railLabel})`;
          statusDetail.textContent =
            "A quote expired or tripped slippage/compliance checks and was refunded to the originating Solana address.";
        } else {
          statusText.textContent = "All transfers completed & finalized on Oasis Sapphire";
          statusDetail.textContent = `Settled cleanly via ${params.railLabel}.`;
        }
        return;
      } else if (walCount > 0) {
        statusText.textContent = isMulti
          ? `Shielded in ${params.railLabel} (${walCount}/${params.targets.length} WAL verified, ${doneCount} completed)`
          : `Shielded via ${params.railLabel} · Recovery WAL verified`;
        statusDetail.textContent = "Dwelling inside the shielded pool before unlinked exit settlement.";
      } else if (fundedCount > 0) {
        statusText.textContent = isMulti
          ? `Deposits confirmed (${fundedCount}/${params.targets.length}) — enclave checkpointing...`
          : "SOL deposit confirmed — enclave claiming & checkpointing...";
        statusDetail.textContent = "Writing post-quantum WAL backup to Oasis Sapphire before routing.";
      }
    } catch {}
    if (myPollGen === activePollGeneration && depositDialogActive) {
      const jitterMs = 14_000 + Math.floor(csprngFloat01() * 5_000);
      activePollTimer = window.setTimeout(() => void pollOnce(), jitterMs);
    }
  };
  activePollTimer = window.setTimeout(() => void pollOnce(), 12_000);
}

// Form submission — REAL live cryptographic sealing, PoW, & Ed25519 attestation check!
async function handleSubmit() {
  const goBtn = $<HTMLButtonElement>("#go");
  if (goBtn.getAttribute("aria-disabled") === "true") {
    $("#amt").focus();
    return;
  }
  const amtSol = getAmountSol();
  const cleanDests = destAddresses.map((s) => s.trim());

  if (mode === "send" || mode === "xmr-send" || mode === "railgun" || mode === "helius-unlink" || mode === "helius-shield") {
    for (let i = 0; i < cleanDests.length; i++) {
      if (!isSolAddr(cleanDests[i])) {
        setErr(
          cleanDests[i]
            ? `Wallet #${i + 1} is not a valid Solana address.`
            : cleanDests.length > 1
              ? `Enter a valid Solana address for Wallet #${i + 1}.`
              : "Enter a destination Solana address.",
        );
        return;
      }
    }
  } else if (mode === "zec") {
    if (!validateShieldedIronwoodU1Format(cleanDests[0])) {
      setErr(cleanDests[0] ? "Enter a lowercase shielded Zcash Ironwood u1... address." : "Enter your shielded Zcash u1... address.");
      return;
    }
  } else {
    if (!isXmrAddr(cleanDests[0])) {
      setErr(cleanDests[0] ? "Invalid Monero address (must start with 4 or 8)." : "Enter your Monero wallet address.");
      return;
    }
  }

  setErr();
  const origLabel = goBtn.textContent || "Send privately";
  goBtn.disabled = true;

  try {
    if (mode === "xmr" || mode === "xmr-send") {
      goBtn.textContent = "Sealing PQ envelope & solving PoW...";
      if (!xmrHealth) {
        xmrHealth = await fetchAndVerifyXmrEnclaveHealth({
          relayUrl: DEFAULT_XMR_ROFL_RELAY_URL,
          sapphireRpcUrl: DEFAULT_SAPPHIRE_RPC_URL,
          sapphireXmrJobQueue: DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
        });
        adv?.healthChanged();
      }
      const isModeB = mode === "xmr-send";
      if (!liveXmrPriceLoaded) {
        goBtn.textContent = "Fetching live XMR orderbook price...";
        await refreshSpotPrices();
      }
      if (!liveXmrPriceLoaded || xmrUsdPrice <= 10 || solUsdPrice <= 1) {
        setErr("Could not fetch live Monero orderbook pricing — refusing to submit without slippage protection. Please retry.");
        return;
      }
      const nowUnix = Math.floor(Date.now() / 1000);
      // Bind real live-orderbook slippage floor for BOTH Mode A (~92%) and Mode B (~88%) (fixes WEB-P0-2!)
      const estNetUsd = amtSol * solUsdPrice * 0.985;
      const slipFactor = isModeB ? 0.88 : 0.92;
      const minXmrOutPiconero = BigInt(Math.max(1, Math.floor((estNetUsd / xmrUsdPrice) * slipFactor * 1e12)));
      const sub = await submitSealedXmrSwapJob({
        health: xmrHealth,
        mode: isModeB ? "sol_xmr_sol" : "sol_to_xmr",
        preferredBridgeCoin: "LTC",
        destXmrAddress: isModeB ? undefined : cleanDests[0],
        destSolanaWallet: isModeB ? cleanDests[0] : undefined,
        minXmrOutPiconero,
        quoteExpiresUnix: nowUnix + 3600,
      });
      openDepositDialog({
        targets: [
          {
            amountSol: amtSol,
            depositAddr: sub.jobSolIngressAddr,
            destAddr: cleanDests[0],
            jobId: sub.jobId,
            delayMins: 0,
            recovery: sub.recovery,
          },
        ],
        totalSol: amtSol,
        queueAddr: DEFAULT_SAPPHIRE_XMR_JOB_QUEUE,
        railLabel: isModeB ? "Monero Mode B Private Send (SOL → XMR → SOL, TDX)" : "Monero BasicSwap P2P (TDX)",
      });
    } else if (mode === "helius-shield") {
      const snapWallet = connectedWallet;
      if (!snapWallet) {
        goBtn.disabled = false;
        goBtn.textContent = origLabel;
        openWalletDialog();
        setErr("Connect your Solana wallet to sign the atomic 1-tx Helius Privacy Ring shield.");
        return;
      }
      const grossLamports = BigInt(Math.round(amtSol * 1e9));
      goBtn.textContent = "Checking wallet balance & 2-RPC Helius registry...";
      const [payerBal, reg] = await Promise.all([
        fetchSolanaBalanceLamports(snapWallet.address),
        lookupHeliusUserRecord(cleanDests[0]),
      ]);
      if (!connectedWallet || connectedWallet.address !== snapWallet.address) {
        setErr("Connected wallet changed during preflight — please review and submit again.");
        return;
      }
      if (payerBal < grossLamports + HELIUS_PAYER_FEE_RENT_BUFFER_LAMPORTS) {
        setErr(
          `Insufficient SOL balance — leave at least 0.001 SOL above ${amtSol} SOL for Solana network fees & rent-exempt floor.`,
        );
        return;
      }
      if (!reg.registered) {
        setErr(
          "This Solana address has not registered a Helius Privacy Ring yet — register once at privacy.helius.dev, or use Zcash Private Send → standard SOL.",
        );
        return;
      }
      goBtn.textContent = "Building atomic SBF + Helius shield tx...";
      const bh = await fetchSolanaLatestBlockhash();
      const { tx, split } = buildAtomicNeatHeliusShieldTx({
        payer: new PublicKey(snapWallet.address),
        recipientPubkey: new PublicKey(cleanDests[0]),
        ownerHash: reg.record.ownerHash,
        grossLamports,
        recentBlockhash: bh,
      });
      goBtn.textContent = "Approve in wallet...";
      const rawBytes = tx.serialize({ requireAllSignatures: false, verifySignatures: false });
      const sigBytes = await signAndSend(
        snapWallet.wallet,
        snapWallet.account,
        new Uint8Array(rawBytes),
        "solana:mainnet",
        SOL_RPC_URL,
      );
      const sig = signatureBytesToBase58(sigBytes);

      const shieldedSol = (Number(split.netShieldLamports) / 1e9).toFixed(4);
      const feeSol = (Number(split.totalFeeLamports) / 1e9).toFixed(4);
      const statusTitle = el("b", "", "Broadcast — awaiting Solana confirmation...");
      const statusSub = el("small", "", `Tx ${shortAddr(sig)} · Registry PDA ${shortAddr(reg.record.pda)}`);
      const link = el("a", "btn up go big", "View transaction on Solscan");
      link.href = `https://solscan.io/tx/${sig}`;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      showDialog(
        "Helius Privacy Ring Deposit",
        el(
          "p",
          "dlg-sub",
          `${shieldedSol} SOL depositing into ${shortAddr(cleanDests[0])}'s Helius balance (${feeSol} SOL 0.50% SBF fee — half burns $Neat).`,
        ),
        el("div", "dlg-status down", statusTitle, statusSub),
        link,
      );
      void awaitSolanaTxConfirmed(sig).then((outcome) => {
        if (outcome === "confirmed") {
          statusTitle.textContent = "Confirmed on Solana mainnet";
        } else if (outcome === "failed") {
          statusTitle.textContent = "Transaction failed on-chain — check Solscan";
        } else {
          statusTitle.textContent = "Confirmation timed out — check Solscan for status";
        }
      });
    } else if (mode === "railgun") {
      if (!railgunHealth) {
        goBtn.textContent = "Verifying burned-admin Railgun enclave...";
        railgunHealth = await fetchAndVerifyRailgunHealth();
        adv?.healthChanged();
      }
      const sub = await submitRailgunPrivateSend({
        amountSol: amtSol,
        recipients: cleanDests,
        splitMode: splitMode === "equal" ? "equal" : "randomized",
        longerDwell: paceMode === "longer",
        enclave: railgunHealth,
        onStage: (msg) => {
          goBtn.textContent = msg;
        },
      });
      openDepositDialog({
        targets: [
          {
            amountSol: amtSol,
            depositAddr: sub.depositAddr,
            destAddr: cleanDests.length > 1 ? `${cleanDests[0]} (+${cleanDests.length - 1} wallets)` : cleanDests[0],
            jobId: sub.jobId,
            delayMins: 0,
            recovery: sub.recovery,
          },
        ],
        totalSol: amtSol,
        queueAddr: DEFAULT_SAPPHIRE_JOB_QUEUE,
        railLabel: "Railgun Arbitrum ZK (Burned Admin TDX)",
      });
    } else {
      if (!zecHealth) {
        goBtn.textContent = "Verifying Oasis Sapphire enclave...";
        zecHealth = await fetchAndVerifyZecEnclaveHealth({
          relayUrl: DEFAULT_ZEC_ROFL_RELAY_URL,
          sapphireRpcUrl: DEFAULT_SAPPHIRE_RPC_URL,
          sapphireZecJobQueue: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
        });
        adv?.healthChanged();
      }
      if (mode === "helius-unlink" && (!zecHealth.heliusRingExitEnabled || !zecHealth.heliusRingTdxQuorum)) {
        setErr("Enclave Helius Privacy Ring exit (v4.4.2+ TDX quorum) is updating — please retry in a moment.");
        return;
      }

      const n = mode === "send" ? cleanDests.length : 1;
      const shares = computeWalletSolShares(amtSol, n, splitMode, randomWeights);
      // Quote at per-wallet average share size so fixed 25,000 zat 1Click bridge fee is priced accurately
      // and NEVER rely on hardcoded stale zecUsdPrice (fixes WEB-P0-2!).
      goBtn.textContent = "Fetching live Zcash Ironwood quote...";
      const avgShareSol = amtSol / Math.max(1, n);
      const liveZecRefQuote = await fetchLiveZecHybridQuote({
        amountSol: avgShareSol,
        mode: mode === "zec" ? "sol_to_zec" : "sol_zec_sol",
      });
      if (liveZecRefQuote.shieldedZats > 0) {
        zecUsdPrice = (avgShareSol * solUsdPrice * 0.995) / (liveZecRefQuote.shieldedZats / 1e8);
      }
      const quoteExpiresUnix = Math.floor(Date.now() / 1000) + 3600;
      const [gapLo, gapHi] = MULTI_GAP_SECS;
      let cumulativeDelaySecs = 0;

      // Build submission plan then CSPRNG-shuffle order so Sapphire submitJob order never leaks
      // monotonic delay or share ordering (fixes WEB-P1-1!).
      const planItems = Array.from({ length: n }, (_, i) => {
        let delaySecs = 0;
        if (mode === "send" || mode === "helius-unlink") {
          if (n > 1) {
            if (paceMode === "longer") {
              if (i > 0) {
                cumulativeDelaySecs += gapLo + Math.floor(csprngFloat01() * (gapHi - gapLo + 1));
              }
              delaySecs = cumulativeDelaySecs;
            } else {
              delaySecs = Math.floor(csprngFloat01() * 1800);
            }
          } else {
            delaySecs = paceMode === "longer" ? 28_800 + Math.floor(csprngFloat01() * 54_000) : 0;
          }
        }
        return { dest: cleanDests[i], shareSol: shares[i], delaySecs };
      });
      const shuffledPlan = n > 1 ? csprngShuffle(planItems) : planItems;
      const targets: DepositTarget[] = [];

      for (let i = 0; i < shuffledPlan.length; i++) {
        const item = shuffledPlan[i];
        goBtn.textContent = n > 1 ? `Sealing wallet ${i + 1}/${n} (PQ + PoW)...` : "Sealing PQ envelope & solving PoW...";
        if (i > 0 && n > 1) {
          // Small CSPRNG inter-submit jitter breaks tight same-block Nexus submit clustering
          await new Promise((r) => setTimeout(r, 250 + Math.floor(csprngFloat01() * 600)));
        }
        // Compute exact per-share expected shielded zats accounting for fixed 25,000 zat 1Click inbound fee
        const grossAvgInZats = liveZecRefQuote.shieldedZats + 25_000;
        const shareScale = avgShareSol > 0 ? item.shareSol / avgShareSol : 1;
        const estShareShieldedZats = Math.max(0, Math.floor(grossAvgInZats * shareScale) - 25_000);
        const minZecOutZats = BigInt(Math.max(1, Math.floor(estShareShieldedZats * 0.92)));
        const minSolOutLamports =
          mode !== "zec" && liveZecRefQuote.estimatedOutput > 0
            ? BigInt(Math.max(1, Math.floor(liveZecRefQuote.estimatedOutput * shareScale * 0.92 * 1e9)))
            : 0n;

        // For helius-unlink, ZERO browser RPC lookup of PDA(dest_sol) — m374 verifies regy3WAe... via 2-RPC quorum inside TDX!
        const sub = await submitSealedZecSwapJob({
          health: zecHealth,
          mode: mode === "zec" ? "sol_to_zec" : "sol_zec_sol",
          destSolAddress: mode === "send" || mode === "helius-unlink" ? item.dest : undefined,
          destZecU1Address: mode === "zec" ? item.dest : undefined,
          exitToHeliusRing: mode === "helius-unlink",
          minDwellDelaySecs: item.delaySecs,
          minZecOutZats,
          minSolOutLamports,
          quoteExpiresUnix,
        });
        targets.push({
          amountSol: item.shareSol,
          depositAddr: sub.jobSolIngressAddr,
          destAddr: item.dest,
          jobId: sub.jobId,
          delayMins: Math.round(item.delaySecs / 60),
          recovery: sub.recovery,
        });
      }

      openDepositDialog({
        targets,
        totalSol: amtSol,
        queueAddr: DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE,
        railLabel:
          mode === "zec"
            ? "Zcash Ironwood Shielded (u1)"
            : mode === "helius-unlink"
              ? "Unlink + Shield · Zcash Ironwood → Helius Privacy Ring"
              : "Zcash Ironwood v4.4 (0.50% SBF)",
      });
    }
  } catch (err) {
    setErr((err as Error).message || "Failed to seal and submit job. Please retry.");
  } finally {
    goBtn.disabled = false;
    goBtn.textContent = origLabel;
  }
}

// Event bindings
$("#amt").oninput = (e) => {
  const inp = e.target as HTMLInputElement;
  inp.value = inp.value.replace(/[^\d.,]/g, "");
  scheduleQuote();
};

for (const b of Array.from(document.querySelectorAll<HTMLElement>("[data-m]"))) {
  b.onclick = (e) => {
    e.preventDefault();
    const m = b.dataset.m as Mode;
    if (m === "send" || m === "zec" || m === "xmr") {
      if (adv?.isActive() && b.closest("nav")) location.hash = "top"; // nav tabs return to Simple
      setMode(m);
      if (b.closest("footer")) scrollTo({ top: 0, behavior: "smooth" });
    }
  };
}

$("#add-wallet").onclick = () => {
  const maxW = mode === "railgun" ? 8 : MAX_MULTI_WALLETS;
  if ((mode !== "send" && mode !== "railgun") || destAddresses.length >= maxW) return;
  destAddresses.push("");
  randomWeights.push(0.65 + csprngFloat01() * 0.7);
  renderDestList();
  scheduleQuote();
  const inputs = document.querySelectorAll<HTMLInputElement>("#dest-list input");
  inputs[inputs.length - 1]?.focus();
};

$("#paste-list").onclick = async () => {
  if (mode !== "send" && mode !== "railgun") return;
  const maxW = mode === "railgun" ? 8 : MAX_MULTI_WALLETS;
  try {
    const raw = await navigator.clipboard.readText();
    const parsed = raw
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter((s) => isSolAddr(s));
    if (parsed.length === 0) {
      setErr("Clipboard had no valid Solana addresses. Copy one address per line and try Paste list again.");
      return;
    }
    const existing = destAddresses.map((s) => s.trim()).filter(Boolean);
    const merged = [...existing, ...parsed].slice(0, maxW);
    destAddresses = merged;
    randomWeights = merged.map((_, i) => randomWeights[i] ?? 0.65 + csprngFloat01() * 0.7);
    setErr();
    renderDestList();
    scheduleQuote();
  } catch {
    setErr("Could not read clipboard. Grant clipboard permission or paste addresses individually.");
  }
};

$("#split-mode").onclick = (e) => {
  const b = (e.target as HTMLElement).closest<HTMLElement>("button[data-split]");
  if (!b) return;
  splitMode = (b.dataset.split as SplitMode) || "random";
  if (splitMode === "random") {
    randomWeights = destAddresses.map(() => 0.65 + csprngFloat01() * 0.7);
  }
  pressGroup($("#split-mode"), b);
  renderDestList();
  scheduleQuote();
};

$("#when").onclick = (e) => {
  const b = (e.target as HTMLElement).closest<HTMLElement>("button[data-pace]");
  if (!b) return;
  paceMode = b.dataset.pace === "longer" ? "longer" : "normal";
  pressGroup($("#when"), b);
  renderDestList();
};

$("#ca").onclick = async () => {
  await navigator.clipboard.writeText(NEAT_TOKEN_MINT).catch(() => {});
  const s = $("#ca span");
  s.textContent = "Copied";
  setTimeout(() => (s.textContent = "62j4hT...9mMX"), 1400);
};

$("#form").onsubmit = (e) => {
  e.preventDefault();
  void handleSubmit();
};

// Boot
setMode("send");
adv = initAdvanced({
  getMode: () => mode,
  setMode,
  refresh: renderDestList,
  getZecHealth: () => zecHealth,
  getXmrHealth: () => xmrHealth,
  getRailgunHealth: () => railgunHealth,
  getHeliusTvlSol: () => heliusTvlSol,
  jobStatus: fetchSapphireJobStatus,
});
renderDestList(); // re-apply timing labels now that the Advanced handle exists
void refreshSpotPrices();
void verifyEnclaves();
