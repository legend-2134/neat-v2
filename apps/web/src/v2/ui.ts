// Neat v2 1-Click Consumer UI Controller (Deposit-Address-First · 0 TVL · Optional Wallet Connect).
// Zero innerHTML — 100% safe DOM / SVG APIs.
//
// Preserves all existing v1 Self-Hosted ZK, Native Monero, Swap, P2P OTC, and Vault panels
// behind the rail selector while making Deposit-Address-First v2 the default consumer experience.

import { hexlify } from "ethers";
import qrcode from "qrcode-generator";
import { parseUnits, SOL_DECIMALS } from "../amounts";
import { base58Encode } from "../base58";
import { validateAssetAddress } from "../thor-assets";
import {
  getSolanaWalletState,
  signAndSend,
  subscribeSolanaWallet,
  type SolanaWalletState,
  type StdAccount,
  type StdWallet,
} from "../wallet";
import {
  V2_PRIVACY_PRESETS,
  V2_REFUND_DELAY_SECS,
  ZERO_MAYAN_REFERRER,
  allocateRandomizedSplitUsdc,
  getV2Config,
  minSplitLegUsdcForChain,
  sampleSplitWeights,
  sampleStaggeredLegSchedule,
  type V2PrivacyLevel,
  type V2SplitMode,
} from "./config";
import {
  buildComplianceReceipt,
  downloadComplianceReceipt,
  downloadPrivateBackup,
  formatComplianceReceiptSummary,
  screenIngressWalletA,
  validateDistinctRecipient,
  type EphemeralRecoveryExport,
  type V2TransferRecord,
} from "./compliance";
import {
  MAX_SPLIT_LEGS,
  encodeCompactSeededLegsBase64,
  encodeEmergencyRefundCalldata,
  sealRoflJobPayload,
  signExitIntent,
  signUsdcTransferWithAuthorization,
  solanaPubkeyToBytes32Hex,
  type CompactSeededLegInput,
  type RoflJobPayloadWire,
  type TrackBExitParams,
  type TrackBShieldParams,
} from "./crypto";
import {
  deriveSplitLegExitRecoveryWallet,
  generateEphemeralV2TransferKeys,
  requestV2TransferKeysFromSolanaWallet,
  type DerivedV2TransferKeys,
} from "./keys";
import {
  clearHiddenXmrAddress,
  decryptHiddenXmrAddressWithPassphrase,
  encryptHiddenXmrAddressWithPassphrase,
  getSessionHiddenXmrAddress,
  loadEncryptedHiddenXmrRecord,
  lockSessionHiddenXmrAddress,
  saveEncryptedHiddenXmrRecord,
  setSessionHiddenXmrAddress,
  validateMainnetMoneroAddress,
} from "./xmr-settings";
import {
  computeBestXmrAtomicSwapQuote,
  fetchBasicSwapOrderbook,
  fetchXmrBridgePrices,
  XMR_MODE_B_MIN_ANONYMITY_SET,
  type BasicSwapOrderbookSnapshot,
  type XmrAtomicSwapQuote,
  type XmrSwapDirection,
  type XmrVaultBridgePrices,
} from "./xmr-vault";
import {
  fetchAndOpenXmrWalRecovery,
  fetchAndVerifyXmrEnclaveHealth,
  formatXmrStageLabel,
  pollXmrJobStatus,
  submitSealedXmrSwapJob,
  type SubmittedXmrSwapJob,
  type XmrEnclaveHealth,
  type XmrRecoveryKeyExport,
} from "./xmr-rofl";
import { solveHashcashPowAsync } from "./pow";
import { initPageNav, PAGE_EVENT, showPage, type PageEventDetail } from "./page-nav";
import {
  V2_DEPOSIT_QUOTE_VALIDITY_SECS,
  buildNearIntentsAppFees,
  checkSolanaDepositArrived,
  discoverRoflEnclaveMetadata,
  fetchNearIntentsExactInputQuote,
  fetchNearIntentsSolUsdPrice,
  fetchV2AllInQuote,
  loadV2Transfers,
  nextV2TransferIndex,
  pollNearIntentsDepositStatus,
  pollSapphireJobStatus,
  queryPredictedShieldForwarder,
  queryRailgunTreeNumber,
  submitSealedJobToRoflRelay,
  upsertV2Transfer,
  type RoflEnclaveMetadata,
  type V2AllInQuote,
  type V2InputAsset,
} from "./rofl";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const USDC_DECIMALS = 6;
const SVG_NS = "http://www.w3.org/2000/svg";

export interface V2UiDeps {
  getSolWallet: () => { wallet: StdWallet | null; account: StdAccount | null };
  getSolanaRpc: () => string;
  ensureSolConnected: () => Promise<SolanaWalletState | null>;
  openV1VaultRecovery: () => void;
  onRailChanged?: (rail: "v2" | "zk" | "monero") => void;
}

export interface V2UiHandle {
  setActiveRail: (rail: "v2" | "zk" | "monero") => void;
  getActiveRail: () => "v2" | "zk" | "monero";
  syncSolWalletState: (pubkey: string, balance?: string, balanceError?: string) => void;
  refreshQuoteNow: () => Promise<void>;
}

function fmtShortHex(hex: string, head = 10, tail = 6): string {
  if (!hex || hex.length <= head + tail + 2) return hex || "—";
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function isDepositBridging(rec: Pick<V2TransferRecord, "status" | "depositStatus">): boolean {
  return (
    rec.status === "awaiting_deposit" &&
    (rec.depositStatus === "DETECTED_ON_SOLANA" ||
      rec.depositStatus === "KNOWN_DEPOSIT_TX" ||
      rec.depositStatus === "PROCESSING")
  );
}

function statusPillLabel(
  st: V2TransferRecord["status"],
  depositStatus?: string,
): string {
  switch (st) {
    case "awaiting_deposit":
      if (
        depositStatus === "DETECTED_ON_SOLANA" ||
        depositStatus === "KNOWN_DEPOSIT_TX" ||
        depositStatus === "PROCESSING"
      ) {
        return "Deposit detected · bridging…";
      }
      return "Waiting for deposit";
    case "queued":
      return "Queued on Sapphire";
    case "shielded":
      return "Shielded in Railgun";
    case "dwelling":
      return "Dwelling (1h+ PPOI)";
    case "exiting":
      return "Exiting via Mayan SWIFT";
    case "delivered":
      return "Delivered to Wallet B";
    case "aborted_to_origin":
      return "Aborted to Origin (PPOI)";
    case "refunded":
      return "Deposit Refunded";
  }
}

function makeInfoRow(label: string, value: string): HTMLDivElement {
  const r = document.createElement("div");
  r.className = "row";
  const k = document.createElement("span");
  k.className = "muted";
  k.textContent = label;
  const v = document.createElement("span");
  v.className = "mono";
  v.textContent = value;
  r.append(k, v);
  return r;
}

function renderSafeQrSvg(container: HTMLElement, text: string): void {
  container.replaceChildren();
  if (!text) return;
  const qr = qrcode(0, "M");
  qr.addData(text);
  qr.make();
  const count = qr.getModuleCount();
  const pad = 2;
  const size = count + pad * 2;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
  svg.setAttribute("shape-rendering", "crispEdges");
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "Deposit address QR");

  const bg = document.createElementNS(SVG_NS, "rect");
  bg.setAttribute("width", String(size));
  bg.setAttribute("height", String(size));
  bg.setAttribute("fill", "#ffffff");
  svg.appendChild(bg);

  let d = "";
  for (let row = 0; row < count; row++) {
    for (let col = 0; col < count; col++) {
      if (qr.isDark(row, col)) {
        d += `M${col + pad},${row + pad}h1v1h-1z`;
      }
    }
  }
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", d);
  path.setAttribute("fill", "#0b0d12");
  svg.appendChild(path);
  container.appendChild(svg);
}

async function copyTextWithFeedback(btn: HTMLButtonElement | null, text: string): Promise<void> {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    if (btn) {
      const prev = btn.textContent || "Copy";
      btn.textContent = "Copied";
      window.setTimeout(() => {
        btn.textContent = prev;
      }, 1500);
    }
  } catch {
    // Clipboard unavailable in restricted context
  }
}

export function mountV2Ui(deps: V2UiDeps): V2UiHandle {
  const cfg = getV2Config();
  let activeRail: "v2" | "zk" | "monero" = "v2";
  let privacyLevel: V2PrivacyLevel = "standard";
  let inputAsset: V2InputAsset = "SOL";
  let splitMode: V2SplitMode = "randomized";
  let splitWeights: number[] = [100];
  let solPubkey = "";
  let solBalance: string | undefined;
  let solBalanceErr: string | undefined;
  let lastQuote: V2AllInQuote | null = null;
  let lastSolUsdPrice = 0;
  let cachedEnclaveMeta: RoflEnclaveMetadata | null = null;
  let quoteSeq = 0;
  let quoteTimer: number | undefined;
  let pollTimer: number | undefined;
  let depositPollTimer: number | undefined;
  let countdownTimer: number | undefined;
  let busy = false;
  let activeTransfer: V2TransferRecord | null = loadV2Transfers()[0] ?? null;
  /** Strictly in-memory recovery material for active deposit-address transfer (never persisted to localStorage). */
  let activeEphemeralRecovery: EphemeralRecoveryExport | undefined;

  const setStatus = (msg: string, bad = false) => {
    const el = $("v2-status");
    if (!el) return;
    el.textContent = msg;
    el.classList.toggle("bad", bad);
  };

  const setDestHint = (msg: string, bad = false) => {
    const el = $("v2-dest-hint");
    if (!el) return;
    el.textContent = msg;
    el.classList.toggle("bad", bad);
  };

  function syncSolDisplay() {
    const balEl = $("v2-balance");
    if (!balEl) return;
    if (!solPubkey) {
      balEl.hidden = true;
      balEl.textContent = "";
    } else if (solBalance !== undefined) {
      balEl.hidden = false;
      const [w, f = ""] = solBalance.split(".");
      const trimmed = f.slice(0, 4).replace(/0+$/, "");
      balEl.textContent = `Wallet: ${trimmed ? `${w}.${trimmed}` : w} SOL`;
      balEl.classList.remove("bad");
      balEl.title = `${solBalance} SOL`;
    } else if (solBalanceErr) {
      balEl.hidden = false;
      balEl.textContent = "Wallet: RPC error";
      balEl.classList.add("bad");
      balEl.title = solBalanceErr;
    } else {
      balEl.hidden = false;
      balEl.textContent = "Wallet: connected";
      balEl.classList.remove("bad");
      balEl.title = "";
    }
    validateRecipientInput();
  }

  function getRecipientInputs(): HTMLInputElement[] {
    const list = $("v2-dest-list");
    if (!list) return [];
    return Array.from(list.querySelectorAll<HTMLInputElement>("input[data-v2-dest]"));
  }

  function syncSplitUi() {
    const rows = Array.from(
      ($("v2-dest-list")?.querySelectorAll<HTMLElement>("[data-v2-dest-row]") ?? []),
    );
    const n = Math.max(1, rows.length);
    if (splitWeights.length !== n) {
      splitWeights = sampleSplitWeights(n, splitMode);
    }
    const weightSum = splitWeights.reduce((a, b) => a + b, 0) || 1;
    const estTrancheUsd = lastQuote?.selection.trancheUsd ?? 0;

    rows.forEach((row, idx) => {
      const badge = row.querySelector<HTMLElement>("[data-v2-share]");
      if (!badge) return;
      badge.hidden = n <= 1;
      const pct = n === 1 ? 100 : Math.max(1, Math.round((splitWeights[idx] / weightSum) * 100));
      if (n === 1) {
        badge.textContent = "100%";
      } else if (estTrancheUsd > 0) {
        const shareUsd = Math.round((estTrancheUsd * splitWeights[idx]) / weightSum);
        badge.textContent = `~${pct}% · ~$${shareUsd.toLocaleString()}`;
      } else {
        badge.textContent = `~${pct}%`;
      }
    });

    const summaryEl = $("v2-split-summary");
    if (summaryEl) {
      summaryEl.textContent =
        n === 1
          ? "100% · 1 wallet"
          : `${splitMode === "randomized" ? "Randomized" : "Equal"} · ${n} wallets`;
    }
    const splitBar = $("v2-split-bar");
    if (splitBar) splitBar.hidden = n <= 1;
    const tools = $("v2-split-tools");
    if (tools) tools.hidden = n <= 1;
    const addBtn = $<HTMLButtonElement>("v2-add-dest");
    if (addBtn) {
      addBtn.hidden = n >= MAX_SPLIT_LEGS;
      addBtn.textContent = n === 1 ? "+ Split" : `+ Add (${n}/${MAX_SPLIT_LEGS})`;
    }
    $("v2-split-rand")?.setAttribute("aria-pressed", String(splitMode === "randomized"));
    $("v2-split-equal")?.setAttribute("aria-pressed", String(splitMode === "equal"));
  }

  function addRecipientRow(initialValue = "") {
    const list = $("v2-dest-list");
    if (!list) return;
    const cur = getRecipientInputs().length;
    if (cur >= MAX_SPLIT_LEGS) return;

    const row = document.createElement("div");
    row.className = "row v2-dest-row";
    row.setAttribute("data-v2-dest-row", "");

    const inp = document.createElement("input");
    inp.setAttribute("data-v2-dest", "");
    inp.autocomplete = "off";
    inp.spellcheck = false;
    inp.placeholder = `Destination Solana wallet #${cur + 1}`;
    if (initialValue) inp.value = initialValue;
    inp.addEventListener("input", () => {
      validateRecipientInput();
    });

    const badge = document.createElement("span");
    badge.className = "badge v2-share-badge";
    badge.setAttribute("data-v2-share", "");
    badge.textContent = "~%";

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "v2-dest-remove";
    rm.setAttribute("aria-label", `Remove recipient ${cur + 1}`);
    rm.textContent = "×";
    rm.addEventListener("click", () => {
      const prevCount = getRecipientInputs().length;
      row.remove();
      const nextCount = Math.max(1, getRecipientInputs().length);
      splitWeights = sampleSplitWeights(nextCount, splitMode);
      syncSplitUi();
      validateRecipientInput();
      if (prevCount >= 20 || nextCount >= 20) scheduleQuoteRefresh();
      else if (lastQuote) renderQuotePreview(lastQuote);
    });

    row.append(inp, badge, rm);
    list.appendChild(row);
    splitWeights = sampleSplitWeights(cur + 1, splitMode);
    syncSplitUi();
    validateRecipientInput();
    if (cur + 1 >= 20) scheduleQuoteRefresh();
    else if (lastQuote) renderQuotePreview(lastQuote);
  }

  function applyBulkRecipientPaste(rawText: string) {
    const list = $("v2-dest-list");
    if (!list) return;
    const tokens = rawText
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const deduped = Array.from(new Set(tokens)).slice(0, MAX_SPLIT_LEGS);
    if (!deduped.length) {
      setDestHint("Paste at least one Solana address (one per line or comma-separated).", true);
      return;
    }

    // Reset extra rows while keeping primary `#v2-dest` input intact
    const rows = Array.from(list.querySelectorAll<HTMLElement>("[data-v2-dest-row]"));
    for (let i = 1; i < rows.length; i++) rows[i].remove();
    const firstInput = $<HTMLInputElement>("v2-dest");
    if (firstInput) firstInput.value = deduped[0];

    for (let i = 1; i < deduped.length; i++) {
      addRecipientRow(deduped[i]);
    }
    splitWeights = sampleSplitWeights(deduped.length, splitMode);
    syncSplitUi();
    validateRecipientInput();
    if (deduped.length >= 20) scheduleQuoteRefresh();
    else if (lastQuote) renderQuotePreview(lastQuote);
    const bulkBox = $("v2-bulk-box");
    if (bulkBox) bulkBox.hidden = true;
  }

  function collectAndValidateRecipients(
    sourceWalletA: string,
    refundSol = "",
  ): { ok: true; recipients: string[] } | { ok: false; message: string } {
    const inputs = getRecipientInputs();
    if (!inputs.length) {
      return { ok: false, message: "Enter at least one Solana destination address." };
    }
    const recipients: string[] = [];
    const seen = new Set<string>();
    for (let i = 0; i < inputs.length; i++) {
      const raw = inputs[i].value.trim();
      if (!raw) {
        return {
          ok: false,
          message:
            inputs.length === 1
              ? "Enter a recipient Solana address (Wallet B)."
              : `Enter a Solana address for recipient #${i + 1} (or remove empty rows).`,
        };
      }
      const check = validateDistinctRecipient(sourceWalletA, raw);
      if (!check.ok) return check;
      if (refundSol && check.walletB === refundSol) {
        return {
          ok: false,
          message: "Refund Solana address must differ from all recipient wallets to prevent linkability.",
        };
      }
      if (seen.has(check.walletB)) {
        return {
          ok: false,
          message: "Use distinct Solana destination addresses for each split recipient.",
        };
      }
      seen.add(check.walletB);
      recipients.push(check.walletB);
    }
    return { ok: true, recipients };
  }

  function validateRecipientInput(): boolean {
    const inputs = getRecipientInputs();
    if (!inputs.length) return false;
    const anyFilled = inputs.some((el) => el.value.trim().length > 0);
    if (!anyFilled) {
      setDestHint(
        "Use a fresh Solana wallet · Split up to 100 wallets with staggered exits.",
        false,
      );
      return false;
    }
    const check = collectAndValidateRecipients(solPubkey);
    if (!check.ok) {
      setDestHint(check.message, true);
      return false;
    }
    setDestHint(
      check.recipients.length === 1
        ? "Distinct Solana recipient verified."
        : `${check.recipients.length} distinct Solana recipients verified — staggered randomized exits enabled.`,
      false,
    );
    return true;
  }

  function formatDepositForInput(amountFormatted: string, asset: V2InputAsset): string {
    const n = Number(amountFormatted);
    if (!Number.isFinite(n) || n <= 0) return amountFormatted;
    return asset === "USDC" ? n.toFixed(2) : n.toFixed(4);
  }

  function setInputAsset(next: V2InputAsset, preserveNumeric = false) {
    if (inputAsset === next && !preserveNumeric) return;
    const prevAsset = inputAsset;
    inputAsset = next;
    $("v2-asset-sol")?.setAttribute("aria-pressed", String(next === "SOL"));
    $("v2-asset-usdc")?.setAttribute("aria-pressed", String(next === "USDC"));
    const label = $("v2-amount-label");
    const badge = $("v2-asset-badge");
    const inp = $<HTMLInputElement>("v2-amount");
    if (label) label.textContent = next === "USDC" ? "You send (USDC)" : "You send";
    if (badge) badge.textContent = next === "USDC" ? "USDC" : "SOL";
    if (inp) {
      inp.placeholder = next === "USDC" ? "100.00" : "2.00";
      if (!preserveNumeric && prevAsset !== next) {
        const cur = Number(inp.value.trim());
        const price = lastSolUsdPrice || lastQuote?.solUsdPrice || 0;
        if (Number.isFinite(cur) && cur > 0 && price > 0) {
          inp.value =
            next === "USDC"
              ? (cur * price).toFixed(2)
              : (cur / price).toFixed(4);
        } else {
          inp.value = next === "USDC" ? "100" : "2";
        }
      }
    }
    void refreshQuoteNow();
  }

  /** Pure one-click input autofill (never forces a hard bucket). */
  async function applyQuickTierChip(usdFill: number) {
    const inp = $<HTMLInputElement>("v2-amount");
    if (!inp) return;
    if (inputAsset === "USDC") {
      inp.value = usdFill.toFixed(2);
      void refreshQuoteNow();
      return;
    }
    let price = lastSolUsdPrice || lastQuote?.solUsdPrice || 0;
    if (price <= 0) {
      try {
        price = await fetchNearIntentsSolUsdPrice();
        lastSolUsdPrice = price;
      } catch {
        price = 0;
      }
    }
    if (price > 0) {
      inp.value = (usdFill / price).toFixed(4);
    } else {
      inp.value = String(Math.max(0.25, Number((usdFill / 100).toFixed(2))));
    }
    void refreshQuoteNow();
  }

  function renderEnclaveDetails(meta?: RoflEnclaveMetadata | null) {
    const box = $("v2-enclave-details");
    if (!box) return;
    box.replaceChildren();
    const badge = meta?.attested
      ? "Intel TDX Attested (Oasis Sapphire)"
      : meta
        ? `Dev / ${meta.source.toUpperCase()} Key`
        : "Discovery pending";
    box.append(
      makeInfoRow("Enclave Status", badge),
      makeInfoRow("ROFL App ID", meta?.roflAppId || cfg.roflAppId || "Not configured"),
      makeInfoRow("X25519 Pubkey", meta ? fmtShortHex(meta.x25519PubkeyHex, 12, 8) : "Pending"),
      makeInfoRow("Sapphire Queue", fmtShortHex(cfg.sapphireJobQueueAddress) || "Not configured"),
      makeInfoRow("Arbitrum ExitRouter", fmtShortHex(cfg.chains.arbitrum.exitRouterAddress, 10, 8)),
      makeInfoRow("Ethereum ExitRouter", fmtShortHex(cfg.chains.ethereum.exitRouterAddress, 10, 8)),
      makeInfoRow("Leg 2 Mayan Referrer", "0x0 (Zero Fingerprint)"),
    );
  }

  function renderQuotePreview(q: V2AllInQuote | null, errMsg?: string) {
    const trancheEl = $("v2-tranche-pill");
    const chainEl = $("v2-chain-pill");
    const feeEl = $("v2-fee-summary");
    const detailEl = $("v2-fee-breakdown");
    const depositEl = $("v2-quote-deposit");
    const depositUsdcEl = $("v2-quote-deposit-usdc");
    const receiveEl = $("v2-quote-receive");
    const receiveUsdcEl = $("v2-quote-receive-usdc");
    const feePillEl = $("v2-quote-fee-pill");
    const autoStaggerNote = $("v2-auto-stagger-note");

    if (detailEl) detailEl.replaceChildren();

    // Soft-highlight quick-fill chip only if current USD value is within 2% of that preset
    const curUsd = q?.inputUsd ?? 0;
    $("v2-tier-chips")
      ?.querySelectorAll<HTMLButtonElement>("button[data-tier-usd]")
      .forEach((btn) => {
        const preset = Number(btn.dataset.tierUsd || "0");
        const close = curUsd > 0 && preset > 0 && Math.abs(curUsd - preset) / preset < 0.02;
        btn.setAttribute("aria-pressed", String(close));
      });

    if (errMsg) {
      if (trancheEl) trancheEl.textContent = "—";
      if (chainEl) chainEl.textContent = "Adjust amount";
      if (depositEl) depositEl.textContent = "—";
      if (depositUsdcEl) depositUsdcEl.textContent = "—";
      if (receiveEl) receiveEl.textContent = "—";
      if (receiveUsdcEl) receiveUsdcEl.textContent = "—";
      if (feePillEl) feePillEl.textContent = "Adjust amount";
      if (autoStaggerNote) autoStaggerNote.hidden = true;
      if (feeEl) feeEl.textContent = errMsg;
      if (feeEl) feeEl.classList.add("bad");
      return;
    }

    if (feeEl) feeEl.classList.remove("bad");
    if (!q) {
      if (trancheEl) trancheEl.textContent = "Estimating…";
      if (chainEl) chainEl.textContent = "Auto Arbitrum / Ethereum";
      if (depositEl) depositEl.textContent = "—";
      if (depositUsdcEl) depositUsdcEl.textContent = "—";
      if (receiveEl) receiveEl.textContent = "Estimating…";
      if (receiveUsdcEl) receiveUsdcEl.textContent = "—";
      if (feePillEl) feePillEl.textContent = "Live quote";
      if (autoStaggerNote) autoStaggerNote.hidden = true;
      if (feeEl) feeEl.textContent = "Fetching live quote…";
      return;
    }

    if (q.solUsdPrice > 0) lastSolUsdPrice = q.solUsdPrice;
    const totalPct = (q.totalEstimatedFeeBps / 100).toFixed(2);
    const chainShort = q.selection.chain === "ethereum" ? "Ethereum" : "Arbitrum";
    const exactDepositStr = formatDepositForInput(q.depositAmountFormatted, q.inputAsset);
    const sendDisplay = `${exactDepositStr} ${q.inputAsset}`;
    const recvDisplay = `~${q.estimatedNetSolOut.toFixed(4)} SOL`;
    const fmtUsd = (n: number) =>
      `$${n.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} USDC`;
    const sendSubDisplay =
      q.inputAsset === "SOL"
        ? `≈ ${fmtUsd(q.inputUsd)}`
        : q.solUsdPrice > 0
          ? `≈ ${(q.inputUsd / q.solUsdPrice).toFixed(4)} SOL`
          : fmtUsd(q.inputUsd);
    const recvUsd = q.solUsdPrice > 0 ? q.estimatedNetSolOut * q.solUsdPrice : 0;
    const recvSubDisplay = recvUsd > 0 ? `≈ ${fmtUsd(recvUsd)}` : "—";
    const splitCount = Math.max(1, getRecipientInputs().length);

    if (trancheEl) {
      trancheEl.textContent = `≈ ${fmtUsd(q.inputUsd)} · quantized`;
    }
    if (chainEl) {
      chainEl.textContent =
        splitCount > 1
          ? `${chainShort} · ${splitCount} staggered wallets`
          : q.autoStaggerEligible
            ? `${chainShort} · 2–3 staggered exits`
            : `${chainShort} · Private Railgun`;
    }
    if (depositEl) {
      depositEl.textContent = sendDisplay;
    }
    if (depositUsdcEl) {
      depositUsdcEl.textContent = sendSubDisplay;
    }
    if (receiveEl) {
      receiveEl.textContent = recvDisplay;
    }
    if (receiveUsdcEl) {
      receiveUsdcEl.textContent = recvSubDisplay;
    }
    if (feePillEl) {
      feePillEl.textContent = `~${totalPct}% all-in`;
    }
    if (autoStaggerNote) {
      if (splitCount === 1 && q.autoStaggerEligible) {
        autoStaggerNote.hidden = false;
        autoStaggerNote.textContent =
          "2–3 staggered exits for amount privacy · Split to 2+ wallets to break destination balance correlation too.";
      } else {
        autoStaggerNote.hidden = true;
      }
    }
    if (feeEl) {
      const splitTag =
        splitCount > 1
          ? ` across ${splitCount} wallets`
          : q.autoStaggerEligible
            ? " (2–3 staggered exits)"
            : "";
      const timingTag = privacyLevel === "deep" ? "8–24h" : "1–2h";
      feeEl.textContent = `Exact ${sendDisplay} → ${recvDisplay}${splitTag} · ${chainShort} · ${timingTag}`;
    }
    syncSplitUi();
    if (detailEl) {
      const tipPerLegUsd = (Number(q.selection.keeperTipUsdc) / 1e6).toFixed(2);
      const estExitLegs = splitCount > 1 ? splitCount : q.autoStaggerEligible ? 2 : 1;
      detailEl.append(
        makeInfoRow("Leg 1 Bridge", q.leg1BridgeLabel),
        ...(q.leg1FeeBps > 0
          ? [
              makeInfoRow(
                "Neat Interface Fee",
                cfg.burnFeeRecipient
                  ? `${(q.leg1FeeBps / 100).toFixed(2)}% (50% auto $Neat buy & burn)`
                  : `${(q.leg1FeeBps / 100).toFixed(2)}% (Leg 1)`,
              ),
            ]
          : []),
        makeInfoRow("Quote Window", `${Math.round(V2_DEPOSIT_QUOTE_VALIDITY_SECS / 60)} min (one-time address)`),
        makeInfoRow(
          "Shielded Allocation",
          q.selection.estimatedChangeUsdc > 0n
            ? `Whole-dollar quantized (~$${(Number(q.selection.estimatedChangeUsdc) / 1e6).toFixed(2)} private 0zk residual)`
            : "Whole-dollar quantized (integer-dollar exits)",
        ),
        makeInfoRow(
          "Keeper Gas Tips",
          `$${tipPerLegUsd}/leg × ${estExitLegs + 1} (~${(q.keeperTipBps / 100).toFixed(2)}%)`,
        ),
        makeInfoRow("Railgun Shield + Unshield", `${(q.railgunFeeBps / 100).toFixed(2)}% (0.25% × 2)`),
        makeInfoRow("Mayan SWIFT V2 Exit", `~${(q.mayanSpreadBps / 100).toFixed(2)}% · Referrer 0x0`),
        makeInfoRow(
          "All-In Spread (Exact)",
          `~${totalPct}% (${sendDisplay} → ${recvDisplay})`,
        ),
      );
    }
  }

  function updateDepositCountdown() {
    const el = $("v2-deposit-countdown");
    if (!el || !activeTransfer?.depositDeadlineUnix) return;
    if (activeTransfer.status !== "awaiting_deposit") {
      el.textContent = "Deposit received";
      el.classList.remove("bad");
      return;
    }
    if (isDepositBridging(activeTransfer)) {
      el.textContent = "Confirmed on Solana · bridging (~25s)";
      el.classList.remove("bad");
      return;
    }
    const rem = activeTransfer.depositDeadlineUnix - Math.floor(Date.now() / 1000);
    if (rem <= 0) {
      el.textContent = "Quote expired — generate new address";
      el.classList.add("bad");
      return;
    }
    const mins = Math.floor(rem / 60);
    const secs = rem % 60;
    el.textContent = `Valid ${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
    el.classList.remove("bad");
  }

  function renderConfirmationCard() {
    const card = $("v2-confirm-card");
    if (!card) return;
    if (!activeTransfer) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    const isDepositMode = activeTransfer.fundingMode === "deposit_address" && Boolean(activeTransfer.depositAddress);
    const bridging = isDepositBridging(activeTransfer);
    const titleEl = $("v2-confirm-title");
    if (titleEl) {
      titleEl.textContent =
        isDepositMode && activeTransfer.status === "awaiting_deposit"
          ? bridging
            ? "Deposit detected — bridging to ShieldForwarder…"
            : "Send to your one-time Solana deposit address"
          : "Transfer queued — safe to close this tab";
    }
    $("v2-confirm-status-pill").textContent = statusPillLabel(
      activeTransfer.status,
      activeTransfer.depositStatus,
    );
    $("v2-confirm-job-id").textContent = fmtShortHex(activeTransfer.jobId, 14, 10);
    $("v2-confirm-meta").textContent =
      `$${activeTransfer.trancheUsd.toLocaleString()} ${cfg.chains[activeTransfer.chain].label} → ${fmtShortHex(activeTransfer.walletB, 6, 6)} · ${V2_PRIVACY_PRESETS[activeTransfer.privacyLevel].label}`;

    const depositBox = $("v2-deposit-box");
    if (depositBox) {
      depositBox.hidden = !isDepositMode;
      if (isDepositMode && activeTransfer.depositAddress) {
        const assetLabel = activeTransfer.inputAsset === "USDC" ? "USDC (Solana SPL)" : "SOL";
        const amtText = `${activeTransfer.depositAmountFormatted || activeTransfer.solAmountIn} ${assetLabel}`;
        $("v2-deposit-amount-val").textContent = amtText;
        $("v2-deposit-addr-val").textContent = activeTransfer.depositAddress;
        const qrEl = $("v2-deposit-qr");
        if (qrEl && qrEl.dataset.qrAddr !== activeTransfer.depositAddress) {
          renderSafeQrSvg(qrEl, activeTransfer.depositAddress);
          qrEl.dataset.qrAddr = activeTransfer.depositAddress;
        }
        updateDepositCountdown();
      }
    }

    const backup = $("v2-private-backup");
    if (backup) backup.hidden = !activeEphemeralRecovery || activeTransfer?.fundingMode !== "deposit_address";
    const summaryPre = $("v2-receipt-pre");
    if (summaryPre && !summaryPre.hidden) {
      summaryPre.textContent = formatComplianceReceiptSummary(buildComplianceReceipt(activeTransfer));
    }
  }

  let depositPollInFlight = false;

  async function pollActiveDepositStatus() {
    if (
      depositPollInFlight ||
      !activeTransfer ||
      activeTransfer.fundingMode !== "deposit_address" ||
      !activeTransfer.depositAddress ||
      activeTransfer.status !== "awaiting_deposit"
    ) {
      return;
    }
    depositPollInFlight = true;
    try {
      const depositAddr = activeTransfer.depositAddress;
      const asset: V2InputAsset = activeTransfer.inputAsset ?? "SOL";
      const alreadyDetectedOnSolana = isDepositBridging(activeTransfer);

      const [nearRes, solDetected] = await Promise.all([
        pollNearIntentsDepositStatus(depositAddr).catch(() => null),
        alreadyDetectedOnSolana
          ? Promise.resolve(true)
          : checkSolanaDepositArrived(depositAddr, asset),
      ]);

      let nextStatus: V2TransferRecord["status"] = activeTransfer.status;
      let nextDepositStatus = activeTransfer.depositStatus || "PENDING_DEPOSIT";
      let nextOriginTx = activeTransfer.leg1TxSignature;

      if (nearRes) {
        if (nearRes.originTxHash) nextOriginTx = nearRes.originTxHash;
        if (nearRes.status === "SUCCESS") {
          nextStatus = "queued";
          nextDepositStatus = "SUCCESS";
        } else if (nearRes.status === "REFUNDED" || nearRes.status === "FAILED") {
          nextStatus = "refunded";
          nextDepositStatus = nearRes.status;
        } else if (nearRes.status === "PROCESSING" || nearRes.status === "KNOWN_DEPOSIT_TX") {
          nextDepositStatus = nearRes.status;
        } else if (solDetected && nextDepositStatus === "PENDING_DEPOSIT") {
          nextDepositStatus = "DETECTED_ON_SOLANA";
        }
      } else if (solDetected && nextDepositStatus === "PENDING_DEPOSIT") {
        nextDepositStatus = "DETECTED_ON_SOLANA";
      }

      if (
        nextStatus !== activeTransfer.status ||
        nextDepositStatus !== activeTransfer.depositStatus ||
        nextOriginTx !== activeTransfer.leg1TxSignature
      ) {
        activeTransfer = {
          ...activeTransfer,
          status: nextStatus,
          depositStatus: nextDepositStatus,
          leg1TxSignature: nextOriginTx,
        };
        upsertV2Transfer(activeTransfer);
        renderConfirmationCard();
        if (nextStatus === "queued") {
          setStatus("Deposit settled to ShieldForwarder — safe to close this tab.");
        } else if (nextStatus === "refunded") {
          setStatus("Deposit expired or refunded to your refund Solana address.", true);
        } else if (isDepositBridging(activeTransfer)) {
          setStatus("Deposit detected on Solana — bridging Native USDC to ShieldForwarder (~25s)…");
        }
      }
    } finally {
      depositPollInFlight = false;
    }
  }

  async function pollActiveTransferStatus() {
    if (
      !activeTransfer ||
      activeTransfer.status === "delivered" ||
      activeTransfer.status === "aborted_to_origin" ||
      activeTransfer.status === "refunded"
    ) {
      return;
    }
    if (activeTransfer.status === "awaiting_deposit") {
      await pollActiveDepositStatus();
      return;
    }
    if (!cfg.sapphireJobQueueAddress) return;
    try {
      const res = await pollSapphireJobStatus(
        cfg.sapphireRpcUrl,
        cfg.sapphireJobQueueAddress,
        activeTransfer.jobId,
      );
      let nextStatus: V2TransferRecord["status"] = activeTransfer.status;
      if (res.status === "completed") nextStatus = "delivered";
      else if (res.status === "aborted_to_origin") nextStatus = "aborted_to_origin";
      else if (res.status === "pending") {
        const now = Math.floor(Date.now() / 1000);
        if (now >= activeTransfer.targetDwellUnix) nextStatus = "exiting";
        else if (now >= activeTransfer.createdAtUnix + 180) nextStatus = "dwelling";
      }
      if (nextStatus !== activeTransfer.status) {
        activeTransfer = { ...activeTransfer, status: nextStatus };
        upsertV2Transfer(activeTransfer);
        renderConfirmationCard();
      }
    } catch {
      // Transient Sapphire RPC poll failure — retry on next tick
    }
  }

  function parseInputBaseUnits(): { baseUnits: bigint; rawText: string } | null {
    const rawText = $<HTMLInputElement>("v2-amount")?.value.trim() ?? "";
    if (!rawText) return null;
    try {
      const decimals = inputAsset === "USDC" ? USDC_DECIMALS : SOL_DECIMALS;
      const baseUnits = parseUnits(rawText, decimals);
      if (baseUnits <= 0n) return null;
      return { baseUnits, rawText };
    } catch {
      return null;
    }
  }

  async function refreshQuoteNow() {
    if (activeRail !== "v2") return;
    const parsed = parseInputBaseUnits();
    if (!parsed) {
      lastQuote = null;
      renderQuotePreview(
        null,
        inputAsset === "USDC"
          ? "Enter a USDC amount (min ~$10 USDC)."
          : "Enter a SOL amount (min ~$10 USD).",
      );
      return;
    }

    const seq = ++quoteSeq;
    renderQuotePreview(null);
    try {
      const q = await fetchV2AllInQuote({
        solLamports: parsed.baseUnits,
        inputAsset,
        recipientCount: Math.max(1, getRecipientInputs().length),
        cfg,
        walletA: solPubkey || undefined,
      });
      if (seq !== quoteSeq) return;
      lastQuote = q;
      renderQuotePreview(q);
    } catch (e) {
      if (seq !== quoteSeq) return;
      lastQuote = null;
      renderQuotePreview(null, e instanceof Error ? e.message : "Quote unavailable.");
    }
  }

  function scheduleQuoteRefresh() {
    window.clearTimeout(quoteTimer);
    quoteTimer = window.setTimeout(() => void refreshQuoteNow(), 350);
  }

  async function ensureEnclaveDiscovery(): Promise<RoflEnclaveMetadata> {
    if (cachedEnclaveMeta) return cachedEnclaveMeta;
    const meta = await discoverRoflEnclaveMetadata(cfg);
    cachedEnclaveMeta = meta;
    renderEnclaveDetails(meta);
    return meta;
  }

  /** Shared helper: builds, seals, solves PoW, and submits the 1..100 wallet enclave job to Sapphire ROFL. */
  async function registerEnclaveJob(params: {
    keys: DerivedV2TransferKeys;
    quote: V2AllInQuote;
    enclave: RoflEnclaveMetadata;
    recipients: readonly string[];
    legAmountsUsdc: readonly bigint[];
    legSchedule: ReadonlyArray<{
      notBeforeUnix: number;
      deltaDelaySecs: number;
      exitJitterSecs: number;
    }>;
    predictedForwarder: string;
    liveTreeNumber: number;
    shieldParams: TrackBShieldParams;
    nowUnix: number;
    solanaDepositAddress?: string;
    solanaSourceWallet?: string;
  }): Promise<{ jobIdHex: string }> {
    const chainCfg = cfg.chains[params.quote.selection.chain];
    const jobIdBytes = new Uint8Array(32);
    crypto.getRandomValues(jobIdBytes);
    const jobIdHex = hexlify(jobIdBytes);
    const totalTrancheUsdc = params.quote.selection.trancheUsdc;

    const leg0 = params.keys.splitLegKeys[0];
    const leg0Amount = params.legAmountsUsdc[0];
    const leg0Sched = params.legSchedule[0];
    const leg0WalletB = params.recipients[0];
    // Independent 32-byte CSPRNG auth nonce & EIP-712 salt sealed inside the encrypted payload
    // (zero correlation with plaintext `job_id` even under an RPC/TLS-proxy logging adversary!)
    const randAuth = new Uint8Array(32);
    const randSalt = new Uint8Array(32);
    crypto.getRandomValues(randAuth);
    crypto.getRandomValues(randSalt);
    const authNonceHex = hexlify(randAuth);
    const intentSaltHex = hexlify(randSalt);

    const leg0RecoveryWallet = deriveSplitLegExitRecoveryWallet(
      params.keys.splitSeedHex,
      jobIdHex,
      0,
    );
    const exitParams: TrackBExitParams = {
      destSolanaWallet: solanaPubkeyToBytes32Hex(leg0WalletB),
      exitRecoveryEoa: leg0RecoveryWallet.address,
      maxSlippageBps: 300,
      notBefore: leg0Sched.notBeforeUnix,
      auctionDuration: 300,
      maxKeeperTipUsdc: params.quote.selection.keeperTipUsdc,
      gasDropSol: 0n,
      salt: intentSaltHex,
    };

    const authValidBefore = leg0Sched.notBeforeUnix + 86_400;
    const eip3009 = signUsdcTransferWithAuthorization({
      exitEoaWallet: leg0.exitEoa,
      chainId: chainCfg.chainId,
      usdcAddress: chainCfg.usdcAddress,
      toRouterAddress: chainCfg.exitRouterAddress,
      valueUsdc: leg0Amount,
      validAfter: 0,
      validBefore: authValidBefore,
      nonceHex: authNonceHex,
      domainName: chainCfg.usdcDomainName,
      domainVersion: chainCfg.usdcDomainVersion,
    });
    const exitIntent = signExitIntent(
      leg0.exitEoa,
      chainCfg.chainId,
      chainCfg.exitRouterAddress,
      leg0Amount,
      exitParams,
    );

    const calcMinOutLamports = (legAmt: bigint): number => {
      const shareRatio =
        totalTrancheUsdc > 0n ? Number(legAmt) / Number(totalTrancheUsdc) : 1;
      return Math.max(1, Math.floor(params.quote.estimatedNetSolOut * shareRatio * 0.96 * 1e9));
    };

    // Pack extra legs 1..N-1 into ultra-compact 44-byte/leg seeded base64 (fits up to 100 wallets in < 8 KB!)
    let compactLegsB64: string | undefined;
    let splitSeedHex: string | undefined;
    if (params.recipients.length > 1) {
      const compactLegs: CompactSeededLegInput[] = [];
      for (let i = 1; i < params.recipients.length; i++) {
        compactLegs.push({
          destSolanaWalletHex: solanaPubkeyToBytes32Hex(params.recipients[i]),
          trancheUsdc: params.legAmountsUsdc[i],
          deltaDelaySecs: params.legSchedule[i].deltaDelaySecs,
          exitJitterSecs: params.legSchedule[i].exitJitterSecs,
        });
      }
      compactLegsB64 = encodeCompactSeededLegsBase64(compactLegs);
      splitSeedHex = params.keys.splitSeedHex;
    }

    const payload: RoflJobPayloadWire = {
      job_id: jobIdHex,
      chain_id: chainCfg.chainId,
      token: chainCfg.usdcAddress,
      tree_number: params.liveTreeNumber,
      scan_window_start: 0,
      scan_window_end: 65_535,
      created_at_unix: params.nowUnix,
      target_dwell_unix: leg0Sched.notBeforeUnix,
      exit_jitter_secs: leg0Sched.exitJitterSecs,
      tranche_usdc: Number(leg0Amount),
      exit_eoa: leg0.exitEoa.address,
      unshield_to_origin_addr: params.keys.unshieldToOriginEoa.address,
      spending_key_scalar_dec: params.keys.spendingKeyScalarDec,
      public_key_x_dec: params.keys.publicKeyXDec,
      public_key_y_dec: params.keys.publicKeyYDec,
      nullifying_key_dec: params.keys.nullifyingKeyDec,
      npk_dec: params.keys.npkDec,
      random_in_dec: params.keys.randomInDec,
      random_change_dec: leg0.randomChangeDec,
      eip3009_auth: {
        from: leg0.exitEoa.address,
        to: chainCfg.exitRouterAddress,
        value: Number(leg0Amount),
        valid_after: eip3009.validAfter,
        valid_before: eip3009.validBefore,
        nonce: eip3009.nonce,
        v: eip3009.v,
        r: eip3009.r,
        s: eip3009.s,
      },
      exit_intent_sig: exitIntent.signatureHex,
      exit_params: {
        wallet_b_solana: leg0WalletB,
        min_out_lamports: calcMinOutLamports(leg0Amount),
        keeper_tip_usdc: Number(params.quote.selection.keeperTipUsdc),
        deadline_unix: leg0Sched.notBeforeUnix + 3600,
        mayan_referrer: ZERO_MAYAN_REFERRER,
        exit_router_contract: chainCfg.exitRouterAddress,
      },
      shield_forwarder: {
        factory_addr: chainCfg.shieldFactoryAddress,
        predicted_forwarder: params.predictedForwarder,
        npk: params.shieldParams.npk,
        encrypted_bundle: params.shieldParams.encryptedBundle,
        shield_key: params.shieldParams.shieldKey,
        recovery_addr: params.shieldParams.recoveryAddr,
        refund_after: params.shieldParams.refundAfter,
        max_keeper_tip_usdc: Number(params.shieldParams.maxKeeperTipUsdc),
      },
      track_b_exit: {
        dest_solana_wallet: exitParams.destSolanaWallet,
        exit_recovery_eoa: exitParams.exitRecoveryEoa,
        max_slippage_bps: exitParams.maxSlippageBps,
        not_before: exitParams.notBefore,
        auction_duration: exitParams.auctionDuration,
        max_keeper_tip_usdc: Number(exitParams.maxKeeperTipUsdc),
        gas_drop_sol: Number(exitParams.gasDropSol),
        salt: exitParams.salt,
      },
      // Always include split_seed_hex in v2.4.0 so TDX enclave runs proportional actual-note allocation
      // + automatic 2–3 leg staggered 1->1 exits (and 1->N multi-wallet proportional scaling).
      split_seed_hex: splitSeedHex || params.keys.splitSeedHex,
      ...(compactLegsB64 ? { compact_legs_b64: compactLegsB64 } : {}),
      ...(params.solanaDepositAddress ? { solana_deposit_address: params.solanaDepositAddress } : {}),
      ...(params.solanaSourceWallet ? { solana_source_wallet: params.solanaSourceWallet } : {}),
    };

    setStatus("Sealing encrypted enclave job & solving anti-spam PoW…");
    const sealedBytes = sealRoflJobPayload(params.enclave.x25519PubkeyHex, jobIdHex, payload);
    const pow = await solveHashcashPowAsync(
      jobIdBytes,
      leg0Sched.notBeforeUnix,
      sealedBytes,
      params.enclave.powDifficultyBits,
    );

    setStatus("Registering encrypted job with attested Oasis ROFL enclave…");
    await submitSealedJobToRoflRelay({
      relayUrls: cfg.roflRelayUrls,
      jobIdHex,
      notBefore: leg0Sched.notBeforeUnix,
      sealedBytes,
      powNonce: pow.nonce,
    });
    return { jobIdHex };
  }

  function setActionButtonsDisabled(disabled: boolean) {
    const depBtn = $<HTMLButtonElement>("v2-deposit-btn");
    const wcBtn = $<HTMLButtonElement>("v2-send-btn");
    if (depBtn) depBtn.disabled = disabled;
    if (wcBtn) wcBtn.disabled = disabled;
  }

  /** Primary zero-wallet-connect, zero-TVL flow: generates a one-time Solana deposit address (1..8 randomized recipients). */
  async function handleGenerateDepositAddress() {
    if (busy) return;
    setStatus("");

    const refundInput = $<HTMLInputElement>("v2-refund-sol")?.value.trim() ?? "";
    if (refundInput) {
      const refErr = validateAssetAddress("SOL", refundInput);
      if (refErr) {
        setStatus(`Invalid optional Refund Solana address: ${refErr}`, true);
        return;
      }
    }

    const recCheck = collectAndValidateRecipients(solPubkey, refundInput);
    if (!recCheck.ok) {
      setDestHint(recCheck.message, true);
      setStatus(recCheck.message, true);
      return;
    }
    const recipients = recCheck.recipients;

    const parsed = parseInputBaseUnits();
    if (!parsed) {
      setStatus(`Enter a valid positive ${inputAsset} amount.`, true);
      return;
    }

    busy = true;
    setActionButtonsDisabled(true);

    try {
      setStatus(`Fetching live ${inputAsset} → Native USDC quote…`);
      const previewQuote = await fetchV2AllInQuote({
        solLamports: parsed.baseUnits,
        inputAsset,
        recipientCount: recipients.length,
        cfg,
      });
      lastQuote = previewQuote;
      renderQuotePreview(previewQuote);

      const chainCfg = cfg.chains[previewQuote.selection.chain];
      if (!chainCfg.exitRouterAddress || !chainCfg.shieldFactoryAddress) {
        throw new Error(`Contracts are not configured for ${chainCfg.label}.`);
      }
      if (!cfg.roflRelayUrls.length) {
        throw new Error("ROFL relay URL is not configured.");
      }

      if (splitWeights.length !== recipients.length) {
        splitWeights = sampleSplitWeights(recipients.length, splitMode);
      }
      const legAmountsUsdc = allocateRandomizedSplitUsdc(
        previewQuote.selection.trancheUsdc,
        splitWeights,
        minSplitLegUsdcForChain(chainCfg.key),
      );

      setStatus("Verifying attested Oasis ROFL enclave public key…");
      const enclave = await ensureEnclaveDiscovery();

      setStatus("Generating isolated ephemeral keys in RAM (0 TVL, no wallet popup)…");
      const transferIndex = nextV2TransferIndex();
      const ephemeral = await generateEphemeralV2TransferKeys(transferIndex, 1);
      const effectiveRefundSol = refundInput || ephemeral.ephemeralRefundSolAddress;

      const nowUnix = Math.floor(Date.now() / 1000);
      const legSchedule = sampleStaggeredLegSchedule(privacyLevel, recipients.length, nowUnix);
      const refundAfter = nowUnix + V2_REFUND_DELAY_SECS;

      const shieldParams: TrackBShieldParams = {
        npk: ephemeral.keys.npkHex,
        encryptedBundle: ephemeral.keys.shieldEncryptedBundle,
        shieldKey: ephemeral.keys.shieldKeyHex,
        recoveryAddr: ephemeral.keys.unshieldToOriginEoa.address,
        refundAfter,
        maxKeeperTipUsdc: previewQuote.selection.keeperTipUsdc,
      };
      setStatus(`Computing counterfactual ${chainCfg.label} ShieldForwarder address…`);
      const [predictedForwarder, liveTreeNumber] = await Promise.all([
        queryPredictedShieldForwarder(chainCfg, shieldParams),
        queryRailgunTreeNumber(chainCfg),
      ]);

      // Mint unique one-time Solana deposit address FIRST so we can seal it inside the encrypted
      // ROFL job payload for enclave-enforced 0-hop + 1-hop Solana origin screening before shielding.
      setStatus("Generating one-time Solana deposit address (valid 60 minutes)…");
      const depositQuote = await fetchNearIntentsExactInputQuote({
        dry: false,
        inputAsset,
        chain: chainCfg.key,
        amountBaseUnits: parsed.baseUnits,
        predictedForwarder,
        refundSolAddress: effectiveRefundSol,
        appFees: buildNearIntentsAppFees(cfg),
        validitySecs: V2_DEPOSIT_QUOTE_VALIDITY_SECS,
      });

      // Register sealed multi-wallet job (with bound solana_deposit_address) BEFORE showing deposit address
      const { jobIdHex } = await registerEnclaveJob({
        keys: ephemeral.keys,
        quote: previewQuote,
        enclave,
        recipients,
        legAmountsUsdc,
        legSchedule,
        predictedForwarder,
        liveTreeNumber,
        shieldParams,
        nowUnix,
        solanaDepositAddress: depositQuote.depositAddress,
      });

      // Keep recovery private keys strictly in RAM (only exported if user downloads a private backup)
      activeEphemeralRecovery = {
        ephemeral_seed_hex: ephemeral.ephemeralSeedHex,
        origin_recovery_eoa_address: ephemeral.keys.unshieldToOriginEoa.address,
        origin_recovery_eoa_private_key: ephemeral.keys.unshieldToOriginEoa.privateKey,
        exit_recovery_eoa_address: ephemeral.keys.exitRecoveryEoa.address,
        exit_recovery_eoa_private_key: ephemeral.keys.exitRecoveryEoa.privateKey,
        solana_refund_address: effectiveRefundSol,
        ...(refundInput ? {} : { ephemeral_solana_refund_secret_base58: ephemeral.ephemeralRefundSolSecretBase58 }),
      };

      const walletBLabel =
        recipients.length === 1
          ? recipients[0]
          : `${recipients[0]} (+${recipients.length - 1} randomized wallets)`;

      const rec: V2TransferRecord = {
        jobId: jobIdHex,
        transferIndex,
        chain: chainCfg.key,
        chainId: chainCfg.chainId,
        trancheUsd: previewQuote.selection.trancheUsd,
        trancheUsdc: previewQuote.selection.trancheUsdc.toString(),
        solAmountIn: depositQuote.amountInFormatted,
        inputAsset,
        fundingMode: "deposit_address",
        depositAddress: depositQuote.depositAddress,
        depositAmountFormatted: depositQuote.amountInFormatted,
        depositDeadlineUnix: depositQuote.deadlineUnix,
        depositStatus: "PENDING_DEPOSIT",
        walletA: refundInput ? `refund:${refundInput}` : "one-time-deposit-address",
        walletB: walletBLabel,
        privacyLevel,
        createdAtUnix: nowUnix,
        targetDwellUnix: legSchedule[0].notBeforeUnix,
        exitJitterSecs: legSchedule[0].exitJitterSecs,
        refundAfter,
        predictedForwarder,
        shieldFactoryAddress: chainCfg.shieldFactoryAddress,
        exitRouterAddress: chainCfg.exitRouterAddress,
        exitEoaAddress: ephemeral.keys.exitEoa.address,
        exitRecoveryEoaAddress: ephemeral.keys.exitRecoveryEoa.address,
        unshieldToOriginAddress: ephemeral.keys.unshieldToOriginEoa.address,
        roflAppId: enclave.roflAppId,
        enclaveX25519Pubkey: enclave.x25519PubkeyHex,
        sapphireQueueAddress: cfg.sapphireJobQueueAddress,
        leg1BridgeLabel: `NEAR Intents 1Click (FLEX · ${chainCfg.label})`,
        leg1TxSignature: "",
        status: "awaiting_deposit",
        shieldParams: {
          npk: shieldParams.npk,
          encryptedBundle: shieldParams.encryptedBundle,
          shieldKey: shieldParams.shieldKey,
          recoveryAddr: shieldParams.recoveryAddr,
          refundAfter: shieldParams.refundAfter,
          maxKeeperTipUsdc: shieldParams.maxKeeperTipUsdc.toString(),
        },
      };
      activeTransfer = rec;
      upsertV2Transfer(rec);
      renderConfirmationCard();
      setStatus(
        recipients.length === 1
          ? "One-time deposit address ready — send exact amount within 60 minutes (save your private backup before closing)."
          : `One-time deposit address ready for ${recipients.length} staggered wallets — send within 60 minutes.`,
      );
    } catch (e) {
      setStatus(e instanceof Error ? e.message : String(e), true);
    } finally {
      busy = false;
      setActionButtonsDisabled(false);
    }
  }

  /** Optional secondary flow: Pay directly with connected Solana wallet (1-sig deterministic keys, 1..8 wallets). */
  async function handleSendWithWalletConnect() {
    if (busy) return;
    setStatus("");

    const storeState = getSolanaWalletState();
    let wallet: StdWallet | null = storeState.wallet ?? deps.getSolWallet().wallet;
    let account: StdAccount | null = storeState.account ?? deps.getSolWallet().account;
    if (!wallet || !account) {
      setStatus("Select a Solana wallet to connect…");
      const connected = await deps.ensureSolConnected();
      const refreshed = getSolanaWalletState();
      wallet = connected?.wallet ?? refreshed.wallet ?? deps.getSolWallet().wallet;
      account = connected?.account ?? refreshed.account ?? deps.getSolWallet().account;
      if (!wallet || !account) {
        setStatus(
          refreshed.lastError || "Connect a Solana wallet or use Get Deposit Address above.",
          true,
        );
        return;
      }
    }

    const recCheck = collectAndValidateRecipients(account.address);
    if (!recCheck.ok) {
      setDestHint(recCheck.message, true);
      setStatus(recCheck.message, true);
      return;
    }
    const recipients = recCheck.recipients;

    const parsed = parseInputBaseUnits();
    if (!parsed) {
      setStatus(`Enter a valid positive ${inputAsset} amount.`, true);
      return;
    }

    busy = true;
    setActionButtonsDisabled(true);

    try {
      setStatus("Running pre-ingress compliance check on Wallet A…");
      const screenedWalletA = account.address;
      const enclaveScreenUrls = cfg.roflRelayUrls.map((u) => `${u.replace(/\/+$/, "")}/v1/screen`);
      const screening = await screenIngressWalletA(screenedWalletA, {
        complianceApiUrl: cfg.complianceApiUrl,
        fallbackComplianceApiUrls: enclaveScreenUrls,
      });
      if (!screening.allowed) {
        throw new Error(screening.reason || "Transfer blocked by pre-ingress compliance check.");
      }

      setStatus("Fetching live Native USDC tranche quote…");
      const initialQuote = await fetchV2AllInQuote({
        solLamports: parsed.baseUnits,
        inputAsset,
        recipientCount: recipients.length,
        cfg,
        walletA: account.address,
      });
      lastQuote = initialQuote;
      renderQuotePreview(initialQuote);

      const chainCfg = cfg.chains[initialQuote.selection.chain];
      if (!chainCfg.exitRouterAddress || !chainCfg.shieldFactoryAddress) {
        throw new Error(`Contracts are not configured for ${chainCfg.label}.`);
      }
      if (!cfg.roflRelayUrls.length) {
        throw new Error("ROFL relay URL is not configured.");
      }

      if (splitWeights.length !== recipients.length) {
        splitWeights = sampleSplitWeights(recipients.length, splitMode);
      }
      const legAmountsUsdc = allocateRandomizedSplitUsdc(
        initialQuote.selection.trancheUsdc,
        splitWeights,
        minSplitLegUsdcForChain(chainCfg.key),
      );

      setStatus("Verifying attested Oasis ROFL enclave public key…");
      const enclave = await ensureEnclaveDiscovery();

      const transferIndex = nextV2TransferIndex();
      setStatus(`Approve 1 signature in ${wallet.name || "your wallet"} to derive isolated private transfer keys…`);
      const keys = await requestV2TransferKeysFromSolanaWallet(
        wallet,
        account,
        transferIndex,
        1,
      );

      const nowUnix = Math.floor(Date.now() / 1000);
      const legSchedule = sampleStaggeredLegSchedule(privacyLevel, recipients.length, nowUnix);
      const refundAfter = nowUnix + V2_REFUND_DELAY_SECS;

      const shieldParams: TrackBShieldParams = {
        npk: keys.npkHex,
        encryptedBundle: keys.shieldEncryptedBundle,
        shieldKey: keys.shieldKeyHex,
        recoveryAddr: keys.unshieldToOriginEoa.address,
        refundAfter,
        maxKeeperTipUsdc: initialQuote.selection.keeperTipUsdc,
      };
      setStatus(`Computing counterfactual ${chainCfg.label} ShieldForwarder address…`);
      const [predictedForwarder, liveTreeNumber] = await Promise.all([
        queryPredictedShieldForwarder(chainCfg, shieldParams),
        queryRailgunTreeNumber(chainCfg),
      ]);

      setStatus(`Locking standardized Leg 1 ${inputAsset} → Native USDC bridge route…`);
      const liveQuote = await fetchV2AllInQuote({
        solLamports: parsed.baseUnits,
        inputAsset,
        recipientCount: recipients.length,
        cfg,
        walletA: account.address,
        predictedForwarder,
      });
      if (!liveQuote.leg1SolanaTxBytes) {
        throw new Error("Leg 1 bridge did not return a signable Solana transaction — try Get Deposit Address instead.");
      }

      const { jobIdHex } = await registerEnclaveJob({
        keys,
        quote: liveQuote,
        enclave,
        recipients,
        legAmountsUsdc,
        legSchedule,
        predictedForwarder,
        liveTreeNumber,
        shieldParams,
        nowUnix,
        solanaSourceWallet: account.address,
      });

      setStatus(`Enclave accepted job! Approve ${inputAsset} transfer in ${wallet.name || "your wallet"}…`);
      const leg1TxSigRaw = await signAndSend(
        wallet,
        account,
        liveQuote.leg1SolanaTxBytes,
        "solana:mainnet",
        deps.getSolanaRpc(),
      );
      const leg1TxSig = typeof leg1TxSigRaw === "string" ? leg1TxSigRaw : base58Encode(leg1TxSigRaw);

      activeEphemeralRecovery = undefined;
      const walletBLabel =
        recipients.length === 1
          ? recipients[0]
          : `${recipients[0]} (+${recipients.length - 1} randomized wallets)`;
      const rec: V2TransferRecord = {
        jobId: jobIdHex,
        transferIndex,
        chain: chainCfg.key,
        chainId: chainCfg.chainId,
        trancheUsd: liveQuote.selection.trancheUsd,
        trancheUsdc: liveQuote.selection.trancheUsdc.toString(),
        solAmountIn: parsed.rawText,
        inputAsset,
        fundingMode: "wallet_connect",
        screenedWalletA,
        walletA: account.address,
        walletB: walletBLabel,
        privacyLevel,
        createdAtUnix: nowUnix,
        targetDwellUnix: legSchedule[0].notBeforeUnix,
        exitJitterSecs: legSchedule[0].exitJitterSecs,
        refundAfter,
        predictedForwarder,
        shieldFactoryAddress: chainCfg.shieldFactoryAddress,
        exitRouterAddress: chainCfg.exitRouterAddress,
        exitEoaAddress: keys.exitEoa.address,
        exitRecoveryEoaAddress: keys.exitRecoveryEoa.address,
        unshieldToOriginAddress: keys.unshieldToOriginEoa.address,
        roflAppId: enclave.roflAppId,
        enclaveX25519Pubkey: enclave.x25519PubkeyHex,
        sapphireQueueAddress: cfg.sapphireJobQueueAddress,
        leg1BridgeLabel: liveQuote.leg1BridgeLabel,
        leg1TxSignature: leg1TxSig,
        status: "queued",
        shieldParams: {
          npk: shieldParams.npk,
          encryptedBundle: shieldParams.encryptedBundle,
          shieldKey: shieldParams.shieldKey,
          recoveryAddr: shieldParams.recoveryAddr,
          refundAfter: shieldParams.refundAfter,
          maxKeeperTipUsdc: shieldParams.maxKeeperTipUsdc.toString(),
        },
      };
      activeTransfer = rec;
      upsertV2Transfer(rec);
      renderConfirmationCard();
      setStatus("Transfer queued — safe to close this tab.");
    } catch (e) {
      setStatus(e instanceof Error ? e.message : String(e), true);
    } finally {
      busy = false;
      setActionButtonsDisabled(false);
    }
  }

  async function handleSelfSweepRecovery() {
    const outEl = $("v2-recovery-status");
    if (!outEl) return;
    const storeState = getSolanaWalletState();
    let wallet = storeState.wallet ?? deps.getSolWallet().wallet;
    let account = storeState.account ?? deps.getSolWallet().account;
    if (!wallet || !account) {
      outEl.textContent = "Connect Solana Wallet A first to re-derive your recovery keys.";
      outEl.classList.add("bad");
      const connected = await deps.ensureSolConnected();
      wallet = connected?.wallet ?? getSolanaWalletState().wallet;
      account = connected?.account ?? getSolanaWalletState().account;
      if (!wallet || !account) return;
    }
    const idxRaw = Number($<HTMLInputElement>("v2-rec-index")?.value || "0");
    if (!Number.isInteger(idxRaw) || idxRaw < 0) {
      outEl.textContent = "Enter a valid non-negative transfer index.";
      outEl.classList.add("bad");
      return;
    }
    try {
      outEl.classList.remove("bad");
      outEl.textContent = "Approve signature in your wallet to deterministically re-derive recovery addresses…";
      const keys = await requestV2TransferKeysFromSolanaWallet(wallet, account, idxRaw);
      const matching = loadV2Transfers().find((t) => t.transferIndex === idxRaw);
      let extra = "";
      if (matching?.shieldParams) {
        const calldata = encodeEmergencyRefundCalldata({
          npk: matching.shieldParams.npk,
          encryptedBundle: matching.shieldParams.encryptedBundle,
          shieldKey: matching.shieldParams.shieldKey,
          recoveryAddr: matching.shieldParams.recoveryAddr,
          refundAfter: matching.shieldParams.refundAfter,
          maxKeeperTipUsdc: BigInt(matching.shieldParams.maxKeeperTipUsdc),
        });
        const unlockIso = new Date(matching.refundAfter * 1000).toISOString();
        extra = ` · 24h emergencyRefund unlocks ${unlockIso} · calldata ${fmtShortHex(calldata, 14, 10)}`;
      }
      outEl.textContent = `Transfer #${idxRaw} recovered · Origin Recovery EOA: ${keys.unshieldToOriginEoa.address} · Mayan Refund EOA: ${keys.exitRecoveryEoa.address}${extra}`;
    } catch (e) {
      outEl.textContent = e instanceof Error ? e.message : String(e);
      outEl.classList.add("bad");
    }
  }

  function setPrivacyLevel(level: V2PrivacyLevel) {
    privacyLevel = level;
    $("v2-privacy-standard")?.setAttribute("aria-pressed", String(level === "standard"));
    $("v2-privacy-deep")?.setAttribute("aria-pressed", String(level === "deep"));
    if (lastQuote) renderQuotePreview(lastQuote);
  }

  function setActiveRail(rail: "v2" | "zk" | "monero") {
    activeRail = rail;
    const isV2 = rail === "v2";
    const isZk = rail === "zk";
    const isXmr = rail === "monero";
    $("rail-opt-v2")?.setAttribute("aria-pressed", String(isV2));
    $("rail-opt-zk")?.setAttribute("aria-pressed", String(isZk));
    $("rail-opt-monero")?.setAttribute("aria-pressed", String(isXmr));
    const v2Panel = $("v2-route-panel");
    const zkPanel = $("zk-route-panel");
    const xmrPanel = $("xmr-route-panel");
    if (v2Panel) v2Panel.hidden = !isV2;
    if (zkPanel) zkPanel.hidden = !isZk;
    if (xmrPanel) xmrPanel.hidden = !isXmr;
    const v2Header = $("v2-header-status");
    const legacyRails = $("rails");
    if (v2Header) v2Header.hidden = isXmr;
    if (legacyRails) legacyRails.hidden = !isXmr;
    deps.onRailChanged?.(rail);
    if (isV2) {
      void refreshQuoteNow();
      void ensureEnclaveDiscovery().catch(() => renderEnclaveDetails(null));
    }
  }

  // Bind Rail selector pill for One-Click v2
  $("rail-opt-v2")?.addEventListener("click", () => setActiveRail("v2"));
  $("rail-opt-zk")?.addEventListener("click", () => setActiveRail("zk"));
  $("rail-opt-monero")?.addEventListener("click", () => setActiveRail("monero"));

  // Bind SOL / USDC toggle & quick tier chips
  $("v2-asset-sol")?.addEventListener("click", () => setInputAsset("SOL"));
  $("v2-asset-usdc")?.addEventListener("click", () => setInputAsset("USDC"));
  $("v2-tier-chips")
    ?.querySelectorAll<HTMLButtonElement>("button[data-tier-usd]")
    .forEach((btn) => {
      btn.addEventListener("click", () => {
        const tier = Number(btn.dataset.tierUsd || "0");
        if (tier >= 25) void applyQuickTierChip(tier);
      });
    });

  // Bind primary & secondary action controls + multi-wallet randomized split controls
  $("v2-amount")?.addEventListener("input", scheduleQuoteRefresh);
  $("v2-dest")?.addEventListener("input", () => {
    validateRecipientInput();
  });
  $("v2-add-dest")?.addEventListener("click", () => addRecipientRow());
  $("v2-bulk-toggle")?.addEventListener("click", () => {
    const box = $("v2-bulk-box");
    if (box) box.hidden = !box.hidden;
  });
  $("v2-bulk-apply")?.addEventListener("click", () => {
    const ta = $<HTMLTextAreaElement>("v2-bulk-textarea");
    if (ta) applyBulkRecipientPaste(ta.value);
  });
  $("v2-bulk-cancel")?.addEventListener("click", () => {
    const box = $("v2-bulk-box");
    if (box) box.hidden = true;
  });
  $("v2-split-rand")?.addEventListener("click", () => {
    splitMode = "randomized";
    splitWeights = sampleSplitWeights(Math.max(1, getRecipientInputs().length), splitMode);
    syncSplitUi();
  });
  $("v2-split-equal")?.addEventListener("click", () => {
    splitMode = "equal";
    splitWeights = sampleSplitWeights(Math.max(1, getRecipientInputs().length), splitMode);
    syncSplitUi();
  });
  $("v2-reroll-split")?.addEventListener("click", () => {
    splitMode = "randomized";
    splitWeights = sampleSplitWeights(Math.max(1, getRecipientInputs().length), "randomized");
    syncSplitUi();
  });
  $("v2-privacy-standard")?.addEventListener("click", () => setPrivacyLevel("standard"));
  $("v2-privacy-deep")?.addEventListener("click", () => setPrivacyLevel("deep"));
  $("v2-deposit-btn")?.addEventListener("click", () => void handleGenerateDepositAddress());
  $("v2-send-btn")?.addEventListener("click", () => void handleSendWithWalletConnect());

  // Bind Deposit Copy buttons
  $("v2-copy-amount")?.addEventListener("click", () => {
    const val = activeTransfer?.depositAmountFormatted || activeTransfer?.solAmountIn || "";
    void copyTextWithFeedback($<HTMLButtonElement>("v2-copy-amount"), val);
  });
  $("v2-copy-addr")?.addEventListener("click", () => {
    const val = activeTransfer?.depositAddress || "";
    void copyTextWithFeedback($<HTMLButtonElement>("v2-copy-addr"), val);
  });

  // Bind Confirmation card & Compliance Receipt actions
  $("v2-download-receipt")?.addEventListener("click", () => {
    if (!activeTransfer) return;
    downloadComplianceReceipt(activeTransfer);
  });
  $("v2-private-backup")?.addEventListener("click", () => {
    if (activeTransfer && activeEphemeralRecovery) downloadPrivateBackup(activeTransfer, activeEphemeralRecovery);
  });
  $("v2-toggle-summary")?.addEventListener("click", () => {
    const pre = $("v2-receipt-pre");
    if (!pre || !activeTransfer) return;
    pre.hidden = !pre.hidden;
    if (!pre.hidden) {
      pre.textContent = formatComplianceReceiptSummary(buildComplianceReceipt(activeTransfer));
    }
  });
  $("v2-refresh-status")?.addEventListener("click", () => void pollActiveTransferStatus());

  // Bind Self-Sweep Recovery drawer actions
  $("v2-rec-rederive")?.addEventListener("click", () => void handleSelfSweepRecovery());
  $("v2-rec-open-v1")?.addEventListener("click", () => deps.openV1VaultRecovery());

  // How It Works + Live Status & Verification + Terms of Use modals (zero innerHTML — pure DOM textContent)
  const howDialog = document.getElementById("how-dialog") as HTMLDialogElement | null;
  const verifyDialog = document.getElementById("verify-dialog") as HTMLDialogElement | null;
  const termsDialog = document.getElementById("terms-dialog") as HTMLDialogElement | null;

  function appendVerifyRow(container: HTMLElement, label: string, value: string, cls?: string) {
    const row = document.createElement("div");
    row.className = "row";
    const span = document.createElement("span");
    span.textContent = label;
    const val = document.createElement("strong");
    val.className = cls ? `mono ${cls}` : "mono";
    val.textContent = value;
    row.append(span, val);
    container.appendChild(row);
  }

  async function runLiveStatusVerification() {
    const rowsEl = $("verify-live-rows");
    const btn = $<HTMLButtonElement>("verify-recheck-btn");
    if (!rowsEl) return;
    rowsEl.replaceChildren();
    appendVerifyRow(rowsEl, "Probing live Intel TDX replicas & Sapphire…", "checking");
    if (btn) btn.disabled = true;

    try {
      const replicaChecks = await Promise.all(
        cfg.roflRelayUrls.map(async (rawUrl, idx) => {
          const base = rawUrl.replace(/\/+$/, "");
          const t0 = performance.now();
          try {
            const res = await fetch(`${base}/health`, {
              cache: "no-store",
              credentials: "omit",
              signal: AbortSignal.timeout(8_000),
            });
            const ms = Math.round(performance.now() - t0);
            if (!res.ok) return { idx, ok: false, ms, pubkey: "" };
            const body = (await res.json()) as { status?: string; neat_x25519_pubkey?: string };
            return {
              idx,
              ok: body.status === "ok" && typeof body.neat_x25519_pubkey === "string",
              ms,
              pubkey: (body.neat_x25519_pubkey || "").toLowerCase(),
            };
          } catch {
            return { idx, ok: false, ms: Math.round(performance.now() - t0), pubkey: "" };
          }
        }),
      );

      let pendingText = "unreachable";
      let pendingOk = false;
      try {
        // v2.5.1+ silent zero-leak NeatJobQueue auth-gates pendingCount(bytes32) so queue depth
        // cannot be scraped by third parties; probe isReadAuthInitialized() (0x5d2202e2) first.
        const authRes = await fetch(cfg.sapphireRpcUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_call",
            params: [{ to: cfg.sapphireJobQueueAddress, data: "0x5d2202e2" }, "latest"],
          }),
          cache: "no-store",
          credentials: "omit",
          signal: AbortSignal.timeout(8_000),
        });
        if (authRes.ok) {
          const j = (await authRes.json()) as { result?: string };
          if (typeof j.result === "string" && j.result.startsWith("0x") && j.result.length >= 66) {
            const armed = BigInt(j.result) === 1n;
            pendingText = armed ? "Zero-Leak (Auth-Gated)" : "Initializing";
            pendingOk = armed;
          }
        }
        if (!pendingOk) {
          // Legacy v2.4 fallback: 0-arg pendingCount()
          const rpcRes = await fetch(cfg.sapphireRpcUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              method: "eth_call",
              params: [{ to: cfg.sapphireJobQueueAddress, data: "0xea70b4af" }, "latest"],
            }),
            cache: "no-store",
            credentials: "omit",
            signal: AbortSignal.timeout(8_000),
          });
          if (rpcRes.ok) {
            const j = (await rpcRes.json()) as { result?: string };
            if (typeof j.result === "string" && j.result.startsWith("0x") && j.result.length >= 66) {
              pendingText = `${BigInt(j.result).toString()} pending`;
              pendingOk = true;
            }
          }
        }
      } catch {
        // leave unreachable
      }

      let sapphirePubkey = "";
      try {
        const meta = await ensureEnclaveDiscovery();
        sapphirePubkey = meta.x25519PubkeyHex.toLowerCase();
      } catch {
        // leave empty
      }

      rowsEl.replaceChildren();
      for (const rc of replicaChecks) {
        appendVerifyRow(
          rowsEl,
          `TDX Replica ${rc.idx === 0 ? "0 (m369)" : "1 (m370)"}`,
          rc.ok ? `ONLINE · ${rc.ms} ms` : "OFFLINE",
          rc.ok ? "ok" : "bad",
        );
      }

      const livePubs = replicaChecks.filter((r) => r.ok && r.pubkey).map((r) => r.pubkey);
      const allAgree =
        livePubs.length > 0 &&
        livePubs.every((p) => p === livePubs[0]) &&
        (!sapphirePubkey || sapphirePubkey === livePubs[0]);
      appendVerifyRow(
        rowsEl,
        "On-Chain ↔ Enclave Key Match",
        allAgree ? `MATCHED (${fmtShortHex(livePubs[0], 8, 6)})` : "UNVERIFIED",
        allAgree ? "ok" : "bad",
      );
      appendVerifyRow(
        rowsEl,
        "Sapphire NeatJobQueue",
        pendingOk ? `ONLINE · ${pendingText}` : pendingText,
        pendingOk ? "ok" : "bad",
      );
      const xEl = $("verify-x25519-val");
      if (xEl && livePubs[0]) xEl.textContent = fmtShortHex(livePubs[0], 10, 8);

      const burnedEl = $("verify-neat-burned-val");
      if (burnedEl) {
        try {
          const supRes = await fetch("/api/neat-supply", {
            cache: "no-store",
            credentials: "omit",
            signal: AbortSignal.timeout(8_000),
          });
          if (supRes.ok) {
            const sj = (await supRes.json()) as { burned?: number };
            if (typeof sj.burned === "number" && Number.isFinite(sj.burned)) {
              burnedEl.textContent = `${sj.burned.toLocaleString("en-US", { maximumFractionDigits: 2 })} $Neat`;
            } else {
              burnedEl.textContent = "See Solscan ↗";
            }
          } else {
            burnedEl.textContent = "See Solscan ↗";
          }
        } catch {
          burnedEl.textContent = "See Solscan ↗";
        }
      }
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function openHowModal() {
    if (!howDialog) return;
    if (!howDialog.open) howDialog.showModal();
  }

  function openVerifyModal() {
    if (!verifyDialog) return;
    if (!verifyDialog.open) verifyDialog.showModal();
    void runLiveStatusVerification();
  }

  function openTermsModal() {
    if (!termsDialog) return;
    if (!termsDialog.open) termsDialog.showModal();
  }

  // Wire header "XMR Vault" button + live BasicSwap DEX Native XMR Atomic Swap estimator & PQ execution inside #xmr-vault-panel
  let xmrAtomicDir: XmrSwapDirection = "sol_to_xmr";
  let cachedXmrOrderbook: BasicSwapOrderbookSnapshot | null = null;
  let cachedXmrPrices: XmrVaultBridgePrices | null = null;
  let lastXmrQuote: XmrAtomicSwapQuote | null = null;
  let cachedXmrEnclaveHealth: XmrEnclaveHealth | null = null;
  let activeXmrJob: SubmittedXmrSwapJob | null = null;
  let xmrJobPollTimer: number | undefined;
  let xmrOrderbookFetchedAt = 0;

  function syncXmrActionButton() {
    const btn = $<HTMLButtonElement>("xmr-start-swap-btn");
    const destWrap = $("xmr-inline-dest-wrap");
    if (!btn) return;
    if (destWrap) destWrap.hidden = xmrAtomicDir !== "sol_to_xmr";
    const quantumOn = Boolean(($("xmr-quantum-shield") as HTMLInputElement | null)?.checked);
    if (xmrAtomicDir === "sol_to_xmr") {
      if (quantumOn) {
        btn.disabled = true;
        btn.textContent = "Quantum Shield barrier — coming next";
      } else if (!cfg.xmrRoflRelayUrl) {
        btn.disabled = true;
        btn.textContent = "Monero enclave connecting…";
      } else {
        btn.disabled = false;
        btn.textContent = "Start Native XMR Swap";
      }
    } else if (xmrAtomicDir === "sol_xmr_sol") {
      btn.disabled = true;
      btn.textContent = "SOL → XMR → SOL (Mode B Churn) — Deploying Next";
    } else {
      btn.disabled = true;
      btn.textContent = "XMR → SOL — Coming Soon";
    }
  }

  async function refreshXmrAtomicQuote(forceReload = false) {
    const outEl = $("xmr-atomic-out");
    const routeEl = $("xmr-atomic-route");
    const depthEl = $("xmr-atomic-depth");
    const metaEl = $("xmr-atomic-meta");
    const amtInput = $("xmr-atomic-amount") as HTMLInputElement | null;
    if (!outEl || !routeEl || !amtInput) return;
    const usdEl = $("xmr-atomic-out-usd");
    // Status strings render smaller than the crisp numeric quote; USD sub-line only for real quotes.
    const setOutStatus = (msg: string) => {
      outEl.textContent = msg;
      outEl.dataset.state = "status";
      if (usdEl) usdEl.textContent = "";
    };

    const amt = Number(amtInput.value.trim());
    if (!Number.isFinite(amt) || amt <= 0) {
      setOutStatus("Enter a positive amount");
      routeEl.textContent = "—";
      return;
    }

    try {
      const stale = Date.now() - xmrOrderbookFetchedAt > 30_000;
      if (forceReload || !cachedXmrOrderbook || !cachedXmrPrices || stale) {
        setOutStatus("Fetching live BasicSwap book…");
        const [ob, prices] = await Promise.all([
          fetchBasicSwapOrderbook(),
          fetchXmrBridgePrices(),
        ]);
        cachedXmrOrderbook = ob;
        cachedXmrPrices = prices;
        xmrOrderbookFetchedAt = Date.now();
      }

      const quantumCheckbox = $("xmr-quantum-shield") as HTMLInputElement | null;
      const quantumShielded = Boolean(quantumCheckbox?.checked) && xmrAtomicDir !== "xmr_to_sol";

      const quote = computeBestXmrAtomicSwapQuote({
        direction: xmrAtomicDir,
        amount: amt,
        orderbook: cachedXmrOrderbook,
        prices: cachedXmrPrices,
        appFeeBps: cfg.leg1AppFeeBps,
        quantumShielded,
      });

      if (!quote) {
        lastXmrQuote = null;
        setOutStatus("No auto-accept match for this size");
        routeEl.textContent = "Try $25–$10,000 size";
        return;
      }
      lastXmrQuote = quote;

      const fmtMoney = (v: number) =>
        v >= 1_000_000
          ? `$${(v / 1_000_000).toFixed(2)}M`
          : v >= 1_000
            ? `$${(v / 1_000).toFixed(1)}k`
            : `$${v.toFixed(0)}`;

      outEl.textContent = quote.outputAmount.toFixed(4);
      outEl.dataset.state = "quote";
      if (usdEl) usdEl.textContent = `≈ $${quote.outputUsd.toFixed(2)}`;
      const outTok = $("xmr-atomic-out-token");
      if (outTok) outTok.textContent = quote.outputSymbol;
      routeEl.textContent = quote.routeLabel;
      if (depthEl) {
        depthEl.textContent = `${fmtMoney(quote.totalOrderbookDepthUsd)} P2P depth`;
      }
      if (metaEl) {
        const neatFeePct = (quote.neatAppFeeBps / 100).toFixed(2);
        const pqNote = quote.quantumShielded ? ` + ${(quote.quantumShieldFeeBps / 100).toFixed(2)}% Quantum ZK` : "";
        const modeBNote =
          quote.direction === "sol_xmr_sol"
            ? ` · k≥${XMR_MODE_B_MIN_ANONYMITY_SET} gate · ~${Math.round(quote.estimatedMinutes / 60)}h dwell`
            : ` · ~${quote.estimatedMinutes}m`;
        metaEl.textContent = `${neatFeePct}% Neat (50% $Neat burn)${pqNote} · 0% BasicSwap DEX · ~$${quote.effectiveXmrUsd.toFixed(2)}/XMR${modeBNote}`;
      }
    } catch {
      setOutStatus("Orderbook temporarily unreachable");
      routeEl.textContent = "Retry shortly";
    }
  }

  // Wire Hidden Settings Monero Address (client-side Session RAM or AES-256-GCM 12+ char passphrase; never sent to Neat)
  let xmrSettingsStorageMode: "session" | "encrypted" = "session";
  let xmrSettingsRevealed = false;

  function syncHiddenXmrSettingsUi(statusOverride?: string) {
    const statusEl = $("s-xmr-status");
    const vaultSavedEl = $("xmr-vault-saved-addr");
    const unlockBtn = $("s-xmr-unlock-btn");
    const lockBtn = $("s-xmr-lock-btn");
    const revealBtn = $("s-xmr-reveal-btn");
    const clearBtn = $("s-xmr-clear-btn");
    const passWrap = $("s-xmr-pass-wrap");
    const badgeEl = $("s-xmr-hidden-badge");

    const activeAddr = getSessionHiddenXmrAddress();
    const encRecord = loadEncryptedHiddenXmrRecord();

    if (passWrap) {
      passWrap.hidden = xmrSettingsStorageMode !== "encrypted" && !(encRecord && !activeAddr);
    }
    if (activeAddr) {
      const v = validateMainnetMoneroAddress(activeAddr);
      const masked = v.ok ? `${v.masked} [chk ${v.fingerprint}]` : `${activeAddr.slice(0, 4)}…${activeAddr.slice(-4)}`;
      if (vaultSavedEl) vaultSavedEl.textContent = `${masked} · hidden`;
      if (badgeEl) badgeEl.textContent = encRecord ? "AES-256-GCM Locked" : "Session RAM";
      if (statusEl) {
        statusEl.textContent =
          statusOverride ??
          (xmrSettingsRevealed ? activeAddr : `Saved (${encRecord ? "encrypted + unlocked" : "session RAM"}): ${masked}`);
      }
      if (unlockBtn) unlockBtn.hidden = true;
      if (lockBtn) lockBtn.hidden = !encRecord;
      if (revealBtn) {
        revealBtn.hidden = false;
        revealBtn.textContent = xmrSettingsRevealed ? "Hide" : "Reveal";
      }
      if (clearBtn) clearBtn.hidden = false;
    } else if (encRecord) {
      if (vaultSavedEl) vaultSavedEl.textContent = `Encrypted [chk ${encRecord.fingerprint}] · unlock in Settings`;
      if (badgeEl) badgeEl.textContent = "Encrypted (Locked)";
      if (statusEl) {
        statusEl.textContent =
          statusOverride ??
          `Encrypted Monero ${encRecord.kind} saved [chk ${encRecord.fingerprint}]. Enter passphrase to unlock.`;
      }
      if (unlockBtn) unlockBtn.hidden = false;
      if (lockBtn) lockBtn.hidden = true;
      if (revealBtn) revealBtn.hidden = true;
      if (clearBtn) clearBtn.hidden = false;
    } else {
      if (vaultSavedEl) vaultSavedEl.textContent = "Not set";
      if (badgeEl) badgeEl.textContent = "Hidden from Neat";
      if (statusEl) statusEl.textContent = statusOverride ?? "No private XMR address set.";
      if (unlockBtn) unlockBtn.hidden = true;
      if (lockBtn) lockBtn.hidden = true;
      if (revealBtn) revealBtn.hidden = true;
      if (clearBtn) clearBtn.hidden = true;
    }
  }

  $("s-xmr-mode-session")?.addEventListener("click", () => {
    xmrSettingsStorageMode = "session";
    $("s-xmr-mode-session")?.setAttribute("aria-pressed", "true");
    $("s-xmr-mode-encrypted")?.setAttribute("aria-pressed", "false");
    syncHiddenXmrSettingsUi();
  });
  $("s-xmr-mode-encrypted")?.addEventListener("click", () => {
    xmrSettingsStorageMode = "encrypted";
    $("s-xmr-mode-session")?.setAttribute("aria-pressed", "false");
    $("s-xmr-mode-encrypted")?.setAttribute("aria-pressed", "true");
    syncHiddenXmrSettingsUi();
  });
  $("s-xmr-save-btn")?.addEventListener("click", async () => {
    const addrInput = $("s-xmr-addr-input") as HTMLInputElement | null;
    const passInput = $("s-xmr-passphrase") as HTMLInputElement | null;
    const rawAddr = addrInput?.value.trim() || "";
    const checked = validateMainnetMoneroAddress(rawAddr);
    if (!checked.ok) {
      syncHiddenXmrSettingsUi(checked.error);
      return;
    }
    try {
      if (xmrSettingsStorageMode === "encrypted") {
        const pass = passInput?.value || "";
        const rec = await encryptHiddenXmrAddressWithPassphrase(checked.address, pass);
        saveEncryptedHiddenXmrRecord(rec);
        setSessionHiddenXmrAddress(checked.address);
        if (passInput) passInput.value = "";
      } else {
        clearHiddenXmrAddress();
        setSessionHiddenXmrAddress(checked.address);
      }
      if (addrInput) addrInput.value = "";
      xmrSettingsRevealed = false;
      syncHiddenXmrSettingsUi(
        `Saved ${checked.masked} [chk ${checked.fingerprint}] strictly client-side (never sent to Neat).`,
      );
    } catch (e) {
      syncHiddenXmrSettingsUi(e instanceof Error ? e.message : "Failed to encrypt Monero address.");
    }
  });
  $("s-xmr-unlock-btn")?.addEventListener("click", async () => {
    const rec = loadEncryptedHiddenXmrRecord();
    const passInput = $("s-xmr-passphrase") as HTMLInputElement | null;
    if (!rec || !passInput) return;
    try {
      const addr = await decryptHiddenXmrAddressWithPassphrase(rec, passInput.value);
      setSessionHiddenXmrAddress(addr);
      passInput.value = "";
      xmrSettingsRevealed = false;
      syncHiddenXmrSettingsUi();
    } catch {
      syncHiddenXmrSettingsUi("Wrong passphrase — could not decrypt saved Monero address.");
    }
  });
  $("s-xmr-lock-btn")?.addEventListener("click", () => {
    lockSessionHiddenXmrAddress();
    xmrSettingsRevealed = false;
    syncHiddenXmrSettingsUi("Locked hidden Monero address (wiped from session RAM; encrypted vault retained).");
  });
  $("s-xmr-reveal-btn")?.addEventListener("click", () => {
    xmrSettingsRevealed = !xmrSettingsRevealed;
    syncHiddenXmrSettingsUi();
  });
  $("s-xmr-clear-btn")?.addEventListener("click", () => {
    clearHiddenXmrAddress();
    xmrSettingsRevealed = false;
    syncHiddenXmrSettingsUi("Cleared hidden Monero address from browser memory & storage.");
  });
  $("xmr-open-settings-btn")?.addEventListener("click", () => {
    const walletDlg = $("wallet-card") as HTMLDialogElement | null;
    walletDlg?.close();
    const settingsDlg = $("settings-card") as HTMLDialogElement | null;
    if (settingsDlg && !settingsDlg.open) settingsDlg.showModal();
    syncHiddenXmrSettingsUi();
  });

  function setXmrDirUi(dir: XmrSwapDirection) {
    xmrAtomicDir = dir;
    $("xmr-dir-buy")?.setAttribute("aria-pressed", String(dir === "sol_to_xmr"));
    $("xmr-dir-sell")?.setAttribute("aria-pressed", String(dir === "xmr_to_sol"));
    $("xmr-dir-route")?.setAttribute("aria-pressed", String(dir === "sol_xmr_sol"));
    const lbl = $("xmr-atomic-amt-label");
    if (lbl) lbl.textContent = "You send";
    const tok = $("xmr-atomic-token");
    if (tok) tok.textContent = dir === "xmr_to_sol" ? "XMR" : "SOL";
    const outTok = $("xmr-atomic-out-token");
    if (outTok) outTok.textContent = dir === "sol_to_xmr" ? "XMR" : "SOL";
    const inp = $("xmr-atomic-amount") as HTMLInputElement | null;
    if (inp) {
      if (dir === "xmr_to_sol" && Number(inp.value) >= 2) inp.value = "0.5";
      if (dir !== "xmr_to_sol" && Number(inp.value) < 1) inp.value = "5";
    }
    const qWrap = $("xmr-quantum-wrap");
    if (qWrap) qWrap.hidden = dir === "xmr_to_sol";
    syncXmrActionButton();
    void refreshXmrAtomicQuote(false);
  }

  async function refreshActiveXmrJobStatus() {
    if (!activeXmrJob || !cfg.xmrRoflRelayUrl) return;
    const pill = $("xmr-job-stage-pill");
    try {
      const st = await pollXmrJobStatus(cfg.xmrRoflRelayUrl, activeXmrJob.jobId);
      if (pill) {
        const walNote = st.walEpoch > 0 ? ` · WAL epoch ${st.walEpoch}` : "";
        pill.textContent = `${formatXmrStageLabel(st.stage)}${walNote}`;
      }
      if (st.status === "completed" || st.status === "aborted_to_origin") {
        if (xmrJobPollTimer !== undefined) {
          window.clearInterval(xmrJobPollTimer);
          xmrJobPollTimer = undefined;
        }
      }
    } catch {
      // transient poll failure; retry on next tick
    }
  }

  function downloadXmrRecoveryKey(job: SubmittedXmrSwapJob) {
    const blob = new Blob([JSON.stringify(job.recovery, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `neat-xmr-pq-recovery-${job.jobId.slice(2, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const XMR_ACTIVE_JOB_SESSION_KEY = "neat_xmr_active_job_v1";
  let xmrBackupConfirmed = false;
  let lastDecryptedXmrWalJson = "";

  function persistActiveXmrJobSession(job: SubmittedXmrSwapJob | null, amt?: number) {
    try {
      if (!job) {
        sessionStorage.removeItem(XMR_ACTIVE_JOB_SESSION_KEY);
      } else {
        sessionStorage.setItem(
          XMR_ACTIVE_JOB_SESSION_KEY,
          JSON.stringify({ job, amt: amt ?? 0, backupConfirmed: xmrBackupConfirmed }),
        );
      }
    } catch {
      // sessionStorage unavailable
    }
  }

  function renderActiveXmrJobBox(submitted: SubmittedXmrSwapJob, amt: number, backupConfirmed: boolean) {
    xmrBackupConfirmed = backupConfirmed;
    const activeBox = $("xmr-active-swap");
    if (activeBox) activeBox.hidden = false;
    const gateEl = $("xmr-backup-gate");
    const revealEl = $("xmr-deposit-reveal");
    const confirmBtn = $<HTMLButtonElement>("xmr-gate-confirm-btn");
    if (gateEl) gateEl.hidden = backupConfirmed;
    if (revealEl) revealEl.hidden = !backupConfirmed;
    if (confirmBtn) confirmBtn.disabled = !backupConfirmed;

    const addrEl = $("xmr-job-deposit-addr");
    if (addrEl) addrEl.textContent = submitted.jobSolIngressAddr;
    const qrEl = $("xmr-job-deposit-qr");
    if (qrEl) renderSafeQrSvg(qrEl, submitted.jobSolIngressAddr);
    const promptEl = $("xmr-job-amount-prompt");
    if (promptEl) {
      const amtLabel = amt > 0 ? `${amt} SOL` : "SOL";
      promptEl.textContent = `Send ${amtLabel} from a self-custody Solana wallet (Phantom, Solflare, Backpack, hardware — NOT an exchange hot wallet) to this one-time enclave address (${submitted.recovery.preferredBridgeCoin} → BasicSwap Native XMR):`;
    }
    const idEl = $("xmr-job-id-val");
    if (idEl) idEl.textContent = `${submitted.jobId.slice(0, 14)}…${submitted.jobId.slice(-8)}`;
    const proofEl = $("xmr-job-pq-proof");
    if (proofEl) {
      proofEl.textContent = `Sapphire ${cfg.sapphireXmrJobQueueAddress.slice(0, 8)}…${cfg.sapphireXmrJobQueueAddress.slice(-6)} · Verified`;
    }
    const pillEl = $("xmr-job-stage-pill");
    if (pillEl) pillEl.textContent = "Awaiting SOL deposit";
  }

  $("xmr-gate-download-btn")?.addEventListener("click", () => {
    if (!activeXmrJob) return;
    downloadXmrRecoveryKey(activeXmrJob);
    const confirmBtn = $<HTMLButtonElement>("xmr-gate-confirm-btn");
    if (confirmBtn) confirmBtn.disabled = false;
    const statusEl = $("xmr-atomic-status");
    if (statusEl) {
      statusEl.textContent = "Recovery key downloaded! Confirm backup to reveal your one-time SOL deposit address.";
    }
  });
  $("xmr-gate-confirm-btn")?.addEventListener("click", () => {
    if (!activeXmrJob) return;
    xmrBackupConfirmed = true;
    const gateEl = $("xmr-backup-gate");
    const revealEl = $("xmr-deposit-reveal");
    if (gateEl) gateEl.hidden = true;
    if (revealEl) revealEl.hidden = false;
    const amt = Number(($("xmr-atomic-amount") as HTMLInputElement | null)?.value.trim() || "0");
    persistActiveXmrJobSession(activeXmrJob, amt);
    const statusEl = $("xmr-atomic-status");
    if (statusEl) {
      statusEl.textContent = "Backup confirmed — send SOL to the one-time enclave deposit address above.";
    }
  });

  $("xmr-start-swap-btn")?.addEventListener("click", async () => {
    const btn = $<HTMLButtonElement>("xmr-start-swap-btn");
    const statusEl = $("xmr-atomic-status");
    const amtInput = $("xmr-atomic-amount") as HTMLInputElement | null;
    const inlineDest = $("xmr-inline-dest") as HTMLInputElement | null;
    if (!btn || !cfg.xmrRoflRelayUrl) return;

    const amt = Number(amtInput?.value.trim() || "");
    if (!Number.isFinite(amt) || amt <= 0) {
      if (statusEl) statusEl.textContent = "Enter a positive SOL amount.";
      return;
    }
    if (amt < 0.25) {
      if (statusEl) statusEl.textContent = "Minimum SOL → Native XMR swap is 0.25 SOL (~$15) to clear live BasicSwap P2P maker minimums.";
      return;
    }
    // Revalidate active quote matches exact current input amount (fixes P1-7 / Codex H9!)
    if (!lastXmrQuote || lastXmrQuote.direction !== "sol_to_xmr" || Math.abs(lastXmrQuote.inputAmount - amt) > 1e-9) {
      await refreshXmrAtomicQuote(false);
    }
    if (!lastXmrQuote || lastXmrQuote.direction !== "sol_to_xmr" || Math.abs(lastXmrQuote.inputAmount - amt) > 1e-9) {
      if (statusEl) statusEl.textContent = "No live auto-accepting BasicSwap offer matches this amount yet — adjust size to match live P2P depth.";
      return;
    }

    const candidateDest = (inlineDest?.value.trim() || getSessionHiddenXmrAddress() || "").trim();
    const checkedDest = validateMainnetMoneroAddress(candidateDest);
    if (!checkedDest.ok) {
      if (statusEl) statusEl.textContent = `Enter a valid mainnet Monero address (4… or 8…): ${checkedDest.error}`;
      inlineDest?.focus();
      return;
    }

    btn.disabled = true;
    const prevLabel = btn.textContent || "Start Native XMR Swap";
    try {
      btn.textContent = "Verifying Sapphire PQ enclave key…";
      if (statusEl) statusEl.textContent = "Checking enclave ML-KEM-768 + X25519 commitment on Oasis Sapphire (2-RPC quorum)…";
      cachedXmrEnclaveHealth = await fetchAndVerifyXmrEnclaveHealth({
        relayUrl: cfg.xmrRoflRelayUrl,
        sapphireRpcUrl: cfg.sapphireRpcUrl,
        sapphireXmrJobQueue: cfg.sapphireXmrJobQueueAddress,
      });
      if (!cachedXmrEnclaveHealth.basicswapReady) {
        throw new Error("Monero atomic-swap engine is syncing on the enclave — live deposits are paused until BasicSwap reports ready.");
      }

      btn.textContent = "Sealing PQ envelope & solving PoW…";
      if (statusEl) statusEl.textContent = "Encrypting XMR destination locally with ML-KEM-768 + X25519 (4096B pad)…";

      const bridgeCoin = lastXmrQuote.bridgeCoin;
      // Bind minimum acceptable XMR output (-4% slippage floor) & 1h quote expiry inside sealed PQ payload (fixes P1-4!)
      const minXmrOutPiconero = BigInt(Math.max(0, Math.floor(lastXmrQuote.outputAmount * 0.96 * 1e12)));
      const quoteExpiresUnix = Math.floor(Date.now() / 1000) + 3_600;
      const submitted = await submitSealedXmrSwapJob({
        health: cachedXmrEnclaveHealth,
        mode: "sol_to_xmr",
        preferredBridgeCoin: bridgeCoin,
        destXmrAddress: checkedDest.address,
        quantumShielded: false,
        minXmrOutPiconero,
        quoteExpiresUnix,
      });
      if (!submitted.sapphirePersisted) {
        throw new Error("Enclave did not confirm Sapphire persistence — refusing to show deposit address.");
      }

      activeXmrJob = submitted;
      if (inlineDest) inlineDest.value = "";
      // Gate revealing SOL deposit address behind explicit user-gesture backup download (works on iOS Safari & mobile!)
      renderActiveXmrJobBox(submitted, amt, false);
      persistActiveXmrJobSession(submitted, amt);
      if (statusEl) {
        statusEl.textContent = "Job persisted on Oasis Sapphire! Step 1: download your PQ recovery key to reveal your SOL deposit address.";
      }

      if (xmrJobPollTimer !== undefined) window.clearInterval(xmrJobPollTimer);
      xmrJobPollTimer = window.setInterval(() => void refreshActiveXmrJobStatus(), 12_000);
    } catch (e) {
      if (statusEl) {
        statusEl.textContent = e instanceof Error ? e.message : "Failed to start Native XMR swap.";
      }
    } finally {
      btn.textContent = prevLabel;
      syncXmrActionButton();
    }
  });

  $("xmr-job-copy-addr")?.addEventListener("click", () => {
    if (!activeXmrJob) return;
    void copyTextWithFeedback($<HTMLButtonElement>("xmr-job-copy-addr"), activeXmrJob.jobSolIngressAddr);
  });
  $("xmr-job-download-recovery")?.addEventListener("click", () => {
    if (!activeXmrJob) return;
    downloadXmrRecoveryKey(activeXmrJob);
  });
  $("xmr-job-refresh-btn")?.addEventListener("click", () => void refreshActiveXmrJobStatus());
  $("xmr-job-reset-btn")?.addEventListener("click", () => {
    activeXmrJob = null;
    xmrBackupConfirmed = false;
    persistActiveXmrJobSession(null);
    if (xmrJobPollTimer !== undefined) {
      window.clearInterval(xmrJobPollTimer);
      xmrJobPollTimer = undefined;
    }
    const activeBox = $("xmr-active-swap");
    if (activeBox) activeBox.hidden = true;
    const statusEl = $("xmr-atomic-status");
    if (statusEl) statusEl.textContent = "Sealed in-browser with ML-KEM-768 + X25519 · never sent in plaintext.";
  });

  // Self-Custodial Sapphire WAL Recovery UI (closes P0-1 zero UI callers for fetchAndOpenXmrWalRecovery!)
  $("xmr-recovery-fetch-btn")?.addEventListener("click", async () => {
    const fileInput = $("xmr-recovery-file") as HTMLInputElement | null;
    const statusEl = $("xmr-recovery-status");
    const outEl = $("xmr-recovery-output");
    const copyBtn = $<HTMLButtonElement>("xmr-recovery-copy-btn");
    if (!fileInput?.files?.length) {
      if (statusEl) statusEl.textContent = "Select your downloaded neat-xmr-pq-recovery-*.json file first.";
      return;
    }
    try {
      if (statusEl) statusEl.textContent = "Reading recovery key & querying Oasis Sapphire…";
      const text = await fileInput.files[0].text();
      const recovery = JSON.parse(text) as XmrRecoveryKeyExport;
      if (
        !recovery?.jobId ||
        !recovery?.sapphireJobQueue ||
        !recovery?.userRecoveryX25519SecretHex ||
        !recovery?.userRecoveryMlKem768SecretHex
      ) {
        throw new Error("Invalid recovery JSON — missing required PQ secret key fields.");
      }
      const res = await fetchAndOpenXmrWalRecovery({
        sapphireRpcUrl: cfg.sapphireRpcUrl,
        recovery,
      });
      if (!res.transcript) {
        if (statusEl) {
          statusEl.textContent = `Job status=${res.status}, WAL seq=${res.resolvedEpoch}: no pre-Lock-A WAL transcript checkpointed on Sapphire yet (if SOL was not yet bridged, automatic SOL refund applies).`;
        }
        if (outEl) outEl.hidden = true;
        if (copyBtn) copyBtn.hidden = true;
        return;
      }
      lastDecryptedXmrWalJson = JSON.stringify(res.transcript, null, 2);
      if (outEl) {
        outEl.textContent = lastDecryptedXmrWalJson;
        outEl.hidden = false;
      }
      if (copyBtn) copyBtn.hidden = false;
      if (statusEl) {
        statusEl.textContent = `Decrypted & hash-verified Sapphire WAL (seq ${res.resolvedEpoch}) strictly in browser RAM!`;
      }
    } catch (e) {
      if (statusEl) {
        statusEl.textContent = e instanceof Error ? e.message : "Failed to decrypt Sapphire WAL.";
      }
      if (outEl) outEl.hidden = true;
      if (copyBtn) copyBtn.hidden = true;
    }
  });
  $("xmr-recovery-copy-btn")?.addEventListener("click", () => {
    if (!lastDecryptedXmrWalJson) return;
    void copyTextWithFeedback($<HTMLButtonElement>("xmr-recovery-copy-btn"), lastDecryptedXmrWalJson);
  });

  // Restore active XMR swap from sessionStorage across accidental page refreshes (fixes P0-1!)
  try {
    const savedRaw = sessionStorage.getItem(XMR_ACTIVE_JOB_SESSION_KEY);
    if (savedRaw) {
      const parsed = JSON.parse(savedRaw) as {
        job?: SubmittedXmrSwapJob;
        amt?: number;
        backupConfirmed?: boolean;
      };
      if (parsed?.job?.jobId && parsed.job.jobSolIngressAddr) {
        activeXmrJob = parsed.job;
        renderActiveXmrJobBox(parsed.job, parsed.amt ?? 0, Boolean(parsed.backupConfirmed));
        xmrJobPollTimer = window.setInterval(() => void refreshActiveXmrJobStatus(), 12_000);
      }
    }
  } catch {
    // ignore corrupt sessionStorage
  }

  // Monero now lives on its own page (#xmr-page); header button + drawer tab both switch to it.
  $("header-xmr-vault-btn")?.addEventListener("click", () => showPage("xmr"));
  $("vault-tab-xmr")?.addEventListener("click", () => {
    const dlg = $("wallet-card") as HTMLDialogElement | null;
    if (dlg?.open) dlg.close();
    showPage("xmr");
  });
  window.addEventListener(PAGE_EVENT, (ev) => {
    if ((ev as CustomEvent<PageEventDetail>).detail?.page !== "xmr") return;
    syncHiddenXmrSettingsUi();
    syncXmrActionButton();
    void refreshXmrAtomicQuote(false);
  });
  $("xmr-dir-buy")?.addEventListener("click", () => setXmrDirUi("sol_to_xmr"));
  $("xmr-dir-sell")?.addEventListener("click", () => setXmrDirUi("xmr_to_sol"));
  $("xmr-dir-route")?.addEventListener("click", () => setXmrDirUi("sol_xmr_sol"));
  $("xmr-atomic-amount")?.addEventListener("input", () => {
    lastXmrQuote = null;
    void refreshXmrAtomicQuote(false);
  });
  $("xmr-quantum-shield")?.addEventListener("change", () => {
    syncXmrActionButton();
    void refreshXmrAtomicQuote(false);
  });
  syncHiddenXmrSettingsUi();
  syncXmrActionButton();

  $("header-how-btn")?.addEventListener("click", openHowModal);
  $("open-how-btn")?.addEventListener("click", openHowModal);
  $("how-to-verify-btn")?.addEventListener("click", () => {
    howDialog?.close();
    openVerifyModal();
  });
  $("v2-header-status")?.addEventListener("click", openVerifyModal);
  $("open-verify-btn")?.addEventListener("click", openVerifyModal);
  $("open-terms-btn")?.addEventListener("click", openTermsModal);
  $("verify-recheck-btn")?.addEventListener("click", () => void runLiveStatusVerification());
  $("verify-copy-cmd")?.addEventListener("click", () => {
    const cmd = $("verify-cli-cmd")?.textContent?.trim() || "";
    void copyTextWithFeedback($<HTMLButtonElement>("verify-copy-cmd"), cmd);
  });
  $("footer-ca-copy")?.addEventListener("click", () => {
    const ca = $("footer-ca-val")?.textContent?.trim() || "";
    void copyTextWithFeedback($<HTMLButtonElement>("footer-ca-copy"), ca);
  });
  $("header-ca-copy")?.addEventListener("click", () => {
    const ca = $("footer-ca-val")?.textContent?.trim() || "62j4hTUNWYJLi3JTVanJuE9KYHJcpd7wrk3oYf5L9mMX";
    const lbl = $("header-ca-label");
    void navigator.clipboard
      ?.writeText(ca)
      .then(() => {
        if (!lbl) return;
        const orig = lbl.textContent;
        lbl.textContent = "Copied!";
        window.setTimeout(() => {
          lbl.textContent = orig || "Copy CA";
        }, 1500);
      })
      .catch(() => undefined);
  });

  for (const dlg of [howDialog, verifyDialog, termsDialog]) {
    if (!dlg) continue;
    dlg.querySelectorAll("[data-close-v2]").forEach((el) => {
      el.addEventListener("click", () => dlg.close());
    });
    dlg.addEventListener("click", (ev) => {
      if (ev.target === dlg) dlg.close();
    });
  }

  if (window.location.hash === "#how-it-works") {
    openHowModal();
  }

  // Reactive Solana wallet subscription (single source of truth)
  subscribeSolanaWallet((st) => {
    solPubkey = st.connected ? st.pubkey : "";
    solBalance = st.connected ? st.balanceExact : undefined;
    solBalanceErr = st.connected ? st.balanceError : undefined;
    syncSolDisplay();
  });

  // Poll active deposit every 3s (direct Solana RPC + NEAR Intents), Sapphire job status every 30s, countdown every 1s
  depositPollTimer = window.setInterval(() => void pollActiveDepositStatus(), 3_000);
  pollTimer = window.setInterval(() => void pollActiveTransferStatus(), 30_000);
  countdownTimer = window.setInterval(() => updateDepositCountdown(), 1_000);
  window.addEventListener("beforeunload", (ev) => {
    if (activeXmrJob && !xmrBackupConfirmed) {
      ev.preventDefault();
      ev.returnValue = "";
    }
    window.clearInterval(depositPollTimer);
    window.clearInterval(pollTimer);
    window.clearInterval(countdownTimer);
  });

  // Initialize default view
  renderEnclaveDetails(null);
  renderConfirmationCard();
  syncSplitUi();
  syncSolDisplay();
  setPrivacyLevel("standard");
  setActiveRail("v2");
  initPageNav();

  return {
    setActiveRail,
    getActiveRail: () => activeRail,
    syncSolWalletState(pubkey: string, balance?: string, balanceError?: string) {
      solPubkey = pubkey;
      solBalance = balance;
      solBalanceErr = balanceError;
      syncSolDisplay();
    },
    refreshQuoteNow,
  };
}
