// Pure DOM-node UI controller for Neat's Multi-Leg ZK Private Route
// (deBridge DLN -> Railgun Arbitrum/Ethereum -> Mayan Swift via Waku Broadcaster)
// and unified ZK Vault + 1-Click Recovery panel.

import { formatEther, isAddress } from "ethers";
import { formatUnits, parseUnits, SOL_DECIMALS } from "../amounts";
import { validateAssetAddress } from "../thor-assets";
import {
  getSolanaWalletState,
  subscribeSolanaWallet,
  type SolanaWalletState,
  type StdAccount,
  type StdWallet,
} from "../wallet";
import {
  DEFAULT_ZK_RESIDUAL_PCT,
  ZK_CHAINS,
  recommendZkChain,
  type ZkChainKey,
} from "./constants";
import {
  createOrImportZkVault,
  deriveRouteKeyset,
  getUnlockedZkVault,
  hasZkVault,
  listZkRoutes,
  lockZkVault,
  registerZkVaultUnloadZeroize,
  saveZkRoute,
  unlockZkVault,
  type ZkPpoiStatus,
  type ZkRouteRecord,
} from "./vault";
import {
  ensureRailgunWallet,
  executeUnshieldToOrigin,
  sweepEntryEoa,
  sweepExitRecoveryEoa,
  syncZkBalancesAndPpoi,
} from "./engine";
import {
  initWakuBroadcaster,
  onWakuStatusChange,
  tryGetLiveBroadcasterGasEstimateWei,
  type WakuBroadcasterUiState,
} from "./broadcaster";
import { pollZkExitMayanDelivery } from "./exit";
import {
  computeZkQuoteClarity,
  estimateZkMultiLegQuote,
  executeRailgunToMayanExit,
  executeZkLeg1,
  generateUnevenChunkSplitsBps,
  refreshZkRoutePpoi,
  sampleZkResidualPct,
  shieldAndTrackZkRoute,
  type ZkMultiLegQuote,
} from "../lib/zkRoute";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

export interface ZkUiDeps {
  getSolWallet: () => { wallet: StdWallet | null; account: StdAccount | null };
  getSolBalance: () => string | undefined;
  getSolanaRpc: () => string;
  openSolConnect: () => void;
  ensureSolConnected: () => Promise<SolanaWalletState | null>;
  openVaultDrawer: () => void;
}

export interface ZkUiHandle {
  setPrivateRail: (rail: "zk" | "monero") => void;
  getPrivateRail: () => "zk" | "monero";
  syncSolWalletState: (pubkey: string, balance?: string, balanceError?: string) => void;
  syncMoneroPoolStatus: (haltXmrChain: number | null, xmrPoolLive: boolean) => void;
  openZkVaultTab: () => void;
  refreshQuoteNow: () => Promise<void>;
}

function fmtEthShort(wei: bigint, maxFrac = 6): string {
  const s = formatEther(wei);
  const [w, f = ""] = s.split(".");
  const trim = f.slice(0, maxFrac).replace(/0+$/, "");
  return trim ? `${w}.${trim}` : w;
}

function fmtSolNum(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0";
  return n < 0.0001 ? "<0.0001" : n.toFixed(4).replace(/\.?0+$/, "");
}

function fmtUsd(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "$0.00";
  return `$${n.toFixed(2)}`;
}

function fmtMinutes(secs: number): string {
  const m = Math.max(1, Math.round(secs / 60));
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  const rem = m % 60;
  return rem ? `${h}h ${rem}m` : `${h}h`;
}

function ppoiLabel(status: ZkPpoiStatus): string {
  if (status === "spendable") return "Spendable · Ready for Exit";
  if (status === "pending_standby") return "Pending 1h PPOI Standby";
  if (status === "restricted") return "Restricted · Use Unshield to Origin";
  return "Unshielded / Pending";
}

function rowEl(label: string, value: string, emphasize = false): HTMLDivElement {
  const r = document.createElement("div");
  r.className = emphasize ? "row zk-row-strong" : "row";
  const k = document.createElement("span");
  k.className = "muted";
  k.textContent = label;
  const v = document.createElement(emphasize ? "strong" : "span");
  v.className = "mono";
  v.textContent = value;
  r.append(k, v);
  return r;
}

function sectionHeadEl(text: string, vaultTone = false): HTMLDivElement {
  const d = document.createElement("div");
  d.className = vaultTone ? "zk-section-head zk-section-vault" : "zk-section-head";
  d.textContent = text;
  return d;
}

export function mountZkUi(deps: ZkUiDeps): ZkUiHandle {
  registerZkVaultUnloadZeroize();

  let activeRail: "zk" | "monero" = "zk";
  let selectedChain: ZkChainKey = "arbitrum";
  let userPinnedChain = false;
  let residualMode: "fixed" | "random" = "fixed";
  let residualPct = DEFAULT_ZK_RESIDUAL_PCT;
  let wakuConnectedQuoteRefreshedForChain: ZkChainKey | null = null;
  let wakuLiveFeeQuoteRefreshedForChain: ZkChainKey | null = null;
  let wakuAutoInitScheduled = false;
  let chunkSplitsBps: number[] = [10_000];
  let lastQuote: ZkMultiLegQuote | null = null;
  let quoteReqSeq = 0;
  let quoteDebounce: number | undefined;
  let busy = false;
  const activeProvingKeys = new Set<string>();
  let solPubkey = "";
  let solBalance: string | undefined;
  let solBalanceErr: string | undefined;

  const setZkStatus = (msg: string, bad = false) => {
    const node = $("zk-status");
    node.textContent = msg;
    node.classList.toggle("bad", bad);
    if (drawer.open && !$("zk-vault-panel").hidden) {
      $("zk-transfer-note").textContent = msg || "";
      $("zk-transfer-note").classList.toggle("bad", bad);
      if (bad) void renderZkRoutes();
    }
  };

  const setZkVaultStatus = (msg: string, bad = false) => {
    const node = $("zk-vault-status");
    node.textContent = msg;
    node.classList.toggle("bad", bad);
  };

  const setRecoveryStatus = (msg: string, bad = false) => {
    const node = $("zk-rec-status");
    node.textContent = msg;
    node.classList.toggle("bad", bad);
  };

  const setProofProgress = (visible: boolean, pct = 0, statusMsg = "") => {
    const box = $("zk-proof-box");
    box.hidden = !visible;
    if (visible) {
      const clamped = Math.max(0, Math.min(100, Math.round(pct)));
      $<HTMLProgressElement>("zk-proof-bar").value = clamped;
      $("zk-proof-pct").textContent = `${clamped}%`;
      $("zk-proof-status").textContent = statusMsg;
    }
  };

  const applyWakuState = (st: WakuBroadcasterUiState) => {
    const pill = $("zk-waku-status");
    pill.textContent = st.label;
    pill.classList.toggle("live", st.status === "connected");
    pill.classList.toggle("bad", st.status === "error");
    if (activeRail === "zk" && st.chain === selectedChain && st.status === "connected") {
      // Trigger a single debounced refresh when Waku first reaches Broadcasters Ready,
      // and once more as soon as a live WETH feePerUnitGas broadcast lands.
      if (st.wethBroadcasterCount > 0 && wakuLiveFeeQuoteRefreshedForChain !== selectedChain) {
        wakuLiveFeeQuoteRefreshedForChain = selectedChain;
        wakuConnectedQuoteRefreshedForChain = selectedChain;
        scheduleQuoteRefresh();
      } else if (wakuConnectedQuoteRefreshedForChain !== selectedChain) {
        wakuConnectedQuoteRefreshedForChain = selectedChain;
        scheduleQuoteRefresh();
      }
    }
  };
  onWakuStatusChange(applyWakuState);

  function getDestInputs(): HTMLInputElement[] {
    return Array.from(document.querySelectorAll<HTMLInputElement>("#zk-dest-list input[data-zk-dest]"));
  }

  function syncSplitDisplay() {
    const inputs = getDestInputs();
    if (chunkSplitsBps.length !== inputs.length) {
      chunkSplitsBps = generateUnevenChunkSplitsBps(inputs.length);
    }
    const badges = Array.from(document.querySelectorAll<HTMLElement>("#zk-dest-list [data-zk-share]"));
    inputs.forEach((_inp, idx) => {
      if (badges[idx]) badges[idx].textContent = `${(chunkSplitsBps[idx] / 100).toFixed(1).replace(/\.0$/, "")}%`;
    });
    const parts = chunkSplitsBps.map((b) => `${(b / 100).toFixed(1).replace(/\.0$/, "")}%`).join(" / ");
    $("zk-split-summary").textContent =
      inputs.length === 1 ? "100% · 1 wallet" : `${parts} · ${inputs.length} staggered chunks`;
    $("zk-add-dest").hidden = inputs.length >= 3;
    $("zk-reroll-split").hidden = inputs.length <= 1;
  }

  function addStaggeredDestination() {
    const list = $("zk-dest-list");
    const count = getDestInputs().length;
    if (count >= 3) return;
    const row = document.createElement("div");
    row.className = "row zk-dest-row";
    const inp = document.createElement("input");
    inp.dataset.zkDest = "";
    inp.autocomplete = "off";
    inp.spellcheck = false;
    inp.placeholder = `Destination SOL wallet #${count + 1}`;
    inp.addEventListener("input", scheduleQuoteRefresh);
    const share = document.createElement("span");
    share.className = "badge";
    share.dataset.zkShare = "";
    const rm = document.createElement("button");
    rm.type = "button";
    rm.textContent = "×";
    rm.setAttribute("aria-label", `Remove destination ${count + 1}`);
    rm.addEventListener("click", () => {
      row.remove();
      chunkSplitsBps = generateUnevenChunkSplitsBps(getDestInputs().length);
      syncSplitDisplay();
    });
    row.append(inp, share, rm);
    list.append(row);
    chunkSplitsBps = generateUnevenChunkSplitsBps(getDestInputs().length);
    syncSplitDisplay();
    inp.focus();
  }

  function scheduleLazyWakuAutoInit() {
    if (wakuAutoInitScheduled) return;
    wakuAutoInitScheduled = true;
    // Defer Waku peer discovery until after initial paint so first paint stays fast & zero-blocking.
    window.setTimeout(() => {
      if (activeRail !== "zk") return;
      void initWakuBroadcaster(selectedChain, applyWakuState).catch(() => {});
    }, 800);
  }

  function setPrivateRail(rail: "zk" | "monero") {
    activeRail = rail;
    $("private-label").hidden = rail !== "zk";
    $("vault-label").hidden = rail === "zk";
    $("rail-opt-v2")?.setAttribute("aria-pressed", "false");
    $("rail-opt-zk").setAttribute("aria-pressed", String(rail === "zk"));
    $("rail-opt-monero").setAttribute("aria-pressed", String(rail === "monero"));
    const v2Panel = $("v2-route-panel");
    if (v2Panel) v2Panel.hidden = true;
    $("zk-route-panel").hidden = rail !== "zk";
    $("xmr-route-panel").hidden = rail !== "monero";
    if (rail === "zk") {
      if (!lastQuote) void refreshQuoteNow();
      scheduleLazyWakuAutoInit();
    }
  }

  function setVaultDrawerTab(tab: "xmr" | "zk") {
    $("wallet-card-title").textContent = tab === "zk" ? "Private Vault" : "XMR Vault";
    $("vault-tab-xmr").setAttribute("aria-pressed", String(tab === "xmr"));
    $("vault-tab-zk").setAttribute("aria-pressed", String(tab === "zk"));
    $("xmr-vault-panel").hidden = tab !== "xmr";
    $("zk-vault-panel").hidden = tab !== "zk";
    $("zk-vault-state").hidden = tab !== "zk";
    $("zk-vault-lock").hidden = tab !== "zk" || !getUnlockedZkVault();
    drawer.scrollTop = 0;
    if (tab === "zk") {
      void renderZkVaultState();
      void renderZkRoutes();
      if (getUnlockedZkVault() && !syncButton.disabled && balance?.chain !== selectedChain) void syncVault();
    } else {
      hidePhrase();
      advanced.open = false;
    }
  }

  function setSelectedChain(chain: ZkChainKey, manual: boolean) {
    selectedChain = chain;
    if (manual) userPinnedChain = true;
    $("zk-chain-arb").setAttribute("aria-pressed", String(chain === "arbitrum"));
    $("zk-chain-eth").setAttribute("aria-pressed", String(chain === "ethereum"));
    scheduleQuoteRefresh();
  }

  function syncResidualButtons() {
    for (const btn of document.querySelectorAll<HTMLButtonElement>("#zk-residual-chips button[data-zk-hold]")) {
      const val = btn.dataset.zkHold;
      const pressed = residualMode === "random" ? val === "random" : val === String(residualPct);
      btn.setAttribute("aria-pressed", String(pressed));
    }
    $("zk-hold-label").textContent =
      residualMode === "random"
        ? `Random (${residualPct}% WETH)`
        : `${residualPct}% WETH`;
  }

  function syncSolDisplay(prevPubkey = "") {
    const balEl = $("zk-balance");
    if (solBalance !== undefined) {
      const [w, f = ""] = solBalance.split(".");
      const trimmed = f.slice(0, 4).replace(/0+$/, "");
      balEl.textContent = `Balance: ${trimmed ? `${w}.${trimmed}` : w} SOL`;
      balEl.classList.remove("bad");
      balEl.title = `${solBalance} SOL`;
    } else if (solBalanceErr) {
      balEl.textContent = "Balance: RPC error";
      balEl.classList.add("bad");
      balEl.title = solBalanceErr;
    } else {
      balEl.textContent = "Balance: —";
      balEl.classList.remove("bad");
      balEl.title = "";
    }
    const destInput = $<HTMLInputElement>("zk-dest");
    const curVal = destInput.value.trim();
    if (solPubkey) {
      if (!curVal || (prevPubkey && curVal === prevPubkey)) {
        destInput.value = solPubkey;
      }
    } else if (prevPubkey && curVal === prevPubkey) {
      destInput.value = "";
    }
    if (solPubkey && $("zk-status").textContent.toLowerCase().includes("connect")) {
      setZkStatus("");
    }
  }

  subscribeSolanaWallet((st) => {
    const prev = solPubkey;
    solPubkey = st.connected ? st.pubkey : "";
    solBalance = st.connected ? st.balanceExact : undefined;
    solBalanceErr = st.connected ? st.balanceError : undefined;
    syncSolDisplay(prev);
  });

  function renderQuoteCard(q: ZkMultiLegQuote | null, errMsg?: string) {
    const card = $("zk-quote-card");
    const rows = $("zk-quote-rows");
    const warn = $("zk-quote-warning");
    rows.replaceChildren();
    $("zk-estimate").hidden = !q;
    $("zk-breakdown").hidden = !q && !errMsg;
    if (errMsg) $<HTMLDetailsElement>("zk-breakdown").open = true;
    paintBalance();
    warn.textContent = "";
    warn.hidden = true;

    if (errMsg) {
      card.hidden = false;
      rows.append(rowEl("Quote status", errMsg));
      return;
    }
    if (!q) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    const cfg = ZK_CHAINS[q.chain];
    const clarity = computeZkQuoteClarity(q);
    $("zk-net").textContent = "≈ " + fmtSolNum(q.estimatedNetSolOut) + " SOL";
    $("zk-net").title = q.estimatedNetSolOut + " SOL";
    $("zk-cost").textContent = clarity.actualFees.effectiveFeePct.toFixed(2) + "% fees";
    $("zk-cost").title = clarity.actualFees.totalFeesSol + " SOL";
    const solInStr = (Number(q.solInputLamports) / 1e9).toFixed(4).replace(/\.?0+$/, "");
    const opExpSol = clarity.actualFees.debridgeOpFeeSol.toFixed(5).replace(/\.?0+$/, "");

    // Section 1: Network & Protocol Fees (actual non-recoverable costs)
    const gasTag = q.railgun.broadcasterGasSource === "live_waku" ? "live Waku gas" : "est. gas";
    const leg1Label =
      q.leg1.bridge === "oneclick"
        ? "Leg 1 · NEAR 1Click (Direct)"
        : q.leg1.bridge === "lifi"
          ? `Leg 1 · LI.FI (${q.leg1.bridgeToolName || "Disjoint"} · Disjoint)`
          : `Leg 1 · deBridge DLN (${cfg.label})`;
    const leg1FeeDetail =
      q.leg1.srcOperatingExpenseLamports > 0n
        ? ` (+${opExpSol} SOL op · ~${q.leg1.etaSeconds}s)`
        : ` (~${q.leg1.etaSeconds}s)`;
    const neatFeeLabel =
      q.neatFee.effectiveBps > 0
        ? `Neat interface fee (${(q.neatFee.effectiveBps / 100).toFixed(2)}%)`
        : "Neat interface fee";
    const neatFeeVal =
      q.neatFee.effectiveBps > 0
        ? `~${fmtSolNum(clarity.actualFees.neatFeeSol)} SOL (${fmtUsd(clarity.actualFees.neatFeeUsd)})`
        : "0% (fee wallet unset)";
    rows.append(
      sectionHeadEl("Network & Protocol Fees"),
      rowEl(
        leg1Label,
        `${solInStr} SOL → ${fmtEthShort(q.leg1.dstEthOutWei)} ETH${leg1FeeDetail}`,
      ),
      rowEl(
        "Railgun Shield + Unshield (0.50%)",
        `${fmtEthShort(q.railgun.totalProtocolFeeWei)} WETH + ~${fmtEthShort(q.railgun.broadcasterGasWei)} WETH (${gasTag})`,
      ),
      rowEl(
        `Leg 2 · Mayan ${q.leg2.quoteType} (Gasless Exit)`,
        `${fmtEthShort(q.leg2.inputWethWei)} WETH → ~${fmtSolNum(q.leg2.expectedSolOut)} SOL (~${q.leg2.clientEta})`,
      ),
      rowEl(neatFeeLabel, neatFeeVal),
      rowEl(
        "Total Actual Fees (Bridges + Railgun + Gas)",
        `~${fmtSolNum(clarity.actualFees.totalFeesSol)} SOL (~${fmtUsd(clarity.actualFees.totalFeesUsd)} · ~${clarity.actualFees.effectiveFeePct.toFixed(2)}%)`,
      ),
    );

    // Section 2: Kept in Your Vault (NOT a fee — accurately separated, residual row hidden at 0%)
    rows.append(
      sectionHeadEl("Kept in Your Vault — Still yours (spendable or sweepable anytime)", true),
    );
    if (q.railgun.residualPct > 0) {
      rows.append(
        rowEl(
          `Residual kept in 0zk vault (${q.railgun.residualPct}%)`,
          `${fmtEthShort(q.railgun.residualWethWei)} WETH (~${fmtSolNum(clarity.keptInVault.residualSolValue)} SOL · ${fmtUsd(clarity.keptInVault.residualUsdValue)})`,
        ),
      );
    }
    rows.append(
      rowEl(
        "Entry EOA recovery gas reserve",
        `${fmtEthShort(q.railgun.gasReserveKeptWei)} ETH (~${fmtSolNum(clarity.keptInVault.entryReserveSolValue)} SOL · ${fmtUsd(clarity.keptInVault.entryReserveUsdValue)})`,
      ),
    );

    // Section 3: Final Output & Timing
    rows.append(
      sectionHeadEl("Net Exit & Privacy Standby"),
      rowEl(
        "Estimated net SOL out",
        `~${fmtSolNum(q.estimatedNetSolOut)} SOL (min ${fmtSolNum(q.minNetSolOut)} SOL)`,
        true,
      ),
      rowEl(
        "PPOI Standby + Recommended Jitter",
        `Min 1h standby + ~${fmtMinutes(q.recommendedJitterSecs)} CSPRNG jitter`,
      ),
    );

    if (q.warning) {
      warn.textContent = q.warning;
      warn.hidden = false;
    }
  }

  async function refreshQuoteNow() {
    const rawAmt = $<HTMLInputElement>("zk-amount").value.trim() || "1";
    let lamports: bigint;
    try {
      lamports = parseUnits(rawAmt, SOL_DECIMALS);
      if (lamports <= 0n) throw new Error("Enter a positive SOL amount.");
    } catch {
      lastQuote = null;
      renderQuoteCard(null, "Enter a valid SOL amount (e.g. 1.0).");
      return;
    }

    const reqId = ++quoteReqSeq;
    $("zk-quote-meta").textContent = `Quoting 1Click / LI.FI / deBridge + Railgun (${ZK_CHAINS[selectedChain].label}) + Mayan Swift…`;

    try {
      const destVal = $<HTMLInputElement>("zk-dest").value.trim();
      const validDest = destVal && validateAssetAddress("SOL", destVal) === null ? destVal : undefined;
      const liveBroadcasterGas = tryGetLiveBroadcasterGasEstimateWei(selectedChain);
      const activePubkey = getSolanaWalletState().pubkey || solPubkey || undefined;
      const q = await estimateZkMultiLegQuote({
        chain: selectedChain,
        solLamports: lamports,
        residualPct,
        broadcasterGasOverrideWei: liveBroadcasterGas,
        userSolAddress: activePubkey,
        destinationAddress: validDest,
      });
      if (reqId !== quoteReqSeq) return;

      if (!userPinnedChain && recommendZkChain(q.usdEstimate) !== selectedChain) {
        selectedChain = q.recommendedChain;
        $("zk-chain-arb").setAttribute("aria-pressed", String(selectedChain === "arbitrum"));
        $("zk-chain-eth").setAttribute("aria-pressed", String(selectedChain === "ethereum"));
        const liveRecGas = tryGetLiveBroadcasterGasEstimateWei(selectedChain);
        const qRec = await estimateZkMultiLegQuote({
          chain: selectedChain,
          solLamports: lamports,
          residualPct,
          broadcasterGasOverrideWei: liveRecGas,
          userSolAddress: activePubkey,
          destinationAddress: validDest,
        });
        if (reqId !== quoteReqSeq) return;
        lastQuote = qRec;
      } else {
        lastQuote = q;
      }

      const usdTag = lastQuote.usdEstimate > 0 ? `~$${Math.round(lastQuote.usdEstimate).toLocaleString("en-US")}` : "";
      $("zk-quote-meta").textContent =
        `Live · ${ZK_CHAINS[lastQuote.chain].label}${usdTag ? ` · ${usdTag}` : ""} · ${lastQuote.leg2.quoteType}`;
      renderQuoteCard(lastQuote);
    } catch (e) {
      if (reqId !== quoteReqSeq) return;
      lastQuote = null;
      const msg = e instanceof Error ? e.message : String(e);
      $("zk-quote-meta").textContent = "Quote unavailable";
      renderQuoteCard(null, msg);
    }
  }

  function scheduleQuoteRefresh() {
    if (quoteDebounce !== undefined) clearTimeout(quoteDebounce);
    quoteDebounce = window.setTimeout(() => void refreshQuoteNow(), 350);
  }

  function openRecoveryForRoute(r: ZkRouteRecord) {
    $<HTMLSelectElement>("zk-rec-chain").value = r.chain;
    $<HTMLInputElement>("zk-rec-index").value = String(r.routeIndex);
    $<HTMLInputElement>("zk-rec-shield-tx").value = r.shieldTxHash ?? "";
    if (!drawer.open) deps.openVaultDrawer();
    setVaultDrawerTab("zk");
    advanced.open = true;
    requestAnimationFrame(() => $("zk-recovery-panel").scrollIntoView({ block: "center" }));
  }

  async function renderZkRoutes() {
    const listEl = $("zk-routes-list");
    const routes = await listZkRoutes().catch(() => null);
    if (!routes) {
      $("zk-transfer-cards").textContent = "Could not load local transfers.";
      return;
    }
    listEl.replaceChildren();
    const cards = $("zk-transfer-cards");
    cards.replaceChildren();
    $("zk-view-transfers").hidden = !routes.length;
    if (!routes.length) cards.textContent = "No active private transfers";
    if (routes.length === 0) {
      listEl.hidden = true;
      return;
    }
    listEl.hidden = false;
    const title = document.createElement("strong");
    title.textContent = `Active ZK Routes (${routes.length})`;
    listEl.append(title);

    const nowSec = Math.floor(Date.now() / 1000);

    for (const r of routes) {
      const box = document.createElement("div");
      box.className = "zk-route-item";

      const head = document.createElement("div");
      head.className = "row";
      const idEl = document.createElement("strong");
      idEl.textContent = `${ZK_CHAINS[r.chain].label} #${r.routeIndex}`;
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent =
        r.phase === "completed"
          ? "Completed"
          : r.mayanRefunded
            ? "Refunded → Sweep exitRecoveryEOA"
            : r.phase === "ready_for_exit"
              ? "Ready for Gasless Exit"
              : ppoiLabel(r.ppoiStatus);
      head.append(idEl, badge);

      const meta = document.createElement("p");
      meta.className = "small";
      const standbyLeft = r.ppoiStandbyUntilUnix ? Math.max(0, r.ppoiStandbyUntilUnix - nowSec) : 0;
      const parts = [
        `Phase: ${r.phase}`,
        `Entry EOA: ${r.entryEoaAddress.slice(0, 8)}…${r.entryEoaAddress.slice(-4)}`,
        `Exit Recovery: ${r.exitRecoveryEoaAddress.slice(0, 8)}…${r.exitRecoveryEoaAddress.slice(-4)}`,
      ];
      if (r.shieldedWei) parts.push(`Shielded: ${fmtEthShort(BigInt(r.shieldedWei))} WETH`);
      if (r.mayanOrderStatus) parts.push(`Mayan: ${r.mayanOrderStatus}`);
      if (standbyLeft > 0 && r.ppoiStatus === "pending_standby") {
        parts.push(`Standby left: ~${fmtMinutes(standbyLeft)}`);
      }
      if (r.lastError) parts.push(`Error: ${r.lastError}`);
      meta.textContent = parts.join(" · ");

      const actions = document.createElement("div");
      actions.className = "row";

      if (r.phase === "eth_landed" || (r.phase === "failed" && !r.shieldTxHash && r.solanaTxSig)) {
        const shieldBtn = document.createElement("button");
        shieldBtn.type = "button";
        shieldBtn.dataset.resume = "";
        shieldBtn.textContent = "Resume Shield";
        shieldBtn.addEventListener("click", async () => {
          try {
            await shieldAndTrackZkRoute(r.id, undefined, (m) => setZkStatus(m));
            await renderZkRoutes();
          } catch (e) {
            setZkStatus(e instanceof Error ? e.message : String(e), true);
          }
        });
        actions.append(shieldBtn);
      }

      if (r.shieldTxHash) {
        const ppoiBtn = document.createElement("button");
        ppoiBtn.type = "button";
        ppoiBtn.dataset.refresh = "";
        ppoiBtn.textContent = "Refresh PPOI";
        ppoiBtn.addEventListener("click", async () => {
          try {
            const updated = await refreshZkRoutePpoi(r.id);
            setZkStatus(`Route #${updated.routeIndex} PPOI: ${ppoiLabel(updated.ppoiStatus)}`);
            await renderZkRoutes();
          } catch (e) {
            setZkStatus(e instanceof Error ? e.message : String(e), true);
          }
        });
        actions.append(ppoiBtn);
      }

      if (r.mayanRefunded || r.exitChunks?.some((c) => c.status === "refunded")) {
        const sweepRefundBtn = document.createElement("button");
        sweepRefundBtn.type = "button";
        sweepRefundBtn.className = "primary";
        sweepRefundBtn.textContent = "Sweep exitRecoveryEOA";
        sweepRefundBtn.addEventListener("click", () => openRecoveryForRoute(r));
        actions.append(sweepRefundBtn);
      }

      const recBtn = document.createElement("button");
      recBtn.type = "button";
      recBtn.textContent = "Recovery";
      recBtn.addEventListener("click", () => openRecoveryForRoute(r));
      actions.append(recBtn);

      box.append(head, meta, actions);

      // Render staggered multi-chunk exit controls when persisted
      if (r.exitChunks && r.exitChunks.length > 0) {
        const chunkList = document.createElement("div");
        chunkList.className = "zk-chunk-list";
        for (const c of r.exitChunks) {
          const cRow = document.createElement("div");
          cRow.className = "zk-chunk-row";
          const cTop = document.createElement("div");
          cTop.className = "row";
          const cTitle = document.createElement("strong");
          cTitle.textContent = `Chunk ${c.index + 1} (${(c.shareBps / 100).toFixed(1).replace(/\.0$/, "")}%) → ${c.destinationSol.slice(0, 6)}…${c.destinationSol.slice(-4)}`;
          const cTimer = document.createElement("span");
          cTimer.className = "meta";
          const secsLeft = Math.max(0, c.releaseAfterUnix - nowSec);
          cTimer.textContent =
            c.status === "completed"
              ? "Delivered"
              : c.status === "refunded"
                ? "Refunded"
                : c.status === "broadcast"
                  ? `Mayan: ${c.mayanStatus || "In flight"}`
                  : r.ppoiStatus !== "spendable"
                    ? `PPOI Standby (~${fmtMinutes(secsLeft)})`
                    : secsLeft > 0
                      ? `Jitter wait (~${fmtMinutes(secsLeft)})`
                      : "Ready";
          cTop.append(cTitle, cTimer);

          const cMeta = document.createElement("span");
          cMeta.className = "small";
          cMeta.textContent = `${fmtEthShort(BigInt(c.grossUnshieldWethWei))} WETH gross${c.txHash ? ` · tx ${c.txHash.slice(0, 10)}…` : ""}`;

          cRow.append(cTop, cMeta);

          if (r.ppoiStatus === "spendable" && c.status !== "completed" && c.status !== "broadcast") {
            const proveKey = `${r.id}:${c.index}`;
            const bcastBtn = document.createElement("button");
            bcastBtn.type = "button";
            bcastBtn.dataset.deliver = String(c.index);
            bcastBtn.className = "primary";
            bcastBtn.disabled = activeProvingKeys.has(proveKey);
            bcastBtn.textContent = c.lastError
              ? `Retry Chunk ${c.index + 1} (Gasless)`
              : `Broadcast Chunk ${c.index + 1} (Gasless)`;
            bcastBtn.addEventListener("click", async () => {
              if (activeProvingKeys.has(proveKey)) return;
              activeProvingKeys.add(proveKey);
              bcastBtn.disabled = true;
              setProofProgress(true, 2, `Preparing gasless exit for Chunk ${c.index + 1}…`);
              try {
                const res = await executeRailgunToMayanExit(r.id, c.index, (pct, msg) => {
                  setProofProgress(true, pct, msg);
                  setZkStatus(msg);
                });
                setZkStatus(
                  `Chunk ${c.index + 1} broadcasted (${res.txHash.slice(0, 12)}…) · Mayan: ${res.mayanStatus.rawStatus}`,
                );
              } catch (e) {
                setZkStatus(e instanceof Error ? e.message : String(e), true);
              } finally {
                activeProvingKeys.delete(proveKey);
                bcastBtn.disabled = false;
                setProofProgress(false);
                await renderZkRoutes();
              }
            });
            cRow.append(bcastBtn);
          }

          chunkList.append(cRow);
        }
        box.append(chunkList);
      } else if (r.ppoiStatus === "spendable" && r.phase !== "completed") {
        // Legacy single-exit button for routes shielded before multi-chunk upgrade
        const exitBtn = document.createElement("button");
        exitBtn.type = "button";
        exitBtn.dataset.deliver = "0";
        exitBtn.className = "primary";
        exitBtn.textContent = "Broadcast Gasless Exit (Waku → Mayan)";
        exitBtn.addEventListener("click", async () => {
          exitBtn.disabled = true;
          setProofProgress(true, 2, "Preparing gasless Railgun exit…");
          try {
            const res = await executeRailgunToMayanExit(r.id, 0, (pct, msg) => {
              setProofProgress(true, pct, msg);
              setZkStatus(msg);
            });
            setZkStatus(`Exit broadcasted (${res.txHash.slice(0, 12)}…) · Mayan: ${res.mayanStatus.rawStatus}`);
          } catch (e) {
            setZkStatus(e instanceof Error ? e.message : String(e), true);
          } finally {
            exitBtn.disabled = false;
            setProofProgress(false);
            await renderZkRoutes();
          }
        });
        box.append(exitBtn);
      }

      listEl.append(box);
      if (r.phase !== "recovered" && (r.phase !== "completed" || Date.now()/1000 - r.updatedAtUnix < 86400)) {
        cards.append(transferCard(r, box));
      }
    }
    if (!cards.childElementCount) cards.textContent = "No active private transfers";
    updateTimers();
  }

  const drawer = $<HTMLDialogElement>("wallet-card");
  const advanced = $<HTMLDetailsElement>("zk-advanced");
  const delivery = $<HTMLDialogElement>("zk-delivery");
  const syncButton = $<HTMLButtonElement>("zk-sync-ppoi");
  let balance: Awaited<ReturnType<typeof syncZkBalancesAndPpoi>> | undefined;
  let refreshId = 0;
  let countdown: number | undefined;
  let confirmDelivery: (() => void) | undefined;
  const addresses = new Map<string, string>();

  function hidePhrase() {
    $("zk-seed-pre").textContent = "";
    $("zk-phrase").hidden = true;
    $("zk-seed-reveal").textContent = "Reveal Backup Phrase";
    $("zk-seed-reveal").setAttribute("aria-expanded", "false");
  }

  function displayAddress(id: string, value?: string) {
    const copy = document.querySelector<HTMLButtonElement>(`[data-copy="${id}"]`)!;
    copy.disabled = !value;
    addresses.set(id, value ?? "");
    $(id).textContent = value ? value.slice(0, 7) + "…" + value.slice(-5) : "Waiting for sync";
  }

  async function copyValue(button: HTMLButtonElement, value: string) {
    if (!value || !getUnlockedZkVault()) return;
    const label = button.textContent;
    button.disabled = true;
    try {
      await navigator.clipboard.writeText(value);
      button.textContent = "Copied";
    } catch {
      button.textContent = "Copy failed";
    } finally {
      window.setTimeout(() => {
        button.textContent = label;
        button.disabled = !!button.dataset.copy && !addresses.get(button.dataset.copy);
      }, 1600);
    }
  }

  function paintBalance() {
    const sum = balance?.chain === selectedChain ? balance : undefined;
    const total = sum && sum.spendableWethWei + sum.pendingWethWei + sum.blockedWethWei;
    const q = lastQuote?.chain === selectedChain ? lastQuote : undefined;
    const weth = total === undefined ? undefined : Number(formatEther(total));
    const rate = q && q.leg2.inputWethWei > 0n ? q.leg2.expectedSolOut / Number(formatEther(q.leg2.inputWethWei)) : 0;
    const usdRate = q && q.solInputLamports > 0n ? q.usdEstimate / (Number(q.solInputLamports) / 1e9) : 0;
    const sol = weth === 0 ? 0 : weth && rate > 0 ? weth * rate : undefined;
    $("zk-sol-value").textContent = sol === undefined ? "— SOL" : sol > 0 && sol < 0.0001 ? "<0.0001 SOL" : sol.toFixed(4) + " SOL";
    $("zk-sol-value").title = sol === undefined ? "Waiting for a quote" : sol + " SOL · estimated";
    $("zk-usd-value").textContent = sol === 0 ? "$0.00" : sol && usdRate > 0 ? "≈ " + fmtUsd(sol * usdRate) : "— USD";
    $("zk-weth-value").hidden = !total;
    $("zk-weth-value").textContent = total ? fmtEthShort(total, 8) + " WETH" : "";
    $("zk-weth-value").title = total ? formatEther(total) + " WETH" : "";
    $("zk-withdraw").hidden = !sum || sum.spendableWethWei <= 0n;
    $("zk-available").textContent = [ZK_CHAINS[selectedChain].label,
      sum?.blockedWethWei ? "Some funds need review" : sum?.pendingWethWei ? "Some funds are in standby" : total ? "Estimated value" : ""
    ].filter(Boolean).join(" · ");
  }

  async function syncVault(retry = true) {
    const session = getUnlockedZkVault();
    if (!session) return;
    const id = ++refreshId;
    const chain = selectedChain;
    const current = () => getUnlockedZkVault() === session && id === refreshId;
    syncButton.disabled = true;
    $("zk-sync-state").textContent = "Syncing…";
    $("zk-sync-state").classList.remove("synced");
    $("zk-sync-detail").textContent = "";
    paintBalance();
    try {
      const info = await ensureRailgunWallet(session.railgunEncryptionKey, session.mnemonic, session.railgunWalletId);
      if (!current()) return;
      displayAddress("zk-address", info.railgunAddress);
      const sum = await syncZkBalancesAndPpoi(chain, info.railgunWalletId);
      if (!current()) return;
      balance = sum;
      // Keep persisted routes on this chain synchronized with live V2 spendable/PPOI state
      if (sum.ppoiStatus === "spendable" && sum.spendableWethWei > 0n) {
        const routes = await listZkRoutes();
        const nowSec = Math.floor(Date.now() / 1000);
        for (const r of routes) {
          if (r.chain !== chain || !r.shieldTxHash || r.phase === "completed" || r.phase === "recovered") continue;
          let changed = false;
          if (r.ppoiStatus !== "spendable") {
            r.ppoiStatus = "spendable";
            changed = true;
          }
          if (r.phase === "ppoi_standby" || r.phase === "shielding") {
            r.phase = "ready_for_exit";
            changed = true;
          }
          if (r.exitChunks) {
            for (const c of r.exitChunks) {
              if (c.status === "pending_ppoi" || c.status === "waiting_timer") {
                c.status = nowSec >= c.releaseAfterUnix ? "ready" : "waiting_timer";
                changed = true;
              }
            }
          }
          if (changed) await saveZkRoute(r);
        }
      }
      $("zk-ppoi-balance").textContent =
        `Spendable: ${formatEther(sum.spendableWethWei)} WETH · Pending: ${formatEther(sum.pendingWethWei)} WETH · Blocked: ${formatEther(sum.blockedWethWei)} WETH (${ppoiLabel(sum.ppoiStatus)})`;
      $("zk-sync-state").textContent = sum.ppoiStatus === "restricted" ? "Review needed" : sum.pendingWethWei ? "Standby active" : "Synced";
      $("zk-sync-state").classList.toggle("synced", sum.ppoiStatus === "spendable" || sum.ppoiStatus === "none");
      await renderZkRoutes();
    } catch (e) {
      if (!current()) return;
      if (retry && selectedChain === chain) {
        window.setTimeout(() => {
          if (current() && !syncButton.disabled) void syncVault(false);
        }, 3500);
      }
      $("zk-sync-state").textContent = "Sync unavailable";
      $("zk-ppoi-balance").textContent = "Balance refresh failed. Try manual sync.";
      $("zk-sync-detail").textContent = e instanceof Error ? e.message : "Unable to sync this network.";
    } finally {
      if (current()) {
        syncButton.disabled = false;
        paintBalance();
        if (chain !== selectedChain) void syncVault();
      }
    }
  }

  async function renderZkVaultState() {
    const exists = await hasZkVault();
    const session = getUnlockedZkVault();
    $("zk-vault-state").textContent = session ? "Unlocked" : "Locked";
    $("zk-vault-state").classList.toggle("synced", !!session);
    $("zk-welcome").textContent = exists ? "Welcome back" : "Your private balance";
    $("zk-intro").textContent = exists ? "Enter your PIN to access this vault." : "Protect your vault with a PIN and save your backup phrase offline.";
    $("zk-onboarding").hidden = !!session;
    $("zk-vault-create").hidden = exists;
    $("zk-vault-import-toggle").hidden = exists;
    $("zk-vault-unlock").hidden = !exists || !!session;
    $("zk-vault-lock").hidden = !session || $("zk-vault-panel").hidden;
    $("zk-vault-tools").hidden = !session;

    if (session) {
      displayAddress("zk-address", session.railgunAddress);
      const previewIdx = session.nextRouteIndex;
      const ks = deriveRouteKeyset(session.mnemonic, previewIdx);
      displayAddress("zk-entry-eoa", ks.entryWallet.address);
      displayAddress("zk-exit-eoa", ks.exitRecoveryWallet.address);
      $("zk-entry-eoa-path").textContent = ks.entryPath;
      $("zk-exit-eoa-path").textContent = ks.exitRecoveryPath;
      $("zk-rec-index").setAttribute("value", String(Math.max(0, previewIdx - 1)));
      $("zk-backup-description").textContent = session.mnemonic.split(" ").length + "-word local key — encrypted in your browser, never leaves this device.";
      paintBalance();
    } else {
      hidePhrase();
      addresses.clear();
      $("zk-transfer-cards").replaceChildren();
    }
  }

  function updateTimers() {
    const now = Math.floor(Date.now() / 1000);
    for (const timer of document.querySelectorAll<HTMLElement>("[data-standby]")) {
      const left = Math.max(0, Number(timer.dataset.standby) - now);
      const action = timer.parentElement?.querySelector<HTMLButtonElement>("[data-ready]");
      if (action && !left && action.dataset.waiting) {
        action.disabled = false;
        delete action.dataset.waiting;
      }
      timer.textContent = left ? [Math.floor(left / 3600), Math.floor(left / 60) % 60, left % 60]
        .map(n => String(n).padStart(2, "0")).join(":") + " remaining" : "Check availability";
    }
  }

  function transferCard(r: ZkRouteRecord, controls: HTMLElement) {
    const card = document.createElement("div");
    card.className = "transfer-card";
    const done = r.phase === "completed";
    const stalled = !done && r.phase !== "ppoi_standby" && r.phase !== "ready_for_exit" && Date.now()/1000 - r.updatedAtUnix > 7200;
    const restricted = r.ppoiStatus === "restricted" || r.phase === "failed" || r.mayanRefunded || r.exitChunks?.some(c => c.status === "refunded" || c.status === "failed");
    const isActivelyProving = (idx: number, status: string) =>
      status === "proving" && activeProvingKeys.has(`${r.id}:${idx}`);
    // A persisted "proving" chunk with no active prover in this tab was interrupted (e.g. network error or reload)
    // and MUST remain retryable rather than appearing stuck on "Delivering".
    const pending = r.exitChunks?.find(
      (c) => c.status !== "completed" && c.status !== "broadcast" && !isActivelyProving(c.index, c.status),
    );
    const broadcastChunk = r.exitChunks?.find((c) => c.status === "broadcast" && Boolean(c.txHash));
    const provingNow = r.exitChunks?.some((c) => isActivelyProving(c.index, c.status)) ?? false;
    const sent = r.exitChunks?.length ? !pending : r.phase === "exiting";
    const ready = r.ppoiStatus === "spendable" && !sent && !restricted;
    const waiting = r.phase === "ppoi_standby" || r.ppoiStatus === "pending_standby";
    const stage = done ? 4 : ready || sent ? 3 : waiting || r.shieldTxHash ? 2 : 1;
    const amount = Number(r.solAmountLamports) / 1e9;
    const headingLabel = done
      ? "Delivered"
      : restricted
        ? "Needs attention"
        : provingNow
          ? "Proving…"
          : sent
            ? "Delivering"
            : ready
              ? "Ready"
              : waiting
                ? "Standby"
                : "In progress";
    const heading = rowEl(ZK_CHAINS[r.chain].label + " · " + headingLabel, fmtSolNum(amount) + " SOL", true);
    heading.title = formatUnits(BigInt(r.solAmountLamports), SOL_DECIMALS) + " SOL sent";
    const steps = document.createElement("ol");
    steps.className = "vault-progress";
    ["Bridging", "1h Privacy Standby", "Ready", "Delivered"].forEach((text, i) => {
      const step = document.createElement("li");
      step.textContent = text;
      if (i < stage) step.dataset.progress = i + 1 === stage && !done ? "current" : "done";
      steps.append(step);
    });
    card.append(heading, steps);
    if (pending?.lastError) {
      const errNote = document.createElement("p");
      errNote.className = "small bad";
      errNote.textContent = pending.lastError;
      card.append(errNote);
    } else if (broadcastChunk?.txHash) {
      const txNote = document.createElement("p");
      txNote.className = "small";
      txNote.textContent = `Tx ${broadcastChunk.txHash.slice(0, 12)}… · Mayan: ${broadcastChunk.mayanStatus || "In flight"}`;
      card.append(txNote);
    }
    const deadline = ready ? pending?.releaseAfterUnix : r.ppoiStandbyUntilUnix;
    const locked = !!deadline && deadline > Date.now()/1000;
    if (done || r.phase === "recovered") return card;
    if (!restricted && !sent && deadline && (locked || waiting)) {
      const timer = document.createElement("span");
      timer.dataset.standby = String(deadline);
      card.append(timer);
    }
    const action = document.createElement("button");
    const exit = controls.querySelector<HTMLButtonElement>(`[data-deliver="${pending?.index ?? 0}"]`);
    const refresh = controls.querySelector<HTMLButtonElement>("[data-refresh]");
    const resume = controls.querySelector<HTMLButtonElement>("[data-resume]");
    if (restricted || (stalled && !resume && !ready && !broadcastChunk)) {
      action.textContent = "Cancel & Refund";
      action.addEventListener("click", () => openRecoveryForRoute(r));
    } else if (ready && exit) {
      action.textContent = pending?.lastError || pending?.status === "proving" ? "Retry delivery to Wallet B" : "Deliver to Wallet B";
      action.dataset.ready = r.chain;
      action.disabled = locked || exit.disabled;
      if (locked) action.dataset.waiting = "true";
      action.addEventListener("click", () => {
        const session = getUnlockedZkVault();
        if (!session || !exit.isConnected || exit.disabled) return;
        $("zk-delivery-address").textContent = pending?.destinationSol ?? r.solDestination;
        $("zk-delivery-amount").textContent = pending ? formatEther(BigInt(pending.grossUnshieldWethWei)) + " WETH" : "Transfer #" + r.routeIndex;
        confirmDelivery = () => {
          if (session !== getUnlockedZkVault() || !exit.isConnected || exit.disabled) {
            $("zk-transfer-note").textContent = "Transfer updated. Review it again.";
            return;
          }
          action.disabled = true;
          $("zk-transfer-note").textContent = "Preparing delivery…";
          exit.click();
        };
        delivery.showModal();
      });
    } else if (broadcastChunk?.txHash) {
      action.textContent = "Check delivery status";
      action.addEventListener("click", async () => {
        action.disabled = true;
        setZkStatus(`Checking Mayan delivery for tx ${broadcastChunk.txHash!.slice(0, 12)}…`);
        try {
          const st = await pollZkExitMayanDelivery(r.id, broadcastChunk.index, broadcastChunk.txHash!, undefined, 1, 1000);
          setZkStatus(
            st.completed
              ? `Delivered to Wallet B!${st.destTxHash ? ` (${st.destTxHash.slice(0, 10)}…)` : ""}`
              : st.refunded
                ? "Mayan order refunded to exitRecoveryEOA — open Advanced & Manual Recovery to sweep."
                : `Mayan status: ${st.rawStatus} (tx ${broadcastChunk.txHash!.slice(0, 12)}…)`,
          );
        } catch (e) {
          setZkStatus(e instanceof Error ? e.message : String(e), true);
        } finally {
          action.disabled = false;
          await renderZkRoutes();
        }
      });
    } else if (!sent && (refresh || resume)) {
      action.textContent = refresh ? "Check status" : "Resume transfer";
      action.addEventListener("click", () => {
        action.disabled = true;
        (refresh ?? resume)!.click();
      });
    } else return card;
    card.append(action);
    return card;
  }

  async function handleStartZkLeg1() {
    if (busy) return;
    const storeState = getSolanaWalletState();
    let wallet = storeState.wallet ?? deps.getSolWallet().wallet;
    let account = storeState.account ?? deps.getSolWallet().account;
    if (!wallet || !account) {
      setZkStatus("Requesting Solana wallet approval…");
      const connected = await deps.ensureSolConnected();
      const refreshed = getSolanaWalletState();
      wallet = connected?.wallet ?? refreshed.wallet ?? deps.getSolWallet().wallet;
      account = connected?.account ?? refreshed.account ?? deps.getSolWallet().account;
      if (!wallet || !account) {
        const errMsg =
          refreshed.lastError ||
          "Solana wallet not connected — approve Phantom or Solflare popup and retry.";
        setZkStatus(errMsg, true);
        return;
      }
      setZkStatus("");
    }

    const inputs = getDestInputs();
    if (chunkSplitsBps.length !== inputs.length) {
      chunkSplitsBps = generateUnevenChunkSplitsBps(inputs.length);
    }
    const solDestinations: { address: string; shareBps: number }[] = [];
    for (let i = 0; i < inputs.length; i++) {
      const addr = inputs[i].value.trim() || (i === 0 ? account.address : "");
      const err = validateAssetAddress("SOL", addr);
      if (err) {
        setZkStatus(`Destination #${i + 1} SOL address invalid: ${err}`, true);
        return;
      }
      solDestinations.push({ address: addr, shareBps: chunkSplitsBps[i] });
    }

    let lamports: bigint;
    try {
      lamports = parseUnits($<HTMLInputElement>("zk-amount").value.trim(), SOL_DECIMALS);
      if (lamports <= 0n) throw new Error();
    } catch {
      setZkStatus("Enter a valid SOL amount.", true);
      return;
    }
    if (!getUnlockedZkVault()) {
      setZkStatus("Create or unlock your local ZK Vault first.", true);
      deps.openVaultDrawer();
      setVaultDrawerTab("zk");
      return;
    }

    busy = true;
    const btn = $<HTMLButtonElement>("zk-start-btn");
    btn.disabled = true;
    try {
      const route = await executeZkLeg1({
        chain: selectedChain,
        solLamports: lamports,
        residualPct,
        solDestination: solDestinations[0].address,
        solDestinations,
        solanaRpcUrl: deps.getSolanaRpc(),
        wallet,
        account,
        onStatus: (msg) => setZkStatus(msg),
      });
      setZkStatus(
        `Leg 1 shielded on ${ZK_CHAINS[route.chain].label}! Tx ${route.shieldTxHash?.slice(0, 12)}… · PPOI: ${ppoiLabel(route.ppoiStatus)}`,
      );
      await renderZkRoutes();
    } catch (e) {
      setZkStatus(e instanceof Error ? e.message : String(e), true);
      await renderZkRoutes();
    } finally {
      busy = false;
      btn.disabled = false;
    }
  }

  // Bind Rail Selector
  $("rail-opt-zk").addEventListener("click", () => setPrivateRail("zk"));
  $("rail-opt-monero").addEventListener("click", () => setPrivateRail("monero"));

  // Bind Vault Drawer Tabs
  $("vault-tab-xmr").addEventListener("click", () => setVaultDrawerTab("xmr"));
  $("vault-tab-zk").addEventListener("click", () => setVaultDrawerTab("zk"));

  // Bind ZK Chain Selector
  $("zk-chain-arb").addEventListener("click", () => setSelectedChain("arbitrum", true));
  $("zk-chain-eth").addEventListener("click", () => setSelectedChain("ethereum", true));

  // Bind Staggered Destination Split Controls
  $("zk-add-dest").addEventListener("click", addStaggeredDestination);
  $("zk-reroll-split").addEventListener("click", () => {
    chunkSplitsBps = generateUnevenChunkSplitsBps(getDestInputs().length);
    syncSplitDisplay();
  });

  // Bind Lazy Waku Broadcaster Connect
  $("zk-waku-connect").addEventListener("click", async () => {
    const btn = $<HTMLButtonElement>("zk-waku-connect");
    btn.disabled = true;
    try {
      const st = await initWakuBroadcaster(selectedChain, applyWakuState);
      applyWakuState(st);
    } catch (e) {
      setZkStatus(e instanceof Error ? e.message : String(e), true);
    } finally {
      btn.disabled = false;
    }
  });

  // Bind Residual Hold Chips
  for (const btn of document.querySelectorAll<HTMLButtonElement>("#zk-residual-chips button[data-zk-hold]")) {
    btn.addEventListener("click", () => {
      const v = btn.dataset.zkHold;
      if (v === "random") {
        residualMode = "random";
        residualPct = sampleZkResidualPct();
      } else {
        residualMode = "fixed";
        residualPct = Number(v ?? "0");
      }
      syncResidualButtons();
      scheduleQuoteRefresh();
    });
  }

  $("zk-amount").addEventListener("input", scheduleQuoteRefresh);
  $("zk-dest").addEventListener("input", scheduleQuoteRefresh);
  $("zk-quote-btn").addEventListener("click", () => void refreshQuoteNow());
  $("zk-start-btn").addEventListener("click", () => void handleStartZkLeg1());

  // Bind ZK Vault Create / Import / Unlock / Lock / Sync / Backup
  $("zk-vault-import-toggle").addEventListener("click", () => {
    const box = $("zk-import-box");
    box.hidden = !box.hidden;
  });

  const enterVault = async (create: boolean) => {
    const pin = $<HTMLInputElement>("zk-pin");
    const imported = $<HTMLInputElement>("zk-import-mnemonic");
    const submit = $<HTMLButtonElement>(create ? "zk-vault-create" : "zk-vault-unlock");
    submit.disabled = true;
    setZkVaultStatus(create ? "Creating your private vault…" : "Unlocking…");
    try {
      if (create) await createOrImportZkVault(pin.value, imported.value.trim() || undefined);
      else await unlockZkVault(pin.value);
      imported.value = "";
      $("zk-import-box").hidden = true;
      setZkVaultStatus("");
      await renderZkVaultState();
      void renderZkRoutes();
      void syncVault();
    } catch (e) {
      setZkVaultStatus(e instanceof Error ? e.message : "Unable to open the vault.", true);
    } finally {
      pin.value = "";
      submit.disabled = false;
    }
  };
  $("zk-vault-create").addEventListener("click", () => void enterVault(true));
  $("zk-vault-unlock").addEventListener("click", () => void enterVault(false));
  $("zk-pin").addEventListener("keydown", e => {
    if (e.key === "Enter") ($("zk-vault-unlock").hidden ? $("zk-vault-create") : $("zk-vault-unlock")).click();
  });

  $("zk-vault-lock").addEventListener("click", () => {
    lockZkVault();
    refreshId++;
    balance = undefined;
    hidePhrase();
    $("zk-vault-tools").hidden = true;
    $("zk-vault-lock").hidden = true;
    $("zk-vault-state").textContent = "Locked";
    $("zk-vault-state").classList.remove("synced");
    advanced.open = false;
    $<HTMLInputElement>("zk-saved").checked = false;
    $("zk-backed").hidden = true;
    $<HTMLInputElement>("zk-pin").value = "";
    $("zk-sync-state").textContent = "Syncing…";
    $("zk-sync-state").classList.remove("synced");
    $("zk-ppoi-balance").textContent = "";
    $("zk-sync-detail").textContent = "";
    $("zk-transfer-note").textContent = "";
    $("zk-rec-status").textContent = "";
    void renderZkVaultState();
    setZkVaultStatus("");
    drawer.scrollTop = 0;
  });

  $("zk-seed-reveal").addEventListener("click", () => {
    const session = getUnlockedZkVault();
    if (!session) return;
    if (!$("zk-phrase").hidden) return hidePhrase();
    $("zk-seed-pre").textContent = session.mnemonic;
    $("zk-phrase").hidden = false;
    $("zk-seed-reveal").textContent = "Hide Backup Phrase";
    $("zk-seed-reveal").setAttribute("aria-expanded", "true");
  });
  $("zk-copy-phrase").addEventListener("click", () => {
    if (!$("zk-phrase").hidden) void copyValue($("zk-copy-phrase"), getUnlockedZkVault()?.mnemonic ?? "");
  });
  $("zk-saved").addEventListener("change", () => {
    $("zk-backed").hidden = !$<HTMLInputElement>("zk-saved").checked;
    if (!$("zk-backed").hidden) hidePhrase();
  });
  for (const btn of document.querySelectorAll<HTMLButtonElement>("[data-copy]")) {
    btn.addEventListener("click", () => void copyValue(btn, addresses.get(btn.dataset.copy!) ?? ""));
  }
  syncButton.addEventListener("click", () => void syncVault());
  $("zk-deliver-confirm").addEventListener("click", () => {
    const proceed = confirmDelivery;
    confirmDelivery = undefined;
    delivery.close();
    proceed?.();
  });
  delivery.addEventListener("close", () => { if (!delivery.open) confirmDelivery = undefined; });
  $("zk-withdraw").addEventListener("click", () => {
    const ready = $("zk-transfer-cards").querySelectorAll<HTMLButtonElement>(`[data-ready="${selectedChain}"]:enabled`);
    if (ready.length === 1) return ready[0].click();
    $("zk-transfer-note").textContent = ready.length ? "Choose a transfer to review its destination." : "No delivery is ready on this network. Check your transfer status or open manual recovery.";
    $("zk-transfers").scrollIntoView({block:"center"});
  });
  $("zk-view-transfers").addEventListener("click", () => {
    deps.openVaultDrawer();
    setVaultDrawerTab("zk");
  });
  $("wallet-open").addEventListener("click", () => {
    setVaultDrawerTab(activeRail === "zk" && !$("route-card").hidden ? "zk" : "xmr");
  });
  drawer.addEventListener("toggle", () => {
    window.clearInterval(countdown);
    if (drawer.open) {
      updateTimers();
      countdown = window.setInterval(updateTimers, 1000);
    }
  });

  // Bind 1-Click Emergency Recovery Panel
  $("zk-rec-sweep-entry").addEventListener("click", async () => {
    const session = getUnlockedZkVault();
    if (!session) return setRecoveryStatus("Unlock ZK Vault first.", true);
    const chain = $<HTMLSelectElement>("zk-rec-chain").value as ZkChainKey;
    const idx = Number($<HTMLInputElement>("zk-rec-index").value || "0");
    const dest = $<HTMLInputElement>("zk-rec-dest").value.trim();
    if (!isAddress(dest)) return setRecoveryStatus("Enter a valid destination EVM address (0x…).", true);
    try {
      setRecoveryStatus(`Sweeping entryEOA #${idx} on ${ZK_CHAINS[chain].label}…`);
      const res = await sweepEntryEoa(chain, session.mnemonic, idx, dest);
      setRecoveryStatus(`Swept ${fmtEthShort(res.sweptWei)} ETH from ${res.from} · tx ${res.txHash}`);
    } catch (e) {
      setRecoveryStatus(e instanceof Error ? e.message : String(e), true);
    }
  });

  $("zk-rec-unshield-origin").addEventListener("click", async () => {
    const session = getUnlockedZkVault();
    if (!session) return setRecoveryStatus("Unlock ZK Vault first.", true);
    const chain = $<HTMLSelectElement>("zk-rec-chain").value as ZkChainKey;
    const idx = Number($<HTMLInputElement>("zk-rec-index").value || "0");
    const shieldTx = $<HTMLInputElement>("zk-rec-shield-tx").value.trim();
    if (!/^0x[0-9a-fA-F]{64}$/.test(shieldTx)) {
      return setRecoveryStatus("Enter the 0x… shield transaction hash (64 hex chars).", true);
    }
    try {
      setRecoveryStatus("Initializing Railgun engine for Unshield-to-Origin…");
      const info = await ensureRailgunWallet(
        session.railgunEncryptionKey,
        session.mnemonic,
        session.railgunWalletId,
      );
      const res = await executeUnshieldToOrigin(
        chain,
        session.mnemonic,
        idx,
        info.railgunWalletId,
        session.railgunEncryptionKey,
        shieldTx,
        (pct, st) => setRecoveryStatus(`Unshield to Origin (${pct}%): ${st}`),
      );
      setRecoveryStatus(`Unshielded back to entryEOA ${res.originAddress} · tx ${res.txHash}`);
    } catch (e) {
      setRecoveryStatus(e instanceof Error ? e.message : String(e), true);
    }
  });

  $("zk-rec-sweep-exit").addEventListener("click", async () => {
    const session = getUnlockedZkVault();
    if (!session) return setRecoveryStatus("Unlock ZK Vault first.", true);
    const chain = $<HTMLSelectElement>("zk-rec-chain").value as ZkChainKey;
    const idx = Number($<HTMLInputElement>("zk-rec-index").value || "0");
    const dest = $<HTMLInputElement>("zk-rec-dest").value.trim();
    if (!isAddress(dest)) return setRecoveryStatus("Enter a valid destination EVM address (0x…).", true);
    try {
      setRecoveryStatus(`Sweeping exitRecoveryEOA #${idx} (WETH / ETH) on ${ZK_CHAINS[chain].label}…`);
      const res = await sweepExitRecoveryEoa(chain, session.mnemonic, idx, dest, ZK_CHAINS[chain].wethAddress);
      setRecoveryStatus(`Recovered ${fmtEthShort(res.amountWei)} (${res.asset}) from ${res.from} · tx ${res.txHash}`);
    } catch (e) {
      setRecoveryStatus(e instanceof Error ? e.message : String(e), true);
    }
  });

  drawer.addEventListener("close", () => {
    hidePhrase();
    advanced.open = false;
    window.clearInterval(countdown);
    setVaultDrawerTab("xmr");
  });

  // Initial state: ZK Rail LIVE NOW default while HALTXMRCHAIN=1, default amount 1.0 SOL preview.
  syncResidualButtons();
  syncSplitDisplay();
  syncSolDisplay();
  setPrivateRail("zk");
  setVaultDrawerTab("xmr");
  void renderZkRoutes();
  void renderZkVaultState();

  return {
    setPrivateRail,
    getPrivateRail: () => activeRail,
    syncSolWalletState(pubkey: string, balance?: string, balanceError?: string) {
      const prev = solPubkey;
      solPubkey = pubkey;
      solBalance = balance;
      solBalanceErr = balanceError;
      syncSolDisplay(prev);
    },
    syncMoneroPoolStatus(haltXmrChain: number | null, xmrPoolLive: boolean) {
      const sub = $("rail-opt-monero-sub");
      if (xmrPoolLive && haltXmrChain === 0) {
        sub.textContent = "THORChain XMR LIVE + xmr-ptlc";
      } else {
        sub.textContent = "Live 1-Way OTC · THORChain Pending";
      }
    },
    openZkVaultTab() {
      deps.openVaultDrawer();
      setVaultDrawerTab("zk");
    },
    refreshQuoteNow,
  };
}
