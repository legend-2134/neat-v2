// Pure DOM-node UI controller for Neat's Multi-Leg ZK Private Route
// (deBridge DLN -> Railgun Arbitrum/Ethereum -> Mayan Swift) and unified ZK Vault + Recovery panel.

import { formatEther, isAddress } from "ethers";
import { parseUnits, SOL_DECIMALS } from "../amounts";
import { validateAssetAddress } from "../thor-assets";
import type { StdAccount, StdWallet } from "../wallet";
import {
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
  estimateZkMultiLegQuote,
  executeRailgunToMayanExit,
  executeZkLeg1,
  refreshZkRoutePpoi,
  sampleZkResidualPct,
  shieldAndTrackZkRoute,
  type ZkMultiLegQuote,
} from "../lib/zkRoute";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

export interface ZkUiDeps {
  getSolWallet: () => { wallet: StdWallet | null; account: StdAccount | null };
  getSolBalance: () => string | undefined;
  openSolConnect: () => void;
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
  return n.toFixed(6).replace(/\.?0+$/, "");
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

export function mountZkUi(deps: ZkUiDeps): ZkUiHandle {
  registerZkVaultUnloadZeroize();

  let activeRail: "zk" | "monero" = "zk";
  let selectedChain: ZkChainKey = "arbitrum";
  let userPinnedChain = false;
  let residualMode: "fixed" | "random" = "random";
  let residualPct = sampleZkResidualPct();
  let lastQuote: ZkMultiLegQuote | null = null;
  let quoteReqSeq = 0;
  let quoteDebounce: number | undefined;
  let busy = false;
  let solPubkey = "";
  let solBalance: string | undefined;
  let solBalanceErr: string | undefined;

  const setZkStatus = (msg: string, bad = false) => {
    const node = $("zk-status");
    node.textContent = msg;
    node.classList.toggle("bad", bad);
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

  function setPrivateRail(rail: "zk" | "monero") {
    activeRail = rail;
    $("rail-opt-zk").setAttribute("aria-pressed", String(rail === "zk"));
    $("rail-opt-monero").setAttribute("aria-pressed", String(rail === "monero"));
    $("zk-route-panel").hidden = rail !== "zk";
    $("xmr-route-panel").hidden = rail !== "monero";
    if (rail === "zk" && !lastQuote) void refreshQuoteNow();
  }

  function setVaultDrawerTab(tab: "xmr" | "zk") {
    $("vault-tab-xmr").setAttribute("aria-pressed", String(tab === "xmr"));
    $("vault-tab-zk").setAttribute("aria-pressed", String(tab === "zk"));
    $("xmr-vault-panel").hidden = tab !== "xmr";
    $("zk-vault-panel").hidden = tab !== "zk";
    if (tab === "zk") void renderZkVaultState();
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

  function syncSolDisplay() {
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
    if (solPubkey && !destInput.value.trim()) {
      destInput.value = solPubkey;
    }
  }

  function renderQuoteCard(q: ZkMultiLegQuote | null, errMsg?: string) {
    const card = $("zk-quote-card");
    const rows = $("zk-quote-rows");
    const warn = $("zk-quote-warning");
    rows.replaceChildren();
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
    const solInStr = (Number(q.solInputLamports) / 1e9).toFixed(4).replace(/\.?0+$/, "");
    const opExpSol = (Number(q.leg1.srcOperatingExpenseLamports) / 1e9).toFixed(5).replace(/\.?0+$/, "");
    rows.append(
      rowEl(
        `Leg 1 · deBridge DLN (${cfg.label})`,
        `${solInStr} SOL → ${fmtEthShort(q.leg1.dstEthOutWei)} ETH (+${opExpSol} SOL op fee · ~${q.leg1.etaSeconds}s)`,
      ),
      rowEl(
        "Entry EOA recovery gas reserve",
        `${fmtEthShort(q.railgun.gasReserveKeptWei)} ETH kept in entryEOA`,
      ),
      rowEl(
        "Railgun Shield + Unshield (0.50%)",
        `${fmtEthShort(q.railgun.totalProtocolFeeWei)} WETH (0.25% + 0.25%) + ~${fmtEthShort(q.railgun.broadcasterGasWei)} WETH gas`,
      ),
      rowEl(
        "Residual kept in 0zk vault",
        `${fmtEthShort(q.railgun.residualWethWei)} WETH (${q.railgun.residualPct}%)`,
      ),
      rowEl(
        `Leg 2 · Mayan ${q.leg2.quoteType}`,
        `${fmtEthShort(q.leg2.inputWethWei)} WETH → ~${fmtSolNum(q.leg2.expectedSolOut)} SOL (~${q.leg2.clientEta})`,
      ),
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
    $("zk-quote-meta").textContent = `Quoting deBridge + Railgun (${ZK_CHAINS[selectedChain].label}) + Mayan Swift…`;

    try {
      const destVal = $<HTMLInputElement>("zk-dest").value.trim();
      const validDest = destVal && validateAssetAddress("SOL", destVal) === null ? destVal : undefined;
      const q = await estimateZkMultiLegQuote({
        chain: selectedChain,
        solLamports: lamports,
        residualPct,
        destinationAddress: validDest,
      });
      if (reqId !== quoteReqSeq) return;

      // Auto-recommend Ethereum if USD >= $5,000 and user hasn't manually pinned Arbitrum.
      if (!userPinnedChain && recommendZkChain(q.usdEstimate) !== selectedChain) {
        selectedChain = q.recommendedChain;
        $("zk-chain-arb").setAttribute("aria-pressed", String(selectedChain === "arbitrum"));
        $("zk-chain-eth").setAttribute("aria-pressed", String(selectedChain === "ethereum"));
        const qRec = await estimateZkMultiLegQuote({
          chain: selectedChain,
          solLamports: lamports,
          residualPct,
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

  async function renderZkRoutes() {
    const listEl = $("zk-routes-list");
    const routes = await listZkRoutes().catch(() => [] as ZkRouteRecord[]);
    listEl.replaceChildren();
    if (routes.length === 0) {
      listEl.hidden = true;
      return;
    }
    listEl.hidden = false;
    const title = document.createElement("strong");
    title.textContent = `Active ZK Routes (${routes.length})`;
    listEl.append(title);

    for (const r of routes.slice(0, 6)) {
      const box = document.createElement("div");
      box.className = "zk-route-item";

      const head = document.createElement("div");
      head.className = "row";
      const idEl = document.createElement("strong");
      idEl.textContent = `${ZK_CHAINS[r.chain].label} #${r.routeIndex}`;
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = r.phase === "ready_for_exit" ? "Ready for Broadcaster Exit" : ppoiLabel(r.ppoiStatus);
      head.append(idEl, badge);

      const meta = document.createElement("p");
      meta.className = "small";
      const standbyLeft =
        r.ppoiStandbyUntilUnix
          ? Math.max(0, r.ppoiStandbyUntilUnix - Math.floor(Date.now() / 1000))
          : 0;
      const parts = [
        `Phase: ${r.phase}`,
        `Entry EOA: ${r.entryEoaAddress.slice(0, 8)}…${r.entryEoaAddress.slice(-4)}`,
        `Exit Recovery: ${r.exitRecoveryEoaAddress.slice(0, 8)}…${r.exitRecoveryEoaAddress.slice(-4)}`,
      ];
      if (r.shieldedWei) parts.push(`Shielded: ${fmtEthShort(BigInt(r.shieldedWei))} WETH`);
      if (standbyLeft > 0 && r.ppoiStatus === "pending_standby") {
        parts.push(`Standby left: ~${fmtMinutes(standbyLeft)}`);
      }
      if (r.lastError) parts.push(`Error: ${r.lastError}`);
      meta.textContent = parts.join(" · ");

      const actions = document.createElement("div");
      actions.className = "row";

      if (r.phase === "eth_landed" || (r.phase === "failed" && !r.shieldTxHash && r.solanaTxSig)) {
        const shieldBtn = document.createElement("button");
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

      if (r.ppoiStatus === "spendable") {
        const exitBtn = document.createElement("button");
        exitBtn.className = "primary";
        exitBtn.textContent = "Prepare Broadcaster Exit";
        exitBtn.addEventListener("click", async () => {
          try {
            const res = await executeRailgunToMayanExit(r.id);
            setZkStatus(res.note);
          } catch (e) {
            setZkStatus(e instanceof Error ? e.message : String(e), true);
          }
        });
        actions.append(exitBtn);
      }

      const recBtn = document.createElement("button");
      recBtn.textContent = "Recovery";
      recBtn.addEventListener("click", () => {
        $<HTMLSelectElement>("zk-rec-chain").value = r.chain;
        $<HTMLInputElement>("zk-rec-index").value = String(r.routeIndex);
        $<HTMLInputElement>("zk-rec-shield-tx").value = r.shieldTxHash ?? "";
        deps.openVaultDrawer();
        setVaultDrawerTab("zk");
      });
      actions.append(recBtn);

      box.append(head, meta, actions);
      listEl.append(box);
    }
  }

  async function renderZkVaultState() {
    const exists = await hasZkVault();
    const session = getUnlockedZkVault();
    $("zk-vault-state").textContent = session ? "Unlocked" : exists ? "Locked" : "New";
    $("zk-vault-create").hidden = exists;
    $("zk-vault-import-toggle").hidden = exists;
    $("zk-vault-unlock").hidden = !exists || !!session;
    $("zk-vault-lock").hidden = !session;
    $("zk-vault-tools").hidden = !session;

    if (session) {
      $("zk-address").textContent = session.railgunAddress || "Initializing 0zk wallet on first sync…";
      const previewIdx = session.nextRouteIndex;
      const ks = deriveRouteKeyset(session.mnemonic, previewIdx);
      $("zk-entry-eoa").textContent = `${ks.entryWallet.address} (${ks.entryPath})`;
      $("zk-exit-eoa").textContent = `${ks.exitRecoveryWallet.address} (${ks.exitRecoveryPath})`;
      $("zk-rec-index").setAttribute("value", String(Math.max(0, previewIdx - 1)));
    } else {
      $("zk-seed-pre").textContent = "";
      $("zk-seed-pre").classList.add("hidden");
    }
  }

  async function handleStartZkLeg1() {
    if (busy) return;
    const { wallet, account } = deps.getSolWallet();
    if (!wallet || !account) {
      setZkStatus("Connect your Solana wallet first.", true);
      deps.openSolConnect();
      return;
    }
    const dest = $<HTMLInputElement>("zk-dest").value.trim() || account.address;
    const destErr = validateAssetAddress("SOL", dest);
    if (destErr) {
      setZkStatus(`Destination SOL address invalid: ${destErr}`, true);
      return;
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
        solDestination: dest,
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

  $("zk-vault-create").addEventListener("click", async () => {
    const pin = $<HTMLInputElement>("zk-pin").value;
    const imported = $<HTMLInputElement>("zk-import-mnemonic").value.trim() || undefined;
    try {
      setZkVaultStatus("Encrypting BIP-39 ZK Vault locally…");
      const session = await createOrImportZkVault(pin, imported);
      $<HTMLInputElement>("zk-import-mnemonic").value = "";
      $("zk-import-box").hidden = true;
      await renderZkVaultState();
      setZkVaultStatus("ZK Vault created. Initializing Railgun 0zk wallet…");
      const info = await ensureRailgunWallet(session.railgunEncryptionKey, session.mnemonic);
      await renderZkVaultState();
      setZkVaultStatus(`ZK Vault ready (${info.railgunAddress.slice(0, 14)}…). Back up your BIP-39 phrase offline.`);
    } catch (e) {
      setZkVaultStatus(e instanceof Error ? e.message : String(e), true);
    }
  });

  $("zk-vault-unlock").addEventListener("click", async () => {
    const pin = $<HTMLInputElement>("zk-pin").value;
    try {
      setZkVaultStatus("Decrypting local ZK Vault…");
      const session = await unlockZkVault(pin);
      await renderZkVaultState();
      if (!session.railgunAddress) {
        setZkVaultStatus("Loading Railgun 0zk wallet…");
        await ensureRailgunWallet(session.railgunEncryptionKey, session.mnemonic, session.railgunWalletId);
        await renderZkVaultState();
      }
      setZkVaultStatus("ZK Vault unlocked.");
    } catch (e) {
      setZkVaultStatus(e instanceof Error ? e.message : String(e), true);
    }
  });

  $("zk-vault-lock").addEventListener("click", () => {
    lockZkVault();
    $<HTMLInputElement>("zk-pin").value = "";
    void renderZkVaultState();
    setZkVaultStatus("ZK Vault locked and zeroized from memory.");
  });

  $("zk-seed-reveal").addEventListener("click", () => {
    const session = getUnlockedZkVault();
    if (!session) return;
    const pre = $("zk-seed-pre");
    if (!pre.classList.contains("hidden")) {
      pre.textContent = "";
      pre.classList.add("hidden");
      $("zk-seed-reveal").textContent = "Reveal 12-word BIP-39 seed";
      return;
    }
    pre.textContent = [
      "12-WORD BIP-39 ZK VAULT SEED (controls 0zk + entryEOA + exitRecoveryEOA — store offline):",
      session.mnemonic,
    ].join("\n");
    pre.classList.remove("hidden");
    $("zk-seed-reveal").textContent = "Hide seed";
  });

  $("zk-sync-ppoi").addEventListener("click", async () => {
    const session = getUnlockedZkVault();
    if (!session) return setZkVaultStatus("Unlock ZK Vault first.", true);
    try {
      setZkVaultStatus(`Syncing Railgun ${ZK_CHAINS[selectedChain].label} balances & PPOI…`);
      const info = await ensureRailgunWallet(
        session.railgunEncryptionKey,
        session.mnemonic,
        session.railgunWalletId,
      );
      const sum = await syncZkBalancesAndPpoi(selectedChain, info.railgunWalletId);
      $("zk-ppoi-balance").textContent =
        `Spendable: ${fmtEthShort(sum.spendableWethWei)} WETH · Pending: ${fmtEthShort(sum.pendingWethWei)} WETH · Blocked: ${fmtEthShort(sum.blockedWethWei)} WETH (${ppoiLabel(sum.ppoiStatus)})`;
      await renderZkVaultState();
      setZkVaultStatus("PPOI sync complete.");
    } catch (e) {
      setZkVaultStatus(e instanceof Error ? e.message : String(e), true);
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

  $("wallet-card").addEventListener("close", () => {
    $("zk-seed-pre").textContent = "";
    $("zk-seed-pre").classList.add("hidden");
    $("zk-seed-reveal").textContent = "Reveal 12-word BIP-39 seed";
  });

  // Initial state: ZK Rail LIVE NOW default while HALTXMRCHAIN=1, default amount 1.0 SOL preview.
  syncResidualButtons();
  syncSolDisplay();
  setPrivateRail("zk");
  void renderZkRoutes();
  void renderZkVaultState();

  return {
    setPrivateRail,
    getPrivateRail: () => activeRail,
    syncSolWalletState(pubkey: string, balance?: string, balanceError?: string) {
      solPubkey = pubkey;
      solBalance = balance;
      solBalanceErr = balanceError;
      syncSolDisplay();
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
