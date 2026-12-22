// Neat v2 4-Field 1-Click Consumer UI Controller (zero innerHTML, 100% safe DOM APIs).
//
// Preserves all existing v1 Self-Hosted ZK, Native Monero, Swap, P2P OTC, and Vault panels
// behind the rail selector while making 1-Click (v2) the clean default consumer experience.

import { hexlify, keccak256, toUtf8Bytes } from "ethers";
import { parseUnits, SOL_DECIMALS } from "../amounts";
import { base58Encode } from "../base58";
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
  getV2Config,
  samplePrivacyTimings,
  type V2PrivacyLevel,
} from "./config";
import {
  buildComplianceReceipt,
  downloadComplianceReceipt,
  formatComplianceReceiptSummary,
  screenIngressWalletA,
  validateDistinctRecipient,
  type V2TransferRecord,
} from "./compliance";
import {
  encodeEmergencyRefundCalldata,
  sealRoflJobPayload,
  signExitIntent,
  signUsdcTransferWithAuthorization,
  solanaPubkeyToBytes32Hex,
  type RoflJobPayloadWire,
  type TrackBExitParams,
  type TrackBShieldParams,
} from "./crypto";
import { requestV2TransferKeysFromSolanaWallet } from "./keys";
import { solveHashcashPowAsync } from "./pow";
import {
  discoverRoflEnclaveMetadata,
  fetchV2AllInQuote,
  loadV2Transfers,
  nextV2TransferIndex,
  pollSapphireJobStatus,
  queryPredictedShieldForwarder,
  queryRailgunTreeNumber,
  submitSealedJobToRoflRelay,
  upsertV2Transfer,
  type RoflEnclaveMetadata,
  type V2AllInQuote,
} from "./rofl";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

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

function statusPillLabel(st: V2TransferRecord["status"]): string {
  switch (st) {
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

export function mountV2Ui(deps: V2UiDeps): V2UiHandle {
  const cfg = getV2Config();
  let activeRail: "v2" | "zk" | "monero" = "v2";
  let privacyLevel: V2PrivacyLevel = "standard";
  let solPubkey = "";
  let solBalance: string | undefined;
  let solBalanceErr: string | undefined;
  let lastQuote: V2AllInQuote | null = null;
  let cachedEnclaveMeta: RoflEnclaveMetadata | null = null;
  let quoteSeq = 0;
  let quoteTimer: number | undefined;
  let pollTimer: number | undefined;
  let busy = false;
  let activeTransfer: V2TransferRecord | null = loadV2Transfers()[0] ?? null;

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
    validateRecipientInput();
  }

  function validateRecipientInput(): boolean {
    const inp = $<HTMLInputElement>("v2-dest");
    if (!inp) return false;
    const raw = inp.value.trim();
    if (!raw) {
      setDestHint("Use a fresh destination Solana wallet (distinct from Wallet A).", false);
      return false;
    }
    const check = validateDistinctRecipient(solPubkey, raw);
    if (!check.ok) {
      setDestHint(check.message, true);
      return false;
    }
    setDestHint("Distinct Solana recipient verified.", false);
    return true;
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
      makeInfoRow("Leg 2 Mayan Referrer", "0x0 (Zero Fingerprint)"),
    );
  }

  function renderQuotePreview(q: V2AllInQuote | null, errMsg?: string) {
    const trancheEl = $("v2-tranche-pill");
    const chainEl = $("v2-chain-pill");
    const feeEl = $("v2-fee-summary");
    const detailEl = $("v2-fee-breakdown");

    if (detailEl) detailEl.replaceChildren();

    if (errMsg) {
      if (trancheEl) trancheEl.textContent = "—";
      if (chainEl) chainEl.textContent = "Adjust amount";
      if (feeEl) feeEl.textContent = errMsg;
      if (feeEl) feeEl.classList.add("bad");
      return;
    }

    if (feeEl) feeEl.classList.remove("bad");
    if (!q) {
      if (trancheEl) trancheEl.textContent = "Estimating…";
      if (chainEl) chainEl.textContent = "Auto Arbitrum / Ethereum";
      if (feeEl) feeEl.textContent = "Fetching live Native USDC tranche quote…";
      return;
    }

    const totalPct = (q.totalEstimatedFeeBps / 100).toFixed(2);
    const targetUsd = (Number(q.selection.tierSizing.standardizedLeg1TargetUsdc) / 1e6).toFixed(2);
    const bandMinUsd = (Number(q.selection.tierSizing.bandMinPostShieldUsdc) / 1e6).toFixed(2);
    const bandMaxUsd = (Number(q.selection.tierSizing.bandMaxPostShieldUsdc) / 1e6).toFixed(2);
    if (trancheEl) {
      trancheEl.textContent = `$${q.selection.trancheUsd.toLocaleString()} USDC bucket`;
    }
    if (chainEl) {
      chainEl.textContent = `${cfg.chains[q.selection.chain].label} · Target $${targetUsd} pre-shield`;
    }
    if (feeEl) {
      const calSol = (Number(q.calibratedSolLamports) / 1e9).toFixed(4);
      feeEl.textContent = `Send ${calSol} SOL → Est. ~${q.estimatedNetSolOut.toFixed(4)} SOL delivered · All-in ~${totalPct}% (${V2_PRIVACY_PRESETS[privacyLevel].label})`;
    }
    if (detailEl) {
      detailEl.append(
        makeInfoRow("Leg 1 Bridge", q.leg1BridgeLabel),
        makeInfoRow("Standardized Pre-Shield Target", `$${targetUsd} USDC (band $${bandMinUsd}–$${bandMaxUsd})`),
        makeInfoRow("Leg 1 Neat Fee (transparent)", `${(q.leg1FeeBps / 100).toFixed(2)}% (${q.leg1FeeBps} bps)`),
        makeInfoRow("Railgun Shield + Unshield", `${(q.railgunFeeBps / 100).toFixed(2)}% (0.25% × 2)`),
        makeInfoRow("Mayan SWIFT V2 Exit", `~${(q.mayanSpreadBps / 100).toFixed(2)}% · Referrer 0x0`),
        makeInfoRow(
          "Private 0zk Change Buffer",
          `~$${(Number(q.selection.estimatedChangeUsdc) / 1e6).toFixed(2)} USDC kept privately`,
        ),
      );
    }
  }

  function renderConfirmationCard() {
    const card = $("v2-confirm-card");
    if (!card) return;
    if (!activeTransfer) {
      card.hidden = true;
      return;
    }
    card.hidden = false;
    $("v2-confirm-status-pill").textContent = statusPillLabel(activeTransfer.status);
    $("v2-confirm-job-id").textContent = fmtShortHex(activeTransfer.jobId, 14, 10);
    $("v2-confirm-meta").textContent =
      `$${activeTransfer.trancheUsd} ${cfg.chains[activeTransfer.chain].label} → ${fmtShortHex(activeTransfer.walletB, 6, 6)} · ${V2_PRIVACY_PRESETS[activeTransfer.privacyLevel].label}`;
    const summaryPre = $("v2-receipt-pre");
    if (summaryPre && !summaryPre.hidden) {
      summaryPre.textContent = formatComplianceReceiptSummary(buildComplianceReceipt(activeTransfer));
    }
  }

  async function pollActiveTransferStatus() {
    if (!activeTransfer || activeTransfer.status === "delivered" || activeTransfer.status === "aborted_to_origin") {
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

  async function refreshQuoteNow() {
    if (activeRail !== "v2") return;
    const raw = $<HTMLInputElement>("v2-amount")?.value.trim() ?? "";
    if (!raw) {
      lastQuote = null;
      renderQuotePreview(null, "Enter a SOL amount (min ~$26 / max $5,000 USDC).");
      return;
    }
    let lamports: bigint;
    try {
      lamports = parseUnits(raw, SOL_DECIMALS);
      if (lamports <= 0n) throw new Error();
    } catch {
      lastQuote = null;
      renderQuotePreview(null, "Enter a valid positive SOL amount.");
      return;
    }

    const seq = ++quoteSeq;
    renderQuotePreview(null);
    try {
      const q = await fetchV2AllInQuote({
        solLamports: lamports,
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

  async function handleSendPrivately() {
    if (busy) return;
    setStatus("");

    // 1. Connect Solana Wallet A interactively if disconnected
    const storeState = getSolanaWalletState();
    let wallet: StdWallet | null = storeState.wallet ?? deps.getSolWallet().wallet;
    let account: StdAccount | null = storeState.account ?? deps.getSolWallet().account;
    if (!wallet || !account) {
      setStatus("Requesting Solana wallet connection…");
      const connected = await deps.ensureSolConnected();
      const refreshed = getSolanaWalletState();
      wallet = connected?.wallet ?? refreshed.wallet ?? deps.getSolWallet().wallet;
      account = connected?.account ?? refreshed.account ?? deps.getSolWallet().account;
      if (!wallet || !account) {
        setStatus(
          refreshed.lastError || "Connect Phantom or Solflare to start your private transfer.",
          true,
        );
        return;
      }
    }

    // 2. Validate Wallet B !== Wallet A & amount
    const recipientCheck = validateDistinctRecipient(account.address, $<HTMLInputElement>("v2-dest").value);
    if (!recipientCheck.ok) {
      setDestHint(recipientCheck.message, true);
      setStatus(recipientCheck.message, true);
      return;
    }

    let lamports: bigint;
    try {
      lamports = parseUnits($<HTMLInputElement>("v2-amount").value.trim(), SOL_DECIMALS);
      if (lamports <= 0n) throw new Error();
    } catch {
      setStatus("Enter a valid positive SOL amount.", true);
      return;
    }

    busy = true;
    const sendBtn = $<HTMLButtonElement>("v2-send-btn");
    sendBtn.disabled = true;

    try {
      // 3. Gate 1: Dual-Gate Pre-Ingress Screening (Wallet A ONLY, fail-closed)
      setStatus("Running pre-ingress compliance check on Wallet A…");
      const screening = await screenIngressWalletA(account.address, {
        complianceApiUrl: cfg.complianceApiUrl,
        failClosedOnApiError: true,
      });
      if (!screening.allowed) {
        throw new Error(screening.reason || "Transfer blocked by pre-ingress compliance check.");
      }

      // 4. Refresh quote & verify chain/factory/relay configuration
      setStatus("Fetching live Native USDC tranche quote…");
      const initialQuote = await fetchV2AllInQuote({
        solLamports: lamports,
        cfg,
        walletA: account.address,
      });
      lastQuote = initialQuote;
      renderQuotePreview(initialQuote);

      const chainCfg = cfg.chains[initialQuote.selection.chain];
      if (!chainCfg.exitRouterAddress) {
        throw new Error(`NeatExitRouter is not yet configured for ${chainCfg.label}.`);
      }
      if (!chainCfg.shieldFactoryAddress) {
        throw new Error(
          `ShieldForwarderFactory is not configured for ${chainCfg.label} (set VITE_${chainCfg.key === "arbitrum" ? "ARB" : "ETH"}_SHIELD_FACTORY).`,
        );
      }
      if (!cfg.roflRelayUrls.length) {
        throw new Error("ROFL relay URL is not configured (set VITE_ROFL_RELAY_URLS or VITE_ROFL_RELAY_URL).");
      }

      // 5. Discover attested enclave X25519 pubkey from Oasis Sapphire
      setStatus("Verifying attested Oasis ROFL enclave public key…");
      const enclave = await ensureEnclaveDiscovery();

      // 6. Deterministic single-signature key derivation (1 Phantom signMessage, zero seed wall!)
      const transferIndex = nextV2TransferIndex();
      setStatus("Approve 1 signature in Phantom to derive isolated private transfer keys…");
      const keys = await requestV2TransferKeysFromSolanaWallet(wallet, account, transferIndex);

      const nowUnix = Math.floor(Date.now() / 1000);
      const timings = samplePrivacyTimings(privacyLevel, nowUnix);
      const refundAfter = nowUnix + V2_REFUND_DELAY_SECS;

      // 7. Compute counterfactual CREATE2 ShieldForwarder address on target chain
      const shieldParams: TrackBShieldParams = {
        npk: keys.npkHex,
        encryptedBundle: keys.shieldEncryptedBundle,
        shieldKey: keys.shieldKeyHex,
        recoveryAddr: keys.unshieldToOriginEoa.address,
        refundAfter,
        maxKeeperTipUsdc: chainCfg.defaultKeeperTipUsdc,
      };
      setStatus(`Computing counterfactual ${chainCfg.label} ShieldForwarder address…`);
      const [predictedForwarder, liveTreeNumber] = await Promise.all([
        queryPredictedShieldForwarder(chainCfg, shieldParams),
        queryRailgunTreeNumber(chainCfg),
      ]);

      // 8. Re-quote Leg 1 SOL -> Native USDC explicitly targeting `predictedForwarder` at the tier's calibrated SOL input
      setStatus("Locking standardized Leg 1 SOL → Native USDC bridge route…");
      const liveQuote = await fetchV2AllInQuote({
        solLamports: initialQuote.calibratedSolLamports,
        cfg,
        walletA: account.address,
        predictedForwarder,
      });
      if (!liveQuote.leg1SolanaTxBytes) {
        throw new Error("Leg 1 bridge did not return a signable Solana transaction — retry shortly.");
      }

      // 9. Pre-sign Native USDC EIP-3009 + NeatExitRouter EIP-712 ExitIntent (`referrer = 0x0`)
      const jobIdBytes = new Uint8Array(32);
      crypto.getRandomValues(jobIdBytes);
      const jobIdHex = hexlify(jobIdBytes);
      const authNonceHex = keccak256(toUtf8Bytes(`neat-v2-auth:${jobIdHex}`));
      const intentSaltHex = keccak256(toUtf8Bytes(`neat-v2-salt:${jobIdHex}`));

      const exitParams: TrackBExitParams = {
        destSolanaWallet: solanaPubkeyToBytes32Hex(recipientCheck.walletB),
        exitRecoveryEoa: keys.exitRecoveryEoa.address,
        maxSlippageBps: 300,
        notBefore: timings.targetDwellUnix,
        auctionDuration: 300,
        maxKeeperTipUsdc: chainCfg.defaultKeeperTipUsdc,
        gasDropSol: 0n,
        salt: intentSaltHex,
      };

      const authValidBefore = timings.targetDwellUnix + 86_400;
      const eip3009 = signUsdcTransferWithAuthorization({
        exitEoaWallet: keys.exitEoa,
        chainId: chainCfg.chainId,
        usdcAddress: chainCfg.usdcAddress,
        toRouterAddress: chainCfg.exitRouterAddress,
        valueUsdc: liveQuote.selection.trancheUsdc,
        validAfter: 0,
        validBefore: authValidBefore,
        nonceHex: authNonceHex,
        domainName: chainCfg.usdcDomainName,
        domainVersion: chainCfg.usdcDomainVersion,
      });
      const exitIntent = signExitIntent(
        keys.exitEoa,
        chainCfg.chainId,
        chainCfg.exitRouterAddress,
        liveQuote.selection.trancheUsdc,
        exitParams,
      );

      const minOutLamports = Math.max(
        1,
        Math.floor(liveQuote.estimatedNetSolOut * 0.97 * 1e9),
      );

      const payload: RoflJobPayloadWire = {
        job_id: jobIdHex,
        chain_id: chainCfg.chainId,
        token: chainCfg.usdcAddress,
        tree_number: liveTreeNumber,
        scan_window_start: 0,
        scan_window_end: 65_535,
        created_at_unix: nowUnix,
        target_dwell_unix: timings.targetDwellUnix,
        exit_jitter_secs: timings.exitJitterSecs,
        tranche_usdc: Number(liveQuote.selection.trancheUsdc),
        exit_eoa: keys.exitEoa.address,
        unshield_to_origin_addr: keys.unshieldToOriginEoa.address,
        spending_key_scalar_dec: keys.spendingKeyScalarDec,
        public_key_x_dec: keys.publicKeyXDec,
        public_key_y_dec: keys.publicKeyYDec,
        nullifying_key_dec: keys.nullifyingKeyDec,
        npk_dec: keys.npkDec,
        random_in_dec: keys.randomInDec,
        random_change_dec: keys.randomChangeDec,
        eip3009_auth: {
          from: keys.exitEoa.address,
          to: chainCfg.exitRouterAddress,
          value: Number(liveQuote.selection.trancheUsdc),
          valid_after: eip3009.validAfter,
          valid_before: eip3009.validBefore,
          nonce: eip3009.nonce,
          v: eip3009.v,
          r: eip3009.r,
          s: eip3009.s,
        },
        exit_intent_sig: exitIntent.signatureHex,
        exit_params: {
          wallet_b_solana: recipientCheck.walletB,
          min_out_lamports: minOutLamports,
          keeper_tip_usdc: Number(chainCfg.defaultKeeperTipUsdc),
          deadline_unix: timings.targetDwellUnix + 3600,
          mayan_referrer: ZERO_MAYAN_REFERRER,
          exit_router_contract: chainCfg.exitRouterAddress,
        },
        shield_forwarder: {
          factory_addr: chainCfg.shieldFactoryAddress,
          predicted_forwarder: predictedForwarder,
          npk: shieldParams.npk,
          encrypted_bundle: shieldParams.encryptedBundle,
          shield_key: shieldParams.shieldKey,
          recovery_addr: shieldParams.recoveryAddr,
          refund_after: shieldParams.refundAfter,
          max_keeper_tip_usdc: Number(shieldParams.maxKeeperTipUsdc),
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
      };

      // 10. Client-side X25519 + HKDF-SHA256 + AES-256-GCM sealing + 20-bit Hashcash PoW
      setStatus("Sealing encrypted enclave job & solving anti-spam PoW…");
      const sealedBytes = sealRoflJobPayload(enclave.x25519PubkeyHex, jobIdHex, payload);
      const pow = await solveHashcashPowAsync(
        jobIdBytes,
        timings.targetDwellUnix,
        sealedBytes,
        enclave.powDifficultyBits,
      );

      // 11. Submit to ROFL relay (with automatic multi-replica failover) & WAIT for HTTP 200/201 BEFORE prompting Solana SOL transfer!
      setStatus("Registering encrypted job with attested Oasis ROFL enclave…");
      await submitSealedJobToRoflRelay({
        relayUrls: cfg.roflRelayUrls,
        jobIdHex,
        notBefore: timings.targetDwellUnix,
        sealedBytes,
        powNonce: pow.nonce,
      });

      // 12. Single Phantom SOL transfer signature!
      setStatus("Enclave accepted job! Approve SOL transfer in Phantom to begin…");
      const leg1TxSigRaw = await signAndSend(
        wallet,
        account,
        liveQuote.leg1SolanaTxBytes,
        "solana:mainnet",
        deps.getSolanaRpc(),
      );
      const leg1TxSig = typeof leg1TxSigRaw === "string" ? leg1TxSigRaw : base58Encode(leg1TxSigRaw);

      // 13. Persist non-secret receipt & display Close-Tab Confirmation View
      const rec: V2TransferRecord = {
        jobId: jobIdHex,
        transferIndex,
        chain: chainCfg.key,
        chainId: chainCfg.chainId,
        trancheUsd: liveQuote.selection.trancheUsd,
        trancheUsdc: liveQuote.selection.trancheUsdc.toString(),
        solAmountIn: $<HTMLInputElement>("v2-amount").value.trim(),
        walletA: account.address,
        walletB: recipientCheck.walletB,
        privacyLevel,
        createdAtUnix: nowUnix,
        targetDwellUnix: timings.targetDwellUnix,
        exitJitterSecs: timings.exitJitterSecs,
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
      sendBtn.disabled = false;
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
      outEl.textContent = "Approve signature in Phantom to deterministically re-derive recovery addresses…";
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

  // Bind 4-Field controls
  $("v2-amount")?.addEventListener("input", scheduleQuoteRefresh);
  $("v2-dest")?.addEventListener("input", () => {
    validateRecipientInput();
  });
  $("v2-privacy-standard")?.addEventListener("click", () => setPrivacyLevel("standard"));
  $("v2-privacy-deep")?.addEventListener("click", () => setPrivacyLevel("deep"));
  $("v2-send-btn")?.addEventListener("click", () => void handleSendPrivately());

  // Bind Confirmation card & Compliance Receipt actions
  $("v2-download-receipt")?.addEventListener("click", () => {
    if (!activeTransfer) return;
    downloadComplianceReceipt(activeTransfer);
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

  // Reactive Solana wallet subscription (single source of truth)
  subscribeSolanaWallet((st) => {
    solPubkey = st.connected ? st.pubkey : "";
    solBalance = st.connected ? st.balanceExact : undefined;
    solBalanceErr = st.connected ? st.balanceError : undefined;
    syncSolDisplay();
  });

  // Poll active transfer status on Sapphire every 30s
  pollTimer = window.setInterval(() => void pollActiveTransferStatus(), 30_000);
  window.addEventListener("beforeunload", () => window.clearInterval(pollTimer), { once: true });

  // Initialize default view
  renderEnclaveDetails(null);
  renderConfirmationCard();
  syncSolDisplay();
  setPrivacyLevel("standard");
  setActiveRail("v2");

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
