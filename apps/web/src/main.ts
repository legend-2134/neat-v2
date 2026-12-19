import init, * as wasm from "./wasm/xmr_wasm.js";
import { formatUnits, format1e8, parseUnits, SOL_DECIMALS, XMR_DECIMALS } from "./amounts";
import { base58Encode, base64ToBytes } from "./base58";
import * as settingsMod from "./settings";
import { THORNODE, type Settings } from "./settings";
import { latestBlockhash } from "./solana-rpc";
import { errorMessage, thorGet } from "./thornode";
import { connect, discoverWallets, signAndSend, type StdAccount, type StdWallet } from "./wallet";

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
    return { pools: pools.body, inbound: inbound.body };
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
    const { pools, inbound } = await refreshPool();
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

    if (decision.venue !== "thorchain" || !quoteBody) {
      status(`THORChain not usable for this swap: ${JSON.stringify(decision.reasons)}\n` +
        "Falls back to the xmr-ptlc P2P escrow, which needs a maker quote. No maker is connected in this build.");
      return;
    }
    const q = JSON.parse(wasm.thorSummarizeQuote(quoteBody));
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

async function swapXmrToSol() {
  if (!vault) throw new Error("unlock the vault");
  if (!lastQuote) throw new Error("get a quote first");
  const dest = $<HTMLInputElement>("dest").value.trim();
  const refund = vault.address("mainnet");
  const memo = wasm.xmrToSolMemo(dest, refund, "0", 0, 0, settings.affiliate, settings.affiliateBps);
  if (!settings.memolessRelay) {
    status("Memoless swaps need a registered reference (a RUNE-paying THORChain tx). Configure a registration relay in Settings.\n" +
      `Memo to register: REFERENCE:XMR.XMR:${memo}`, true);
    return;
  }
  const reg = await fetch(settings.memolessRelay.replace(/\/$/, "") + "/v1/memoless/register", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ asset: "XMR.XMR", memo }),
  }).then((r) => r.json());
  const hash: string = reg.registration_hash ?? reg.tx_hash ?? reg.txhash;
  if (!/^[0-9a-fA-F]{64}$/.test(hash ?? "")) throw new Error("relay did not return a registration hash");
  status(`Registered ${hash}. Waiting for THORChain to index the reference…`);
  let registration = "";
  for (let i = 0; i < 40 && !registration; i++) {
    await new Promise((r) => setTimeout(r, 6_000));
    const r = await thorGet(bases(), wasm.thorMemoByHashPath(hash));
    if (r.status === 200) registration = r.body;
  }
  if (!registration) throw new Error("reference not indexed yet; retry from Pending swaps");
  const reference: string = JSON.parse(registration).reference;
  const cfg = await memolessConfig();
  const inbound = JSON.parse((await thorGet(bases(), wasm.thorInboundPath())).body).find((a: { chain: string }) => a.chain === "XMR");
  if (!inbound) throw new Error("XMR inbound not available on THORChain");
  const enc = JSON.parse(wasm.encodeMemolessAmount(String(cfg.ref_count), lastQuote.amountNative.toString(), reference, String(inbound.dust_threshold ?? "0")));
  const check = await thorGet(bases(), wasm.thorMemoCheckPath("XMR.XMR", enc.amount_1e8));
  const height = await thorHeight();
  const pf = JSON.parse(wasm.memolessPreflight(JSON.stringify(cfg), registration, "XMR.XMR", memo, check.body, enc.amount_1e8, height));
  persistJournal(vault.journalRecord(JSON.stringify({
    kind: "memoless", registration_hash: hash, reference, memo, xmr_refund_addr: refund,
    encoded_piconeros: Number(enc.piconeros), inbound_addr: inbound.address, expiry_height: pf.expires_at, status: "Prepared",
  })));
  status(`Send EXACTLY ${formatUnits(BigInt(enc.piconeros), XMR_DECIMALS)} XMR to\n${inbound.address}\n` +
    `Reference ${reference}, valid ~${Math.floor(pf.remaining_secs / 60)} min. Re-run pre-flight right before sending.\n` +
    "Send from a Monero wallet that can build transactions: this embedded vault holds keys and addresses but does not sign XMR transfers yet.");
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
  $("s-aff").textContent = settings.affiliate ? `${settings.affiliate} · ${settings.affiliateBps} bps` : "none";
}

function bindSettings() {
  const apply = () => {
    const next = { ...settings, solanaRpc: $<HTMLInputElement>("s-rpc").value.trim(), moneroLws: $<HTMLInputElement>("s-lws").value.trim(), memolessRelay: $<HTMLInputElement>("s-relay").value.trim() };
    const err = settingsMod.validate(next);
    $("settings-error").textContent = err ?? "";
    if (!err) { settings = next; settingsMod.save(settings); void refreshReceived(); }
  };
  for (const id of ["s-rpc", "s-lws", "s-relay"]) $(id).addEventListener("change", apply);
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
