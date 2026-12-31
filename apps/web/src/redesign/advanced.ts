// Advanced view: multi-pool privacy router.
// - Hash-routed (#advanced) second view on the same page.
// - Reuses the real swap <form id="form"> by moving it into the workbench, so every handler,
//   quote and the real handleSubmit flow stay in main.ts. No crypto or submission logic lives here.
// - Pure DOM construction (createElement + textContent) throughout.

import { DEFAULT_SAPPHIRE_RPC_URL, DEFAULT_SAPPHIRE_XMR_JOB_QUEUE, DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE, NEAT_SBF_FEE_ROUTER_PROGRAM } from "../v2/config";
import { HELIUS_SPR_PROGRAM_ID } from "../v2/helius-ring";
import { fetchAndOpenZecWalRecovery, type ZecEnclaveHealth, type ZecRecoveryKeyExport } from "../v2/zec-rofl";
import { fetchAndOpenXmrWalRecovery, type XmrEnclaveHealth, type XmrRecoveryKeyExport } from "../v2/xmr-rofl";
import type { RoflEnclaveMetadata } from "../v2/rofl";
import {
  ARBISCAN_ADDRESS,
  ENVELOPE_BYTES,
  LEAN_PROOFS,
  OASIS_ADDRESS,
  PRIVACY_POOLS,
  RAILGUN_BURNED_ADMIN,
  SECURITY_TXT_HREF,
  SOLSCAN_ACCOUNT,
  VERIFIED_CONTRACTS,
  getPool,
  isRoutable,
  poolForMode,
  shortHex,
  statusShort,
  type PrivacyPoolSpec,
  type RouteMode,
} from "./pools";

export interface AdvancedHost {
  getMode(): RouteMode;
  /** main.ts setMode: resets wallets, re-renders, re-quotes. */
  setMode(m: RouteMode): void;
  /** main.ts renderDestList: re-applies the timing labels. */
  refresh(): void;
  getZecHealth(): ZecEnclaveHealth | null;
  getXmrHealth(): XmrEnclaveHealth | null;
  getRailgunHealth(): RoflEnclaveMetadata | null;
  getHeliusTvlSol(): number | null;
  jobStatus(queue: string, jobId: string): Promise<{ status: number; walEpoch: number }>;
}

export interface AdvancedHandle {
  isActive(): boolean;
  healthChanged(): void;
  modeChanged(): void;
}

type ChipState = "ok" | "warn" | "err";

const JOB_ID_RE = /^0x[0-9a-fA-F]{64}$/;
const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const MAX_BACKUP_BYTES = 262_144;
const MAX_BACKUP_JOBS = 100;

const byId = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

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

function extLink(text: string, href: string, className = ""): HTMLAnchorElement {
  const a = el("a", className, text);
  a.href = href;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

function btn(className: string, text: string, onClick: () => void): HTMLButtonElement {
  const b = el("button", className, text);
  b.type = "button";
  b.onclick = onClick;
  return b;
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

function iconBox(className: string, icon: string, monogram: string): HTMLSpanElement {
  if (icon) {
    const img = el("img");
    img.alt = "";
    img.src = icon;
    return el("span", className, img);
  }
  return el("span", className, el("b", "", monogram));
}

function status(pool: PrivacyPoolSpec, text: string): HTMLSpanElement {
  return el("span", `st st-${pool.status}`, text);
}

function chip(state: ChipState, text: string): HTMLSpanElement {
  return el("span", `chip chip-${state}`, text);
}

function rc(k: string, ...v: (Node | string)[]): HTMLDivElement {
  return el("div", "rc", el("span", "rc-k", k), el("span", "rc-v", ...v));
}

function statusText(n: number): string {
  if (n === 0) return "Not found on Sapphire";
  if (n === 1) return "In progress";
  if (n === 2) return "Completed";
  if (n === 3) return "Refunded to origin";
  return `Status ${n}`;
}

export function initAdvanced(host: AdvancedHost): AdvancedHandle {
  const root = byId("adv");
  const rail = byId("adv-rail");
  const title = byId("adv-title");
  const route = byId("adv-route");
  const slot = byId("adv-slot");
  const alt = byId("adv-alt");
  const receipt = byId("adv-receipt");
  const recoverBody = byId("adv-recover-body");
  const toggle = byId("vt");
  const form = byId("form");
  const heroMain = document.querySelector<HTMLElement>(".hero > main");

  let selectedId = poolForMode(host.getMode()).id;
  let wasActive = false;
  let recoverBuilt = false;
  let attestBox: HTMLDivElement | null = null;

  const active = () => location.hash === "#advanced";
  const selected = () => getPool(selectedId) ?? poolForMode(host.getMode());

  function enclaveState(poolId: string): [ChipState, string] {
    if (poolId === "railgun") {
      const h = host.getRailgunHealth();
      if (!h) return ["warn", "Verifying…"];
      return h.x25519PubkeyHex && h.attested && h.source === "sapphire"
        ? ["ok", "Attested · Burned Admin"]
        : ["err", "Unverified"];
    }
    if (poolId === "monero") {
      const h = host.getXmrHealth();
      if (!h) return ["warn", "Verifying…"];
      if (h.onChainCommitmentVerified && h.basicswapReady) return ["ok", "Attested"];
      if (h.onChainCommitmentVerified) return ["warn", "Syncing"];
      return ["err", "Unverified"];
    }
    const h = host.getZecHealth();
    if (!h) return ["warn", "Verifying…"];
    if (h.onChainCommitmentVerified && h.zingoReady && h.workerHealthy) return ["ok", "Attested"];
    if (h.onChainCommitmentVerified) return ["warn", "Syncing"];
    return ["err", "Unverified"];
  }

  function healthFor(poolId: string): { pqPubkeyCommitmentHex: string; onChainCommitmentVerified: boolean } | null {
    if (poolId === "railgun") {
      const h = host.getRailgunHealth();
      return h
        ? {
            pqPubkeyCommitmentHex: h.x25519PubkeyHex,
            onChainCommitmentVerified: Boolean(h.attested && h.source === "sapphire"),
          }
        : null;
    }
    if (poolId === "monero") return host.getXmrHealth();
    if (poolId === "zcash-ironwood" || poolId === "helius-rings") return host.getZecHealth();
    return null;
  }

  // ---------- rail ----------
  function poolCard(p: PrivacyPoolSpec): HTMLButtonElement {
    const on = p.id === selectedId;
    const meta = el("span", "pool-meta", el("span", "pill", p.crypto));
    if (p.pqe && !(p.id === "helius-rings" && host.getMode() === "helius-shield")) {
      meta.append(el("span", "pill pq", p.id === "helius-rings" ? "PQE on Unlink" : "PQE ML-KEM-768"));
    }
    if (p.id === "zcash-ironwood") meta.append(el("span", "pill rec", "Recommended"));
    if (p.id === "railgun") meta.append(el("span", "pill", "Burned Admin"));
    if (p.id === "helius-rings") meta.append(el("span", "pill", "Native Solana"));
    const card = btn(
      `pool${on ? " up on" : ""}${p.status === "soon" ? " soon" : ""}`,
      "",
      () => select(p.id),
    );
    card.dataset.pool = p.id;
    card.setAttribute("aria-pressed", String(on));
    card.append(
      iconBox("pool-ic", p.icon, p.monogram),
      el("b", "pool-name", p.name),
      status(p, statusShort(p.status)),
      el("small", "pool-sub", `${p.network} · ${p.anonymity}`),
      meta,
    );
    return card;
  }

  function renderRail() {
    const live = PRIVACY_POOLS.filter((p) => p.status !== "soon");
    const soon = PRIVACY_POOLS.filter((p) => p.status === "soon");
    rail.replaceChildren(
      el("p", "rail-h", "Live pools"),
      ...live.map(poolCard),
      el("p", "rail-h", "Integrating"),
      ...soon.map(poolCard),
    );
  }

  // ---------- title ----------
  function renderTitle() {
    const p = selected();
    title.replaceChildren(
      iconBox("pool-ic", p.icon, p.monogram),
      el("div", "adv-tt", el("h2", "adv-h", p.name), status(p, p.badge)),
      el("p", "adv-sum", p.summary),
    );
  }

  // ---------- route builder ----------
  function node(icon: string, monogram: string, label: string, value: string, extra = ""): HTMLDivElement {
    return el(
      "div",
      `rt-node${extra ? ` ${extra}` : ""}`,
      iconBox("rt-ic", icon, monogram),
      el("span", "rt-tx", el("small", "", label), el("b", "", value)),
    );
  }

  function renderRoute() {
    const p = selected();
    const arrow = () => el("i", "ic-arrow-right rt-arrow");
    let out: HTMLElement;
    if (isRoutable(p) && p.outputs.length > 1) {
      const mode = host.getMode();
      out = el("div", "seg down rt-out");
      out.setAttribute("role", "group");
      out.setAttribute("aria-label", "Output asset");
      for (const o of p.outputs) {
        const img = el("img");
        img.alt = "";
        img.src = o.icon;
        const b = btn(o.mode === mode ? "up" : "", "", () => {
          if (host.getMode() !== o.mode) host.setMode(o.mode);
        });
        b.dataset.out = o.id;
        b.setAttribute("aria-pressed", String(o.mode === mode));
        b.append(img, el("span", "", o.label));
        out.append(b);
      }
    } else if (isRoutable(p)) {
      const o = p.outputs[0];
      out = node(o.icon, o.asset, "Output", o.label, "rt-end");
    } else {
      out = el(
        "div",
        "rt-node rt-end rt-off",
        el("span", "rt-tx", el("small", "", "Output"), el("b", "", p.action.kind === "link" ? "Legacy app" : "Not live yet")),
      );
    }
    route.replaceChildren(
      node("/i/sol.png", "S", "Source", "SOL"),
      arrow(),
      node(p.icon, p.monogram, "Privacy pool", p.name),
      arrow(),
      out,
    );
  }

  // ---------- link-out / roadmap panel ----------
  function renderAlt() {
    const p = selected();
    if (isRoutable(p)) {
      alt.hidden = true;
      alt.replaceChildren();
      return;
    }
    alt.hidden = false;
    let action: HTMLElement;
    let note: string;
    if (p.action.kind === "link") {
      const a = el("a", "btn up go big", p.action.label);
      a.href = p.action.href;
      action = a;
      note = "Railgun routes run in the legacy app with their own Groth16 prover. Nothing is routed there from this workbench.";
    } else {
      const b = el("button", "btn up big alt-off", `${p.action.kind === "roadmap" ? p.action.label : "Not live yet"} · on the roadmap`);
      b.type = "button";
      b.disabled = true;
      b.setAttribute("aria-disabled", "true");
      action = b;
      note =
        "Neat never routes funds through a pool until it is integrated, audited and enclave-attested. This slot is ready the day it ships.";
    }
    alt.replaceChildren(
      el("div", "alt-hd", iconBox("pool-ic", p.icon, p.monogram), el("div", "", el("b", "", p.name), status(p, p.badge))),
      el("p", "alt-sum", p.summary),
      el("ul", "adv-facts", ...p.facts.map((f) => el("li", "", f))),
      action,
      el("p", "alt-note", note),
    );
  }

  // ---------- cryptographic receipt ----------
  function renderReceipt() {
    const p = selected();
    const rows: HTMLElement[] = [];
    const isDirectHelius = p.id === "helius-rings" && host.getMode() === "helius-shield";
    if (p.id === "helius-rings") {
      const tvl = host.getHeliusTvlSol();
      rows.push(
        rc(
          "Solana pool",
          extLink(shortHex(HELIUS_SPR_PROGRAM_ID, 6, 4), SOLSCAN_ACCOUNT(HELIUS_SPR_PROGRAM_ID), "rc-a mono"),
          tvl !== null
            ? chip("ok", `${Math.round(tvl).toLocaleString("en-US")} SOL TVL`)
            : chip("warn", "Reading TVL…"),
        ),
      );
      rows.push(
        rc(
          "Privacy scope",
          isDirectHelius
            ? "Public deposit (wallets & deposit amount visible) · post-deposit Ring balances & transfers confidential"
            : "Unlinked sender (Zcash Ironwood + TDX 2-RPC quorum) → Helius confidential balance",
        ),
      );
    }
    if (isDirectHelius) {
      rows.push(rc("Settlement", "Atomic 1-tx Solana (~400ms) · 2-RPC registry quorum"));
      rows.push(
        rc(
          "Fee",
          el("b", "", p.fee),
          el("small", "", p.feeSplit),
          extLink("Verify router", SOLSCAN_ACCOUNT(NEAT_SBF_FEE_ROUTER_PROGRAM), "rc-a"),
        ),
      );
    } else if (p.enclave) {
      const [st, stText] = enclaveState(p.id);
      rows.push(rc("Enclave", el("b", "", `${p.enclave.id} · Intel TDX`), chip(st, stText)));
      const h = healthFor(p.id);
      if (h && h.pqPubkeyCommitmentHex) {
        const code = el("code", "", shortHex(h.pqPubkeyCommitmentHex, 10, 6));
        code.title = h.pqPubkeyCommitmentHex;
        const v: (Node | string)[] = [code];
        if (h.onChainCommitmentVerified) v.push(chip("ok", "Sapphire verified"));
        rows.push(rc(p.pqe ? "PQ commitment" : "Enclave key", ...v));
      } else {
        rows.push(rc(p.pqe ? "PQ commitment" : "Enclave key", el("span", "rc-dim", "Awaiting enclave health")));
      }
      rows.push(
        rc(
          "Envelope",
          p.pqe
            ? `ML-KEM-768 + X25519 · ${ENVELOPE_BYTES.toLocaleString("en-US")} B`
            : "X25519 + AES-256-GCM · Burned ROFL admin",
        ),
      );
      const fee: (Node | string)[] = [el("b", "", p.fee)];
      if (p.feeSplit) fee.push(el("small", "", p.feeSplit));
      if (p.id === "zcash-ironwood" || p.id === "monero" || p.id === "helius-rings") {
        fee.push(extLink("Verify router", SOLSCAN_ACCOUNT(NEAT_SBF_FEE_ROUTER_PROGRAM), "rc-a"));
      }
      rows.push(rc("Fee", ...fee));
      const q = extLink(shortHex(p.enclave.jobQueue), OASIS_ADDRESS(p.enclave.jobQueue), "rc-a mono");
      q.title = p.enclave.jobQueue;
      rows.push(rc("Job queue", q));
    } else {
      rows.push(rc("Cryptography", p.crypto));
      rows.push(rc("Anonymity", p.anonymity));
      rows.push(rc("Status", chip("warn", p.status === "legacy" ? "Legacy · burned admin" : "Coming soon")));
      if (p.id === "railgun") {
        const a = extLink(`${shortHex(RAILGUN_BURNED_ADMIN)} · burned`, ARBISCAN_ADDRESS(RAILGUN_BURNED_ADMIN), "rc-a mono");
        a.title = RAILGUN_BURNED_ADMIN;
        rows.push(rc("Admin", a));
      }
    }
    const sec = extLink("security.txt", SECURITY_TXT_HREF, "rc-link up");
    receipt.replaceChildren(
      el("h3", "", "Cryptographic receipt"),
      ...rows,
      el("div", "rc-links", extLink(`${LEAN_PROOFS.count} Lean 4 proofs`, LEAN_PROOFS.href, "rc-link up"), sec),
    );
  }

  // ---------- recovery & verification ----------
  function renderAttest() {
    if (!attestBox) return;
    const [zs, zt] = enclaveState("zcash-ironwood");
    const [xs, xt] = enclaveState("monero");
    const [rs, rt] = enclaveState("railgun");
    attestBox.replaceChildren(
      rc("m374 · Zcash", chip(zs, zt)),
      rc("m372 · Monero", chip(xs, xt)),
      rc("m369/m370 · Railgun", chip(rs, rt)),
    );
  }

  async function checkBackup(file: File, out: HTMLElement) {
    const fail = (msg: string) => out.replaceChildren(el("div", "rv-job", el("span", "rv-st rv-bad", msg)));
    if (file.size > MAX_BACKUP_BYTES) return fail("Backup file is too large.");
    let obj: unknown;
    try {
      obj = JSON.parse(await file.text());
    } catch {
      return fail("Not a valid JSON backup.");
    }
    const bundle = obj as { jobs?: unknown } | null;
    const list = (Array.isArray(bundle?.jobs) ? bundle.jobs : [obj]).slice(0, MAX_BACKUP_JOBS) as Record<string, unknown>[];
    const work: { entry: Record<string, unknown>; rail: "zec" | "xmr"; st: HTMLSpanElement; row: HTMLDivElement }[] = [];
    out.replaceChildren();
    for (const entry of list) {
      const e = entry && typeof entry === "object" ? entry : {};
      if (e.rail === "railgun-arbitrum-v2.5.1" && typeof e.jobId === "string" && JOB_ID_RE.test(e.jobId)) {
        const hasShield = Boolean(e.shieldParams && typeof e.shieldParams === "object");
        const hasExitKey = typeof e.exit_recovery_eoa_private_key === "string" && e.exit_recovery_eoa_private_key.length > 10;
        const st = el(
          "span",
          `rv-st ${hasShield && hasExitKey ? "" : "rv-bad"}`,
          hasShield && hasExitKey
            ? `Railgun backup valid · forwarder ${typeof e.predictedForwarder === "string" ? shortHex(e.predictedForwarder, 6, 4) : "saved"}`
            : "Railgun backup incomplete (missing shieldParams/key)",
        );
        out.append(el("div", "rv-job", el("b", "", `Railgun · ${shortHex(e.jobId, 8, 6)}`), st));
        continue;
      }
      const rail = e.rail === "zcash-ironwood-v4" ? "zec" : e.version === "neat-xmr-recovery-v3.3" ? "xmr" : null;
      const expectedQueue = rail === "zec" ? DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE : DEFAULT_SAPPHIRE_XMR_JOB_QUEUE;
      const valid =
        rail !== null &&
        typeof e.jobId === "string" &&
        JOB_ID_RE.test(e.jobId) &&
        typeof e.sapphireJobQueue === "string" &&
        ADDR_RE.test(e.sapphireJobQueue) &&
        e.sapphireJobQueue.toLowerCase() === expectedQueue.toLowerCase();
      if (!valid) {
        out.append(el("div", "rv-job", el("span", "rv-st rv-bad", "Unsupported or malformed entry")));
        continue;
      }
      const st = el("span", "rv-st", "Checking…");
      const row = el(
        "div",
        "rv-job",
        el("b", "", `${rail === "zec" ? "Zcash" : "Monero"} · ${shortHex(e.jobId as string, 8, 6)}`),
        st,
      );
      out.append(row);
      work.push({ entry: e, rail, st, row });
    }
    for (const w of work) {
      try {
        const res =
          w.rail === "zec"
            ? await fetchAndOpenZecWalRecovery({
                sapphireRpcUrl: DEFAULT_SAPPHIRE_RPC_URL,
                recovery: w.entry as unknown as ZecRecoveryKeyExport,
              })
            : await fetchAndOpenXmrWalRecovery({
                sapphireRpcUrl: DEFAULT_SAPPHIRE_RPC_URL,
                recovery: w.entry as unknown as XmrRecoveryKeyExport,
              });
        w.st.textContent = `${statusText(res.status)}${res.resolvedEpoch > 0 ? ` · WAL epoch ${res.resolvedEpoch}` : ""}`;
        if (res.transcript) {
          const transcript = res.transcript;
          const jobId = w.entry.jobId as string;
          w.row.append(
            btn("rv-dl up", "Download decrypted WAL", () => downloadJson(`neat-wal-${jobId.slice(2, 10)}.json`, transcript)),
          );
        }
      } catch (err) {
        w.st.className = "rv-st rv-bad";
        w.st.textContent = (err as Error)?.message || "Lookup failed";
      }
    }
  }

  function renderRecover() {
    if (recoverBuilt) {
      renderAttest();
      return;
    }
    recoverBuilt = true;

    attestBox = el("div", "rv-attest");
    renderAttest();

    const contracts = VERIFIED_CONTRACTS.map((c) => {
      const a = extLink(shortHex(c.address), c.href, "rc-a mono");
      a.title = c.address;
      return rc(c.label, a);
    });

    const file = el("input");
    file.type = "file";
    file.accept = ".json,application/json";
    file.hidden = true;
    const backupOut = el("div", "rv-out");
    backupOut.setAttribute("role", "status");
    backupOut.setAttribute("aria-live", "polite");
    file.onchange = async () => {
      const f = file.files?.[0];
      if (!f) return;
      try {
        await checkBackup(f, backupOut);
      } finally {
        file.value = "";
      }
    };

    let lookRail: "zec" | "xmr" = "zec";
    const railSeg = el("div", "seg down rv-rail");
    const railBtns = (["zec", "xmr"] as const).map((r) => {
      const b = btn(r === "zec" ? "up" : "", r === "zec" ? "Zcash" : "Monero", () => {
        lookRail = r;
        for (const x of railBtns) {
          const on = x === b;
          x.classList.toggle("up", on);
          x.setAttribute("aria-pressed", String(on));
        }
      });
      b.dataset.rail = r;
      b.setAttribute("aria-pressed", String(r === "zec"));
      return b;
    });
    railSeg.append(...railBtns);

    const idInput = el("input");
    idInput.placeholder = "0x… 64-hex job ID";
    idInput.setAttribute("aria-label", idInput.placeholder);
    idInput.spellcheck = false;
    const lookOut = el("p", "rv-out");
    lookOut.setAttribute("role", "status");
    const check = async () => {
      const id = idInput.value.trim();
      if (!JOB_ID_RE.test(id)) {
        lookOut.textContent = "Enter a 0x-prefixed 64-hex job ID.";
        return;
      }
      lookOut.textContent = "Checking…";
      try {
        const queue = lookRail === "xmr" ? DEFAULT_SAPPHIRE_XMR_JOB_QUEUE : DEFAULT_SAPPHIRE_ZEC_JOB_QUEUE;
        const r = await host.jobStatus(queue, id);
        lookOut.textContent = `${statusText(r.status)}${r.walEpoch > 0 ? ` · WAL epoch ${r.walEpoch}` : ""}`;
      } catch {
        lookOut.textContent = "Sapphire lookup failed. Try again.";
      }
    };
    idInput.onkeydown = (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        void check();
      }
    };

    recoverBody.replaceChildren(
      el("div", "rv-sec", el("h4", "", "Enclave attestation"), attestBox),
      el("div", "rv-sec", el("h4", "", "Verified mainnet contracts"), ...contracts),
      el(
        "div",
        "rv-sec",
        el("h4", "", "Check a recovery backup"),
        el(
          "p",
          "rv-note",
          "Your backup never leaves this browser. Only the job ID is queried on Oasis Sapphire; the WAL is decrypted locally.",
        ),
        file,
        btn("btn up rv-btn", "Import backup (.json)", () => file.click()),
        backupOut,
      ),
      el(
        "div",
        "rv-sec",
        el("h4", "", "Look up a job ID"),
        railSeg,
        el("div", "to down rv-look", idInput, btn("up", "Check", () => void check())),
        lookOut,
      ),
    );
  }

  function renderAll() {
    renderRail();
    renderTitle();
    renderRoute();
    renderAlt();
    renderReceipt();
    renderRecover();
  }

  function select(id: string) {
    const p = getPool(id);
    if (!p) return;
    selectedId = id;
    if (isRoutable(p) && !p.outputs.some((o) => o.mode === host.getMode())) {
      host.setMode(p.outputs[0].mode); // triggers modeChanged -> renderAll
    }
    form.hidden = !isRoutable(p);
    renderAll();
  }

  // ---------- router ----------
  function apply() {
    const on = active();
    document.documentElement.classList.toggle("adv-on", on);
    root.hidden = !on;
    for (const a of Array.from(toggle.querySelectorAll<HTMLElement>("a[data-v]"))) {
      const isOn = a.dataset.v === (on ? "advanced" : "simple");
      a.classList.toggle("up", isOn);
      if (isOn) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    if (on) {
      if (form.parentElement !== slot) slot.prepend(form);
      form.hidden = !isRoutable(selected());
      renderAll();
    } else if (heroMain && form.parentElement !== heroMain) {
      heroMain.append(form);
      form.hidden = false;
    }
    host.refresh();

    if (on && !wasActive) {
      scrollTo({ top: 0 });
    } else if (!on && wasActive) {
      let id = "";
      try {
        id = decodeURIComponent(location.hash.slice(1));
      } catch {
        id = "";
      }
      const target = id && id !== "top" ? document.getElementById(id) : null;
      if (target) requestAnimationFrame(() => target.scrollIntoView());
      else scrollTo({ top: 0 });
    }
    wasActive = on;
  }

  addEventListener("hashchange", apply);
  apply();

  return {
    isActive: active,
    healthChanged() {
      if (!active()) return;
      renderReceipt();
      renderAttest();
    },
    modeChanged() {
      const p = selected();
      const mode = host.getMode();
      if (isRoutable(p) && !p.outputs.some((o) => o.mode === mode)) selectedId = poolForMode(mode).id;
      if (!active()) return;
      renderAll();
    },
  };
}
