import * as shield from "./shield";
import * as funding from "./funding";
import { formatUnits, parseUnits } from "./amounts";

export const el = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
export const field = (id: string) => el<HTMLInputElement>(id);
const button = (id: string) => el<HTMLButtonElement>(id);
const all = (selector: string) => document.querySelectorAll<HTMLButtonElement>(selector);
const open = (id: string) => el<HTMLDialogElement>(id).showModal();
const icons: Record<string, string> = {
  vault: "M4 4h16v16H4z M4 8H2m2 8H2 M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M12 12v.1",
  wallet: "M20 9V6H4a2 2 0 0 1 2-2l11-2v4 M4 6v12q0 2 2 2h14v-5 M22 10h-6a2.5 2.5 0 0 0 0 5h6z",
  activity: "M2 12h5l3-8 4 16 3-8h5",
  settings:
    "M10 2h4l.7 2.6 2 .9 2.5-1.2 2 3.5-2 2v4.4l2 2-2 3.5-2.5-1.2-2 .9L14 22h-4l-.7-2.6-2-.9-2.5 1.2-2-3.5 2-2V9.8l-2-2 2-3.5 2.5 1.2 2-.9z M15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0",
  route: "M4 7a3 3 0 1 0 0-6 3 3 0 1 0 0 6 M7 4h9a4 4 0 0 1 0 8H8a4 4 0 0 0 0 8h13m-3-3 3 3-3 3",
  flip: "M7 20V4L3 8m4-4 4 4m6-4v16l-4-4m4 4 4-4",
  book: "M3 5h18M3 10h12M3 15h18M3 20h9",
  right: "M4 12h16m-6-6 6 6-6 6",
  down: "M6 9l6 6 6-6",
  close: "M6 6l12 12M6 18 18 6",
  clock: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M12 6v6l4 2",
  shield: "M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6",
};
function icon(key: string) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(svg.namespaceURI, "path");
  path.setAttribute("d", icons[key]);
  svg.append(path);
  return svg;
}
const tokens = ["SOL", "USDC", "BTC", "ETH", "ZEC", "LTC", "XMR"] as const;
type Token = (typeof tokens)[number];
function logo(t: Token) {
  return document.querySelector<HTMLTemplateElement>(`template[data-coin="${t}"]`)!.content.cloneNode(true);
}
type Slot = "source" | "target" | "pay" | "receive";
const pair: Record<Slot, Token> = { source: "SOL", target: "SOL", pay: "SOL", receive: "XMR" };
export const supported = () => pair.pay !== pair.receive;
const balances: Partial<Record<Token, string>> = {};
const balanceErrors: Partial<Record<Token, string>> = {};
let pool = "Checking";

function formatBalanceDisplay(val: string, maxFrac = 4): string {
  const [whole, frac = ""] = val.split(".");
  if (!frac) return whole;
  const trimmed = frac.slice(0, maxFrac).replace(/0+$/, "");
  return trimmed ? `${whole}.${trimmed}` : whole;
}
let ready = false;
let activeStep = 0;

let pending = 0;
let otcActive = false;
let executing = false;
export function setExecuting(value: boolean) {
  executing = value;
  drawTokens();
}
export function setOtcActive(value: boolean) {
  otcActive = value;
  setPending(pending);
  drawTokens();
}
let unlocked = false;
let address = "";
let sol = "";
let reset = () => {};
let onTabChange: (name: string) => void = () => {};
let onDraftChange: () => void = () => {};
let onReviewHandler: ((draft: ReturnType<typeof routeDraft>, standard: boolean) => void) | null = null;
let onSendReviewHandler: ((req: { to: string; amount: string; sweep: boolean }) => void) | null = null;
export function selectTab(name: string) {
  for (const tab of all('[role="tab"]')) {
    const selected = tab.id === name + "-tab";
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
    el(tab.getAttribute("aria-controls")!).hidden = !selected;
  }
  onTabChange(name);
}
function drawTokens() {
  for (const b of all("[data-token]")) {
    const token = pair[b.dataset.token as Slot];
    b.replaceChildren(logo(token), token);
    if (token === "XMR" && pool !== "Live") {
      const tag = document.createElement("small");
      tag.textContent = pool;
      b.append(tag);
    }
    b.append(icon("down"));
    b.setAttribute("aria-label", b.dataset.token + " asset " + token);
  }
  el("from-hop").replaceChildren(logo(pair.source), pair.source);
  el("to-hop").replaceChildren(logo(pair.target), pair.target + " × " + shares().length);
  for (const [id, t] of [
    ["route", pair.source],
    ["pay", pair.pay],
    ["receive", pair.receive],
  ] as const) {
    const target = el(id + "-balance");
    const bal = balances[t];
    const err = balanceErrors[t];
    if (bal !== undefined) {
      target.textContent = "Balance: " + formatBalanceDisplay(bal, 4) + " " + t;
      target.classList.remove("bad");
      target.title = bal + " " + t;
    } else if (err) {
      target.textContent = "Balance: RPC error";
      target.classList.add("bad");
      target.title = err;
    } else {
      target.textContent = "Balance: —";
      target.classList.remove("bad");
      target.title = "";
    }
  }
  for (const b of all("[data-part]")) b.disabled = executing || !balances[pair.pay];
  el("vault-option").hidden = pair.receive !== "XMR";
  el("external-option").hidden = pair.pay !== "XMR";
  el("pool-pill").hidden = pair.pay !== "XMR" && pair.receive !== "XMR";
  el("address").hidden = pair.receive === "XMR" && field("local").checked;
  el("destination-label").textContent = pair.receive + " address";
  button("quote").disabled = executing || otcActive || !ready || !supported();
  button("quote").textContent = !supported()
    ? "Pair unavailable"
    : el("address").hidden && !unlocked
      ? el("vault-label").textContent
      : "Get quote";
}
export function syncDestination() {
  field("dest").value =
    pair.receive === "XMR" && field("local").checked ? address : pair.receive === "SOL" ? sol : "";
  reset();
  drawTokens();
}
export function setPool(state: string) {
  pool = state;
  el("pool-state").textContent = state;
  el("rails").classList.toggle("live", state === "Live" || el("board-state").textContent === "OTC Live");
  drawTokens();
}
export function setBoard(state: string) {
  el("board-state").textContent = "OTC " + state;
  setPool(pool);
}
export function setAccount(pubkey: string, balance?: string) {
  sol = pubkey;
  balances.SOL = balance;
  if (balance !== undefined) delete balanceErrors.SOL;
  const tag =
    balance !== undefined
      ? formatBalanceDisplay(balance, 4) + " SOL"
      : balanceErrors.SOL
        ? "RPC err"
        : "— SOL";
  el("sol-label").title = balance === undefined ? pubkey : pubkey + " · " + balance + " SOL";
  el("sol-label").textContent = pubkey.slice(0, 4) + "…" + pubkey.slice(-4) + " · " + tag;
  if (pair.receive === "SOL" && !field("dest").value) {
    field("dest").value = sol;
    reset();
  }
  drawTokens();
}
export function clearAccount() {
  const prev = sol;
  sol = "";
  delete balances.SOL;
  delete balanceErrors.SOL;
  el("sol-label").title = "";
  el("sol-label").textContent = "Connect Wallet";
  if (pair.receive === "SOL" && prev && field("dest").value === prev) {
    field("dest").value = "";
    reset();
  }
  drawTokens();
}
export function setBalanceError(token: Token, err?: string) {
  if (err) {
    balanceErrors[token] = err;
    delete balances[token];
  } else {
    delete balanceErrors[token];
  }
  if (token === "SOL" && sol) setAccount(sol, balances.SOL);
  else drawTokens();
}
export function setVault(exists: boolean, addr = "") {
  if (address !== addr) {
    funding.setBackupVault(addr);
    shield.resetWithdrawal();
    shield.setWithdrawBalance(undefined);
  }
  address = addr;
  unlocked = !!addr;
  el("vault-state").textContent = unlocked ? "Unlocked" : exists ? "Locked" : "New";
  el("vault-create").hidden = exists;
  el("vault-unlock").hidden = !exists || unlocked;
  el("vault-tools").hidden = !unlocked;
  button("vault-create").disabled = !ready;
  el("vault-label").textContent = unlocked
    ? "Vault · " + (balances.XMR ?? "—") + " XMR"
    : exists
      ? "Vault Locked"
      : "Create XMR Vault";
  if (pair.receive === "XMR" && field("local").checked) field("dest").value = address;
  drawTokens();
}
export function setBalance(token: Token, value?: string) {
  balances[token] = value;
  if (token === "XMR") shield.setWithdrawBalance(value);
  if (token === "XMR" && unlocked) setVault(true, address);
  else if (token === "SOL" && sol) setAccount(sol, value);
  else drawTokens();
}
export function setPending(count: number) {
  pending = count;
  const n = count + el("routes").childElementCount;
  el("banner").hidden = !n;
  el("banner-label").textContent = n + " in progress or resumable";
  el("activity-note").textContent = n
    ? "Review pending transfers before continuing."
    : unlocked
      ? "No active routes or resumable swaps."
      : "Unlock your local vault to check the encrypted journal.";
  const running = Number(el("routes").querySelectorAll('[data-active="true"]').length) + Number(otcActive);
  el("count").hidden = !running;
  el("count").textContent = String(running);
}
export function setRoutes(
  entries: { label: string; active: boolean; resume: () => void }[],
  step: 0 | 1 | 2 | 3 = 0,
  legs: funding.PayoutLeg[] = [],
) {
  el("routes").replaceChildren(
    ...entries.map((entry) => {
      const b = document.createElement("button");
      b.textContent = entry.label;
      b.dataset.active = String(entry.active);
      b.addEventListener("click", entry.resume);
      return b;
    }),
  );
  funding.setPayouts(entries.length ? legs : []);
  activeStep = step;
  el("route-steps").hidden = !step;
  const churn =
    legs.find((l) => l.churnConfs !== undefined && l.churnConfs < 10) ??
    legs.find((l) => l.churnConfs !== undefined);
  const churning = !!churn && churn.churnConfs! < 10 && step >= 2;
  el("churn-step").hidden = !churn;
  const visibleStep = churning ? 3 : step === 3 && churn ? 4 : step;
  Array.from(el("route-steps").querySelectorAll("li:not([hidden])")).forEach((li, i) =>
    li.setAttribute("data-state", i + 1 < visibleStep ? "done" : i + 1 === visibleStep ? "active" : ""),
  );
  el("review").hidden = !!step;
  for (const node of el("xmr-route-panel").querySelectorAll<HTMLInputElement>("input,button"))
    node.disabled = !!step;
  shield.lockShield(!!step);
  button("view-otc").disabled = false;
  button("backup-check").disabled = !!step || funding.backupVerified();
  funding.refreshTiming();
  setPending(pending);
}
export function setPreview(rail: string, eta: string, entry?: shield.Rail) {
  el("rail").textContent = rail;
  el("eta").textContent = eta;
  shield.setEntry(entry);
}
function picker(slot: Slot) {
  const swap = slot === "pay" || slot === "receive";
  el("token-list").replaceChildren(
    ...tokens.slice(0, swap ? 7 : 4).map((t) => {
      const b = document.createElement("button");
      b.append(logo(t), t);
      if (t === "XMR") {
        const label = document.createElement("small");
        label.textContent = pool;
        b.append(label);
      }
      b.dataset.asset = t;
      b.setAttribute("aria-pressed", String(pair[slot] === t));
      b.addEventListener("click", () => {
        el<HTMLDialogElement>("tokens").close();
        if (pair[slot] === t) return;
        const other = slot === "pay" ? "receive" : "pay";
        if (swap && pair[other] === t) pair[other] = pair[slot];
        pair[slot] = t;
        if (swap) changeSwap();
        else {
          if (slot === "target")
            for (const input of document.querySelectorAll<HTMLInputElement>("[data-recipient]"))
              input.value = "";
          drawTokens();
          onDraftChange();
        }
      });
      return b;
    }),
  );
  open("tokens");
}
function changeSwap() {
  field("local").checked = true;
  field("external").checked = false;
  field("amount").value = "";
  el("status").textContent = "";
  syncDestination();
}
const shares = () => Array.from(el("recipients").querySelectorAll<HTMLInputElement>("[data-share]"));
function split() {
  const inputs = shares();
  const n = inputs.length;
  inputs.forEach((input, i) => {
    input.value = String(Math.floor(100 / n) + (i < 100 % n ? 1 : 0));
    input.parentElement!.hidden = n === 1;
    input.setAttribute("aria-label", "Recipient " + (i + 1) + " percent");
    const row = input.closest(".recipient")!;
    row.querySelector("input")!.setAttribute("aria-label", "Recipient " + (i + 1) + " address");
    row.querySelector("button")!.hidden = n === 1;
  });
  el("add").hidden = n === 4;
  el("equal").hidden = n === 1;
  el("equal").textContent = n === 2 ? "50/50" : "Split equally";
  total();
  drawTokens();
  onDraftChange();
}
function total() {
  const sum = shares().reduce((v, input) => v + Number(input.value), 0);
  el("total").textContent = shares().length === 1 ? "" : sum + "% allocated";
  el("total").classList.toggle("bad", sum !== 100);
}
function addRecipient() {
  if (shares().length >= 4 || activeStep) return;
  const row = el<HTMLTemplateElement>("recipient-template").content.firstElementChild!.cloneNode(
    true,
  ) as HTMLDivElement;
  row.querySelector("i")!.append(icon("close"));
  row.querySelector("button")!.addEventListener("click", () => {
    row.remove();
    split();
  });
  el("recipients").append(row);
  split();
  if (shares().length > 1) row.querySelector("input")!.focus();
}
export function routeDraft() {
  const plan = funding.fundingPlan();
  return {
    source: pair.source,
    target: pair.target,
    amount: field("route-amount").value.trim(),
    delay: plan.delay,
    funding: plan,
    holdMinutes: plan.minMinutes ?? 0,
    recipients: shares().map((input) => ({
      address: input.closest(".recipient")!.querySelector("input")!.value.trim(),
      percent: Number(input.value),
    })),
  };
}
const positive = (v: string) => /^\d+(\.\d+)?$/.test(v) && /[1-9]/.test(v);
function review() {
  const err = funding.timingError();
  el("route-status").textContent = err;
  if (err) {
    el<HTMLDetailsElement>("timing").open = true;
    return;
  }
  onReviewHandler?.(routeDraft(), false);
}
export interface MountHooks {
  onTabChange?: (name: string) => void;
  onDraftChange?: () => void;
  onReview?: (draft: ReturnType<typeof routeDraft>, standard: boolean) => void;
  onSendReview?: (req: { to: string; amount: string; sweep: boolean }) => void;
}
export function mount(onReset: () => void, exists: boolean, hooks: MountHooks = {}) {
  reset = onReset;
  onTabChange = hooks.onTabChange ?? (() => {});
  onDraftChange = () => {
    funding.setLegMinimums([]);
    funding.refreshTiming();
    shield.updateShield(routeDraft());
    hooks.onDraftChange?.();
  };
  shield.mountShield(() => onReviewHandler?.(routeDraft(), true));
  funding.mountFunding(onDraftChange, () => selectTab("book"));
  onReviewHandler = hooks.onReview ?? null;
  onSendReviewHandler = hooks.onSendReview ?? null;
  for (const node of document.querySelectorAll<HTMLElement>("[id]")) node.dataset.testid = node.id;
  for (const i of document.querySelectorAll<HTMLElement>("[data-icon]"))
    i.replaceChildren(icon(i.dataset.icon!));
  for (const b of all("[data-panel]")) b.addEventListener("click", () => open(b.dataset.panel!));
  for (const b of all("[data-close]")) b.addEventListener("click", () => b.closest("dialog")!.close());
  const names = ["route", "swap", "book"];
  names.forEach((name, i) => {
    const tab = button(name + "-tab");
    tab.addEventListener("click", () => selectTab(name));
    tab.onkeydown = (e) => {
      if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
      const next = names[(i + (e.key === "ArrowLeft" ? 2 : 1)) % 3];
      selectTab(next);
      button(next + "-tab").focus();
    };
  });

  for (const b of all("[data-token]")) b.addEventListener("click", () => picker(b.dataset.token as Slot));
  button("dir").addEventListener("click", () => {
    [pair.pay, pair.receive] = [pair.receive, pair.pay];
    changeSwap();
  });
  for (const b of all("[data-part]"))
    b.addEventListener("click", () => {
      const decimals = { SOL: 9, USDC: 6, XMR: 12, BTC: 8, ETH: 18, LTC: 8, ZEC: 8 }[pair.pay];
      field("amount").value = formatUnits(
        parseUnits(balances[pair.pay]!, decimals) / BigInt(b.dataset.part!),
        decimals,
      );
      reset();
    });
  field("local").onchange = syncDestination;
  field("external").onchange = reset;
  for (const id of ["send-to", "send-amount", "sweep"])
    field(id).oninput = () => (el("send-note").textContent = "");
  addRecipient();
  selectTab("route");
  button("add").addEventListener("click", addRecipient);
  button("equal").addEventListener("click", split);
  el("recipients").oninput = total;
  el("route-card").oninput = () => {
    el("route-status").textContent = "";
    onDraftChange();
  };
  button("review").addEventListener("click", review);
  button("copy").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(address);
      el("wallet-status").textContent = "Address copied.";
    } catch {
      el("wallet-status").textContent = "Select the address to copy it manually.";
    }
  });
  field("sweep").onchange = () => (field("send-amount").disabled = field("sweep").checked);
  button("send-review").addEventListener("click", () => {
    const amount = field("sweep").checked ? "Sweep" : field("send-amount").value.trim();
    const to = field("send-to").value.trim();
    if (onSendReviewHandler) {
      onSendReviewHandler({ to, amount, sweep: field("sweep").checked });
      return;
    }
    el("send-note").textContent =
      to && (field("sweep").checked || positive(amount))
        ? amount + " XMR → " + to + ". Preview only. Standalone sends are unavailable."
        : "Enter an address and amount or choose sweep.";
  });
  setVault(exists);
}
export function initialized(exists: boolean) {
  ready = true;
  setVault(exists);
}
export const swapTokens = () => ({ pay: pair.pay, receive: pair.receive });
