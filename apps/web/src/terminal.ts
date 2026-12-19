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
  return `<svg aria-hidden="true" viewBox="0 0 24 24"><path d="${icons[key]}"/></svg>`;
}
const logos = {
  SOL: '<circle r="12" cx="12" cy="12" fill="#0b0c10"/><path fill="#42eac5" d="M6 5h14l-3 3H3z"/><path fill="#79a8fc" d="M3 10.5h14l3 3H6z"/><path fill="#b977ff" d="M6 16h14l-3 3H3z"/>',
  USDC: '<circle r="12" cx="12" cy="12" fill="#2775ca"/><path stroke="white" fill="none" stroke-width="1.5" d="M15 9c0-3-6-3-6 0s6 2 6 6-6 3-6 0m3-10v2m0 10v2M8 5a8 8 0 0 0 0 14m8 0a8 8 0 0 0 0-14"/>',
  BTC: '<circle r="12" cx="12" cy="12" fill="#f7931a"/><path transform="rotate(14 12 12)" stroke="white" stroke-width="2" fill="none" d="M7 7h7a2.5 2.5 0 0 1 0 5H9h6a2.5 2.5 0 0 1 0 5H7M10 4v16m4-16v3m0 10v3"/>',
  ETH: '<circle r="12" cx="12" cy="12" fill="#637ceb"/><path fill="white" d="M12 2 6 12l6 3 6-3zM6 13.5 12 22l6-8.5-6 3z"/><path opacity=".25" d="M12 2v13l6-3zm0 14.5V22l6-8.5z"/>',
  ZEC: '<circle r="12" cx="12" cy="12" fill="#f4b840"/><path stroke="#151820" stroke-width="2.5" fill="none" d="M7 7h9L8 17h9M12 4v3m0 10v3"/>',
  LTC: '<circle r="12" cx="12" cy="12" fill="#4576bb"/><path fill="white" d="M10 4h4l-2 7 4-2-.7 2.5-4 2-1 3H18L17 20H5l1.5-5-2 1 .7-2.5 2-1z"/>',
  XMR: '<circle r="12" cx="12" cy="12" fill="#f26822"/><path fill="#fff" d="M.35 15H5V6l7 7 7-7v9h4.65l-1.2 3H16v-5l-4 4-4-4v5H1.55z"/><path fill="#555866" d="M1.6 18H8v-5l4 4 4-4v5h6.4a12 12 0 0 1-20.8 0"/>',
};
type Token = keyof typeof logos;
type Slot = "source" | "target" | "pay" | "receive";
const tokens = Object.keys(logos) as Token[];
const logo = (t: Token) => `<svg class="coin" aria-hidden="true" viewBox="0 0 24 24">${logos[t]}</svg>`;
const pair: Record<Slot, Token> = { source: "SOL", target: "SOL", pay: "SOL", receive: "XMR" };
export const supported = () => pair.pay !== pair.receive;
const balances: Partial<Record<Token, string>> = {};
let pool = "Checking";
let ready = false;
let activeStep = 0;
let delay = "Instant";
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
let onReviewHandler: ((draft: ReturnType<typeof routeDraft>) => void) | null = null;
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
    b.innerHTML =
      logo(token) + token + (token === "XMR" && pool !== "Live" ? "<small></small>" : "") + icon("down");
    const tag = b.querySelector("small");
    if (tag) tag.textContent = pool;
    b.setAttribute("aria-label", b.dataset.token + " asset " + token);
  }
  el("from-hop").innerHTML = logo(pair.source) + pair.source;
  el("to-hop").innerHTML = logo(pair.target) + "Dest " + pair.target;
  for (const [id, t] of [
    ["route", pair.source],
    ["pay", pair.pay],
    ["receive", pair.receive],
  ] as const)
    el(id + "-balance").textContent = "Balance " + (balances[t] ?? "—");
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
  el("sol-label").textContent =
    pubkey.slice(0, 4) + "…" + pubkey.slice(-4) + " · " + (balance ?? "—") + " SOL";
  if (pair.receive === "SOL" && !field("dest").value) {
    field("dest").value = sol;
    reset();
  }
  drawTokens();
}
export function setVault(exists: boolean, addr = "") {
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
) {
  el("routes").replaceChildren(
    ...entries.map((entry) => {
      const b = document.createElement("button");
      b.textContent = entry.label;
      b.dataset.active = String(entry.active);
      b.onclick = entry.resume;
      return b;
    }),
  );
  activeStep = step;
  el("route-steps").hidden = !step;
  Array.from(el("route-steps").children).forEach((li, i) =>
    li.setAttribute("data-state", i + 1 < step ? "done" : i + 1 === step ? "active" : ""),
  );
  el("review").hidden = !!step;
  for (const node of el("route-card").querySelectorAll<HTMLInputElement>("input,button"))
    node.disabled = !!step;
  setPending(pending);
}
export function setPreview(rail: string, eta: string, bps: number, feeLabel?: string) {
  el("rail").textContent = rail;
  el("eta").textContent = eta;
  el("bps").textContent = feeLabel ?? (bps / 100).toFixed(2) + "%";
}
function picker(slot: Slot) {
  const swap = slot === "pay" || slot === "receive";
  el("token-list").replaceChildren(
    ...tokens.slice(0, swap ? 7 : 4).map((t) => {
      const b = document.createElement("button");
      b.innerHTML = logo(t) + t;
      if (t === "XMR") {
        const label = document.createElement("small");
        label.textContent = pool;
        b.append(label);
      }
      b.dataset.asset = t;
      b.setAttribute("aria-pressed", String(pair[slot] === t));
      b.onclick = () => {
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
      };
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
}
function total() {
  const sum = shares().reduce((v, input) => v + Number(input.value), 0);
  el("total").textContent = shares().length === 1 ? "" : sum + "% allocated";
  el("total").classList.toggle("bad", sum !== 100);
}
function addRecipient() {
  if (shares().length >= 4 || activeStep) return;
  const row = document.createElement("div");
  row.className = "recipient";
  row.innerHTML =
    '<input data-recipient autocomplete="off" spellcheck="false" placeholder="Paste wallet address"><label><input data-share type="number" min="1" max="100" step="1">%</label><button aria-label="Remove recipient">' +
    icon("close") +
    "</button>";
  row.querySelector("button")!.onclick = () => {
    row.remove();
    split();
  };
  el("recipients").append(row);
  split();
  if (shares().length > 1) row.querySelector("input")!.focus();
}
export function routeDraft() {
  return {
    source: pair.source,
    target: pair.target,
    amount: field("route-amount").value.trim(),
    delay: el("delay-label").textContent,
    holdMinutes:
      delay === "Custom" ? Number(field("minutes").value) : delay === "1h" ? 60 : delay === "15m" ? 15 : 0,
    recipients: shares().map((input) => ({
      address: input.closest(".recipient")!.querySelector("input")!.value.trim(),
      percent: Number(input.value),
    })),
  };
}
const positive = (v: string) => /^\d+(\.\d+)?$/.test(v) && /[1-9]/.test(v);
function review() {
  const draft = routeDraft();
  if (onReviewHandler) {
    onReviewHandler(draft);
    return;
  }
  const error = !positive(draft.amount)
    ? "Enter a positive amount."
    : draft.recipients.some((r) => !r.address)
      ? "Enter each recipient address."
      : draft.recipients.some((r) => !Number.isInteger(r.percent) || r.percent < 1) ||
          draft.recipients.reduce((v, r) => v + r.percent, 0) !== 100
        ? "Use whole percentages totaling 100%."
        : delay === "Custom" && (!field("minutes").value || !field("minutes").checkValidity())
          ? "Set a hold of at least one minute."
          : "";
  el("route-status").textContent = error;
  if (error) return;
  el("review-body").textContent = [
    draft.amount + " " + draft.source + " → XMR → " + draft.target,
    "Delay · " + draft.delay,
    ...draft.recipients.map((r) => r.percent + "% · " + r.address),
  ].join("\n\n");
  open("summary");
}
function updateDelay() {
  el("delay-label").textContent =
    delay === "Custom" && field("minutes").value ? field("minutes").value + " min" : delay;
  onDraftChange();
}
export interface MountHooks {
  onTabChange?: (name: string) => void;
  onDraftChange?: () => void;
  onReview?: (draft: ReturnType<typeof routeDraft>) => void;
  onSendReview?: (req: { to: string; amount: string; sweep: boolean }) => void;
}
export function mount(onReset: () => void, exists: boolean, hooks: MountHooks = {}) {
  reset = onReset;
  onTabChange = hooks.onTabChange ?? (() => {});
  onDraftChange = hooks.onDraftChange ?? (() => {});
  onReviewHandler = hooks.onReview ?? null;
  onSendReviewHandler = hooks.onSendReview ?? null;
  for (const node of document.querySelectorAll<HTMLElement>("[id]")) node.dataset.testid = node.id;
  for (const i of document.querySelectorAll<HTMLElement>("[data-icon]")) i.innerHTML = icon(i.dataset.icon!);
  for (const b of all("[data-panel]")) b.onclick = () => open(b.dataset.panel!);
  for (const b of all("[data-close]")) b.onclick = () => b.closest("dialog")!.close();
  const names = ["route", "swap", "book"];
  names.forEach((name, i) => {
    const tab = button(name + "-tab");
    tab.onclick = () => selectTab(name);
    tab.onkeydown = (e) => {
      if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
      const next = names[(i + (e.key === "ArrowLeft" ? 2 : 1)) % 3];
      selectTab(next);
      button(next + "-tab").focus();
    };
  });
  selectTab("route");
  for (const b of all("[data-token]")) b.onclick = () => picker(b.dataset.token as Slot);
  button("dir").onclick = () => {
    [pair.pay, pair.receive] = [pair.receive, pair.pay];
    changeSwap();
  };
  for (const b of all("[data-part]"))
    b.onclick = () => {
      const decimals = { SOL: 9, USDC: 6, XMR: 12, BTC: 8, ETH: 18, LTC: 8, ZEC: 8 }[pair.pay];
      field("amount").value = formatUnits(
        parseUnits(balances[pair.pay]!, decimals) / BigInt(b.dataset.part!),
        decimals,
      );
      reset();
    };
  field("local").onchange = syncDestination;
  field("external").onchange = reset;
  for (const id of ["send-to", "send-amount", "sweep"])
    field(id).oninput = () => (el("send-note").textContent = "");
  addRecipient();
  button("add").onclick = addRecipient;
  button("equal").onclick = split;
  el("recipients").oninput = () => { total(); onDraftChange(); };
  el("route-card").oninput = () => { el("route-status").textContent = ""; onDraftChange(); };
  button("review").onclick = review;
  for (const b of all("[data-delay]"))
    b.onclick = () => {
      delay = b.dataset.delay!;
      for (const other of all("[data-delay]")) other.setAttribute("aria-pressed", String(other === b));
      el("custom-label").hidden = delay !== "Custom";
      updateDelay();
    };
  field("minutes").oninput = updateDelay;
  button("copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText(address);
      el("wallet-status").textContent = "Address copied.";
    } catch {
      el("wallet-status").textContent = "Select the address to copy it manually.";
    }
  };
  field("sweep").onchange = () => (field("send-amount").disabled = field("sweep").checked);
  button("send-review").onclick = () => {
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
  };
  setVault(exists);
}
export function initialized(exists: boolean) {
  ready = true;
  setVault(exists);
}
export const swapTokens = () => ({ pay: pair.pay, receive: pair.receive });
