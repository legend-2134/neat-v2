import { formatUnits, parseUnits } from "./amounts";
import { csprngUniformInt } from "./private-route";
import { validateAssetAddress } from "./thor-assets";

const get = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const field = (id: string) => get<HTMLInputElement>(id);
const btn = (id: string) => get<HTMLButtonElement>(id);
const modal = (id: string) => get<HTMLDialogElement>(id);
const choices = (name: string) => document.querySelectorAll<HTMLButtonElement>("[data-" + name + "]");
const venues = { auto: "Auto Asymmetric", ptlc: "PTLC Solvers Only", mixed: "Mixed Venues" };
export type Rail = "ptlc" | "thor";
type Policy = keyof typeof venues;
export const railName = (rail: Rail) => (rail === "ptlc" ? "PTLC Solver" : "THORChain Streaming · Untagged");
interface Base {
  source: string;
  target: string;
  amount: string;
  recipients: { address: string; percent: number }[];
}
interface Estimate {
  xmrPiconeros: bigint;
  // Total projected SOL after the selected residual, before chunk rounding.
  netLamports?: bigint;
}
let policy: Policy = "auto";
let hold = 10;
let randomHold = false;
let chunk = 5;
let withdrawalRail: Rail = "ptlc";
let balance: string | undefined;
let entry: Rail | undefined;
let base: Base = { source: "SOL", target: "SOL", amount: "", recipients: [] };
let estimate: Estimate | undefined;
let allocation: number[] = [];
let active = false;

function press(name: string, value: string) {
  for (const b of choices(name))
    b.setAttribute("aria-pressed", String(b.getAttribute("data-" + name) === value));
}
function random(n: number) {
  return csprngUniformInt(n);
}
// Preview only. Keep the editable whole percentages intact for standard review.
function distribute() {
  const shares = base.recipients.map((r) => r.percent * 10);
  if (
    shares.length < 2 ||
    !field("jitter").checked ||
    shares.some((n) => !Number.isInteger(n) || n < 10) ||
    shares.reduce((a, b) => a + b, 0) !== 1000
  )
    return shares;
  const start = random(shares.length);
  for (let k = 0; k < shares.length - 1; k++) {
    const i = (start + k) % shares.length,
      j = (i + 1) % shares.length;
    const delta = 1 + random(Math.max(1, Math.floor(Math.min(shares[i], shares[j]) * 0.28)));
    shares[i] -= delta;
    shares[j] += delta;
  }
  return shares;
}
function reroll() {
  const old = allocation.join();
  for (let i = 0; i < 8; i++) {
    allocation = distribute();
    if (allocation.join() !== old) break;
  }
}
function splitLabel(tenths: number) {
  return (tenths / 10).toFixed(1) + "%";
}
function exitFor(i: number): Rail | undefined {
  if (policy === "ptlc") return "ptlc";
  if (policy === "mixed") return i % 2 === 0 ? "ptlc" : "thor";
  return entry === "ptlc" ? "thor" : entry === "thor" ? "ptlc" : undefined;
}
export function shieldDraft() {
  return {
    policy,
    entry,
    holdPercent: hold,
    randomHold,
    jitter: base.recipients.length > 1 && field("jitter").checked,
    chunkSol: base.target === "SOL" && field("round").checked ? chunk : null,
    churn: field("churn").checked,
    exits: allocation.map((tenths, i) => ({ rail: exitFor(i), shareBps: tenths * 10 })),
  };
}
function held() {
  if (!hold) return "No residual hold.";
  if (!estimate)
    return "Keep " + hold + "% in your Neat Vault. The XMR amount appears after an entry estimate.";
  const value = (estimate.xmrPiconeros * BigInt(hold)) / 100n;
  const cents = (value + 5000000000n) / 10000000000n;
  const number =
    value < 10000000000n
      ? formatUnits(value, 12)
      : cents / 100n + "." + String(cents % 100n).padStart(2, "0");
  return "Keep ≈ " + number + " XMR parked in your Neat Vault to vary the payout amount.";
}
function rounded() {
  const size = shieldDraft().chunkSol;
  if (
    !size ||
    estimate?.netLamports === undefined ||
    allocation.some((v) => !Number.isSafeInteger(v) || v <= 0) ||
    allocation.reduce((a, b) => a + b, 0) !== 1000
  )
    return [];
  const unit = BigInt(size) * 1000000000n;
  const net = estimate.netLamports;
  return allocation.map((part) => ((net * BigInt(part)) / 1000n / unit) * unit);
}
function warning() {
  if (
    allocation.some((n) => !Number.isInteger(n) || n <= 0) ||
    allocation.reduce((a, b) => a + b, 0) !== 1000
  )
    return "Enter whole percentages totaling 100%.";
  if (policy === "mixed" && allocation.length < 2) return "Add another SOL recipient to use Mixed Venues.";
  if (base.target !== "SOL" && (policy !== "auto" || entry === "thor"))
    return "PTLC solvers pay SOL only. Select SOL or use a compatible entry venue.";
  if (rounded().some((value) => !value))
    return "A payout rounds to zero. Reduce the chunk size or turn off rounding.";
  return "";
}
export function setEstimate(next?: Estimate) {
  estimate = next;
  render();
}
export function setEntry(next?: Rail) {
  if (entry !== next) estimate = undefined;
  entry = next;
  render();
}
export function updateShield(next: Base) {
  const changed =
    next.recipients.map((r) => r.percent).join() !== base.recipients.map((r) => r.percent).join();
  if (base.amount !== next.amount || base.source !== next.source || base.target !== next.target)
    estimate = undefined;
  base = next;
  if (changed) reroll();
  render();
}
export function lockShield(value: boolean) {
  active = value;
  render();
}
function render() {
  const plan = shieldDraft();
  const many = allocation.length > 1;
  get("split-options").hidden = !many;
  get("round-options").hidden = base.target !== "SOL";
  get("chunks").hidden = !plan.chunkSol;
  btn("reroll").disabled = active || !plan.jitter;
  get("hold-value").textContent = hold + "%";
  get("hold-copy").textContent = held();
  get("shield-summary").textContent = [
    hold + "% hold",
    plan.jitter ? "Jitter" : "",
    plan.chunkSol ? chunk + " SOL" : "",
    plan.churn ? "1 hop" : "",
  ]
    .filter(Boolean)
    .join(" · ");
  const shares = allocation.map(splitLabel).join(" / ");
  get("split-preview").textContent = (plan.jitter ? "Preview " : "Base split ") + shares;
  get("effective-split").hidden = !plan.jitter || active;
  get("effective-split").textContent = "After jitter · " + shares;
  const amounts = rounded();
  get("round-note").textContent =
    (amounts.length
      ? amounts.map((v) => formatUnits(v, 9) + " SOL").join(" / ") + "."
      : "Each payout rounds down.") + " The remainder stays in your XMR vault.";
  get("venue-label").textContent = venues[policy];
  get("entry-venue").textContent =
    entry === "thor" ? "THORChain Streaming" : entry === "ptlc" ? "PTLC Solver" : "Entry pending";
  get("exit-venue").textContent =
    policy === "mixed" ? "PTLC + Streaming" : exitFor(0) ? railName(exitFor(0)!) : "Different venue";
  get("disjoint").hidden =
    !entry || !!warning() || !plan.exits.length || !plan.exits.every((x) => x.rail !== entry);
  get("venue-note").textContent = warning();
  get("shield").hidden = active;
  get("exit-rail").closest<HTMLElement>(".preview")!.hidden = active;
}
export function reviewShield(summary: string, standardFee: string) {
  const plan = shieldDraft();
  const amounts = rounded();
  get("shield-body").textContent = [
    summary,
    venues[policy] + " · " + get("bps").textContent,
    get("entry-venue").textContent + " → Local XMR Vault → " + get("exit-venue").textContent,
    held(),
    plan.churn ? "Local XMR Churn (10 confs) before release timing · +~20m" : "No local churn",
    plan.chunkSol ? "Round down to " + chunk + " SOL · retain remainder in XMR" : "",
    ...plan.exits.map((exit, i) =>
      [
        splitLabel(allocation[i]),
        exit.rail ? railName(exit.rail) : "Exit pending",
        amounts.length ? formatUnits(amounts[i], 9) + " SOL" : "",
        base.recipients[i].address,
      ]
        .filter(Boolean)
        .join(" · "),
    ),
  ]
    .filter(Boolean)
    .join("\n\n");
  get("shield-warning").textContent = warning();
  get("standard-note").textContent =
    "Standard routing uses the original percentages and " +
    standardFee +
    ". It excludes asymmetric exits, residual holds, jitter, rounding and churn.";
  get("shield-review").querySelector("details")!.open = false;
  modal("shield-review").showModal();
}
export function setWithdrawBalance(value?: string) {
  balance = value;
  get("withdraw-balance").textContent = "Available " + (value ?? "—") + " XMR";
  get("withdraw-note").textContent = "";
}
let onWithdrawReviewHook: ((draft: { amount: string; destination: string; rail: Rail }) => void) | undefined;
export function onWithdrawReview(cb: (draft: { amount: string; destination: string; rail: Rail }) => void) {
  onWithdrawReviewHook = cb;
}
export function resetWithdrawal() {
  get<HTMLDetailsElement>("withdraw").open = false;
  field("withdraw-to").value = field("withdraw-amount").value = "";
  get("withdraw-note").textContent = "";
  get("withdraw-execute").hidden = true;
}
export function withdrawalDraft() {
  return {
    amount: field("withdraw-amount").value.trim(),
    destination: field("withdraw-to").value.trim(),
    rail: withdrawalRail,
  };
}
function withdrawalReview() {
  const draft = withdrawalDraft();
  const { amount, destination, rail } = draft;
  const note = get("withdraw-note");
  get("withdraw-execute").hidden = true;
  try {
    const value = parseUnits(amount, 12);
    if (value <= 0n) throw new Error();
    if (balance !== undefined && value > parseUnits(balance, 12)) {
      note.textContent = "Amount exceeds available XMR.";
      return;
    }
  } catch {
    note.textContent = "Enter a positive amount with up to 12 decimal places.";
    return;
  }
  const addrErr = validateAssetAddress("SOL", destination);
  if (addrErr) {
    note.textContent = addrErr;
    return;
  }
  if (onWithdrawReviewHook) {
    onWithdrawReviewHook(draft);
    return;
  }
  note.textContent = [amount + " XMR → SOL", railName(rail), destination].join("\n");
}
export function mountShield(standard: () => void) {
  for (const b of choices("venue"))
    b.addEventListener("click", () => {
      policy = b.dataset.venue as Policy;
      press("venue", policy);
      modal("venue-picker").close();
      render();
    });
  for (const b of choices("hold"))
    b.addEventListener("click", () => {
      randomHold = b.dataset.hold === "random";
      hold = randomHold ? 5 + random(11) : Number(b.dataset.hold);
      press("hold", b.dataset.hold!);
      if (estimate) estimate = { xmrPiconeros: estimate.xmrPiconeros };
      render();
    });
  for (const b of choices("chunk"))
    b.addEventListener("click", () => {
      chunk = Number(b.dataset.chunk);
      press("chunk", String(chunk));
      render();
    });
  field("jitter").addEventListener("input", reroll);
  btn("reroll").addEventListener("click", () => {
    reroll();
    render();
  });
  btn("standard-review").addEventListener("click", () => {
    modal("shield-review").close();
    standard();
  });
  get("withdraw").addEventListener("input", () => (get("withdraw-note").textContent = ""));
  for (const b of choices("withdraw"))
    b.addEventListener("click", () => {
      withdrawalRail = b.dataset.withdraw as Rail;
      press("withdraw", withdrawalRail);
      get("withdraw-note").textContent = "";
    });
  btn("withdraw-review").addEventListener("click", withdrawalReview);
  modal("wallet-card").addEventListener("close", resetWithdrawal);
}
