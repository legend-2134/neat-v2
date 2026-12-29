import { showPage } from "./v2/page-nav";
import { railName, type Rail } from "./shield";
// Presentation only. No keys, transaction submission, persistence or background scheduling.
const node = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const input = (id: string) => node<HTMLInputElement>(id);
const button = (id: string) => node<HTMLButtonElement>(id);
const dialog = () => node<HTMLDialogElement>("seed-check");
const presets = {
  instant: [0, 0],
  short: [30, 120],
  medium: [120, 720],
  long: [720, 1440],
  custom: [0, 0],
  park: [0, 0],
} as const;
type Preset = keyof typeof presets;
let preset: Preset = "instant";
let minimums: readonly (boolean | null)[] = [];
let recipientCount = 1;
let staggerChoice: boolean | undefined;
const duration = (minutes: number) =>
  minutes < 60
    ? minutes + "m"
    : Math.floor(minutes / 60) + "h" + (minutes % 60 ? " " + (minutes % 60) + "m" : "");
const range = (lo: number, hi: number) => (lo === hi ? duration(lo) : duration(lo) + " – " + duration(hi));

export function fundingPlan() {
  const [min, max] =
    preset === "custom"
      ? [input("minutes").valueAsNumber, input("max-minutes").valueAsNumber]
      : presets[preset];
  const manual = preset === "park";
  const instant = preset === "instant";
  const stagger = recipientCount > 1 && input("stagger").checked;
  const gap = stagger ? 25 : 0;
  const spacing = gap * (recipientCount - 1);
  const error =
    !Number.isSafeInteger(min) ||
    !Number.isSafeInteger(max) ||
    min < 0 ||
    max < min ||
    (preset === "custom" && max < 1)
      ? "Use whole minutes with a maximum of at least 1 and no less than the minimum."
      : !manual && !instant && max - min < spacing
        ? "Widen the window to at least " + spacing + " minutes or turn off staggering."
        : "";
  const slack = manual || instant ? 0 : max - min - spacing;
  const windows = error
    ? []
    : Array.from({ length: recipientCount }, (_, i) => ({
        earliest: min + i * gap + (stagger ? Math.floor((slack * i) / recipientCount) : 0),
        latest: stagger ? min + i * gap + Math.floor((slack * (i + 1)) / recipientCount) : max,
      }));
  return {
    preset,
    minMinutes: manual ? null : min,
    maxMinutes: manual ? null : max,
    stagger,
    release: !manual && input("auto-release").checked ? ("auto" as const) : ("confirm" as const),
    windows,
    error,
    delay: manual ? "Manual Park" : instant ? "Instant" : error ? "Custom" : range(min, max),
  };
}

function windowText(i: number, plan: ReturnType<typeof fundingPlan>) {
  const w = plan.windows[i];
  const prefix = plan.preset === "park" ? "Manual release" : "10 confirmations";
  return (
    "Recipient " + (i + 1) + " · " + (w.latest === 0 ? prefix : prefix + " + " + range(w.earliest, w.latest))
  );
}
export function planSummary(plan: ReturnType<typeof fundingPlan>) {
  return [
    plan.release === "auto" ? "Auto-release in this tab · Slippage guard" : "Notify & confirm to release",
    ...(plan.windows.length > 1 ? plan.windows.map((_, i) => windowText(i, plan)) : []),
  ].join("\n");
}
export function setLegMinimums(below: readonly (boolean | null)[]) {
  minimums = below;
  node("minimum-hint").hidden = below.length === recipientCount && below.every((v) => v !== null);
  const warnings = below.flatMap((value, i) =>
    value && i < recipientCount ? ["Recipient " + (i + 1) + " below minimum"] : [],
  );
  node("minimum-warning").hidden = !warnings.length;
  node("minimum-warning").textContent = warnings.join(" · ");
}
export function refreshTiming() {
  const n = document.querySelectorAll("[data-recipient]").length;
  if (n !== recipientCount) staggerChoice = undefined;
  recipientCount = n;
  node("multi").hidden = n < 2;
  input("stagger").checked = n > 1 && (staggerChoice ?? preset !== "instant");
  const plan = fundingPlan();
  node("delay-label").textContent = plan.delay;
  node("custom-label").hidden = preset !== "custom";
  input("auto-release").disabled = preset === "park";
  node("delay-hint").textContent =
    preset === "park"
      ? "Hold XMR in your local vault indefinitely until you choose Release Now."
      : preset === "instant"
        ? "~20m for 10 Monero confirmations. No added funding delay."
        : "Random target within the selected window after 10 Monero confirmations.";
  node("window-error").textContent = plan.error;
  node("windows").replaceChildren(
    ...plan.windows.map((_, i) => {
      const line = document.createElement("span");
      line.dataset.window = String(i + 1);
      line.textContent = windowText(i, plan);
      return line;
    }),
  );
}
export function timingError() {
  return (
    fundingPlan().error ||
    (minimums.includes(true) ? "Increase payouts below the minimum before continuing." : "")
  );
}

// A verifier must be supplied by the active vault. The recovery hex is not a mnemonic.
type Verify = (positions: readonly number[], answers: readonly string[]) => Promise<boolean>;
let vaultId = "";
let verify: Verify | undefined;
let verified = false;
let generation = 0;
let positions: number[] = [];
let onVerifiedCallback: (() => void) | undefined;
export function onBackupVerified(cb: () => void) {
  onVerifiedCallback = cb;
}
const words = () => [input("word-1"), input("word-2")];
function clearWords() {
  generation++;
  for (const word of words()) {
    word.value = "";
    word.disabled = true;
  }
  button("verify-words").disabled = true;
  positions = [];
}
export function setBackupVault(id: string, verifier?: Verify) {
  if (vaultId === id && verify === verifier) return;
  clearWords();
  dialog().close();
  vaultId = id;
  verify = verifier;
  verified = false;
  button("backup-check").disabled = false;
  node("backup-label").textContent = "Verify seed backup";
}
export function backupVerified() {
  return !!vaultId && verified;
}
function randomPosition(count: number) {
  const limit = Math.floor(0x1_0000_0000 / count) * count;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) return 1 + (buf[0] % count);
  }
}
export function openBackup() {
  if (backupVerified() || dialog().open) return;
  clearWords();
  const first = randomPosition(25);
  const other = randomPosition(24);
  const second = other >= first ? other + 1 : other;
  positions = [first, second].sort((a, b) => a - b);
  const available = !!vaultId && !!verify;
  words().forEach((word, i) => {
    node("position-" + (i + 1)).textContent = "Word " + positions[i] + " of 25";
    word.disabled = !available;
  });
  button("verify-words").disabled = !available;
  node("verify-note").textContent = !vaultId
    ? "Create or unlock your XMR vault first."
    : !verify
      ? "This vault exports a recovery key in hex. Word verification is unavailable. Private funding stays disabled."
      : "Only these two words are checked locally.";
  dialog().showModal();
}
async function checkBackup() {
  if (!vaultId || !verify || !dialog().open || positions.length !== 2 || button("verify-words").disabled)
    return;
  const answers = words().map((w) => w.value.trim());
  if (answers.some((v) => !v || /\s/.test(v))) {
    words().forEach((w) => (w.value = ""));
    node("verify-note").textContent = "Enter exactly one word in each field.";
    return;
  }
  const request = ++generation;
  words().forEach((w) => {
    w.value = "";
    w.disabled = true;
  });
  button("verify-words").disabled = true;
  let ok = false;
  try {
    ok = (await verify(positions, answers)) === true;
  } catch {
    /* Never display verifier errors containing inputs. */
  } finally {
    answers.fill("");
  }
  if (request !== generation || !dialog().open) return;
  if (!ok) {
    node("verify-note").textContent = "Unable to verify. Check both positions and retry.";
    words().forEach((w) => (w.disabled = false));
    button("verify-words").disabled = false;
    words()[0].focus();
    return;
  }
  verified = true;
  button("backup-check").disabled = true;
  node("backup-label").textContent = "Backup verified";
  dialog().close();
  node("preflight").textContent = "Seed backup verified.";
  onVerifiedCallback?.();
}
let resumeLegacy: (() => void) | undefined;
export function reviewLegacy(label: string, resume: () => void) {
  const panel = node<HTMLDialogElement>("legacy-review");
  node("legacy-label").textContent = label;
  resumeLegacy = resume;
  panel.showModal();
}

export function mountFunding(changed: () => void, viewBook: () => void) {
  for (const b of document.querySelectorAll<HTMLButtonElement>("[data-delay]")) {
    b.addEventListener("click", () => {
      preset = b.dataset.delay as Preset;
      staggerChoice = undefined;
      for (const item of document.querySelectorAll("[data-delay]"))
        item.setAttribute("aria-pressed", String(item === b));
      if (preset === "park") input("confirm-release").checked = true;
      changed();
    });
  }
  input("confirm-release").checked = true;
  input("stagger").addEventListener("input", () => (staggerChoice = input("stagger").checked));
  button("backup-check").addEventListener("click", openBackup);
  button("view-otc").addEventListener("click", viewBook);
  button("open-vault").addEventListener("click", () => {
    dialog().close();
    showPage("xmr");
  });
  button("verify-words").addEventListener("click", checkBackup);
  dialog().addEventListener("close", () => {
    if (!dialog().open) clearWords();
  });
  const legacy = node<HTMLDialogElement>("legacy-review");
  legacy.addEventListener("close", () => {
    if (!legacy.open) resumeLegacy = undefined;
  });
  button("legacy-continue").addEventListener("click", () => {
    if (!legacy.open || !resumeLegacy) return;
    const resume = resumeLegacy;
    resumeLegacy = undefined;
    legacy.close();
    resume();
  });
  dialog().addEventListener("keydown", (e) => {
    if (e.key === "Enter" && e.target instanceof HTMLInputElement) {
      e.preventDefault();
      void checkBackup();
    }
  });
}
export interface PayoutLeg {
  exitRail?: Rail;
  churnConfs?: number;
  routeGroup?: string;
  label: string;
  confirmations?: number;
  releaseAtUnix?: number;
  manual?: boolean;
  paused?: boolean;
  auto?: boolean;
  status?: string;
  release?: () => void;
  sweep?: () => void;
  cancel?: () => void;
}
let clock: number | undefined;
function time(seconds: number) {
  return [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
    .map((v) => String(v).padStart(2, "0"))
    .join(":");
}
export function setPayouts(legs: readonly PayoutLeg[]) {
  window.clearInterval(clock);
  const body = node("release-legs");
  const banner = node("banner-legs");
  banner.replaceChildren();
  body.replaceChildren();
  node("release-note").textContent = "";
  node("release-panel").hidden = !legs.length;
  if (!legs.length) return;
  const groups = new Set<string>();
  const ticks = legs.map((leg, index) => {
    const card = document.createElement("section");
    card.dataset.leg = String(index + 1);
    const heading = document.createElement("strong");
    heading.textContent = leg.label;
    const state = document.createElement("span");
    state.dataset.countdown = "";
    const line = document.createElement("span");
    const group = leg.routeGroup ?? "current";
    const churning = leg.churnConfs !== undefined && leg.churnConfs < 10;
    if (leg.churnConfs !== undefined && !groups.has(group)) {
      groups.add(group);
      const milestone = document.createElement("div");
      milestone.dataset.churn = churning ? "active" : "done";
      milestone.textContent =
        "Local XMR Churn (10 confs) · " + (churning ? leg.churnConfs + "/10" : "Confirmed");
      body.append(milestone);
      banner.append(milestone.cloneNode(true));
    }
    const row = document.createElement("span");
    row.className = "banner-payout";
    row.append(line);
    if (leg.exitRail) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.dataset.exitRail = leg.exitRail;
      badge.textContent = railName(leg.exitRail);
      card.append(badge);
      row.append(badge.cloneNode(true));
    }
    banner.append(row);
    const actions = document.createElement("div");
    actions.className = "leg-actions";
    const confirmed = !churning && Number.isInteger(leg.confirmations) && (leg.confirmations ?? 0) >= 10;
    for (const [name, caption, handler] of [
      ["release", leg.paused ? "Approve & Release" : "Release Now", leg.release],
      ["sweep", "Sweep Back to Vault", leg.sweep],
      ["cancel", "Cancel Delay", leg.cancel],
    ] as const) {
      const action = document.createElement("button");
      action.dataset.action = name;
      action.textContent = caption;
      action.disabled = !handler || (name !== "cancel" && !confirmed);
      if (handler)
        action.addEventListener("click", () => {
          if (action.disabled) return;
          for (const control of actions.querySelectorAll("button")) control.disabled = true;
          handler();
        });
      actions.append(action);
    }
    card.append(heading, state, actions);
    body.append(card);
    return () => {
      const left = Math.ceil((leg.releaseAtUnix ?? 0) - Date.now() / 1000);
      const timer = left > 0 && !leg.manual ? (leg.auto ? "Releases in " : "Confirm in ") + time(left) : "";
      const text = churning
        ? "Waiting for local churn"
        : leg.paused
          ? leg.status || "Paused: Review Quote"
          : leg.status ||
            (!confirmed
              ? "Waiting for 10 XMR confs" + (timer ? " · " + timer : "")
              : timer || "Ready to Release");
      if (state.textContent === text) return;
      state.textContent = text;
      line.textContent = leg.label + " · " + text;
      state.className = leg.paused ? "bad" : confirmed ? "live" : "pending";
    };
  });
  const tick = () => ticks.forEach((fn) => fn());
  tick();
  const latest = Math.max(...legs.map((l) => l.releaseAtUnix ?? 0));
  if (latest > Date.now() / 1000)
    clock = window.setInterval(() => {
      tick();
      if (Date.now() / 1000 >= latest) window.clearInterval(clock);
    }, 1000);
}
