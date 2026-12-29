// Top-level page switcher: "Private Send" (main > article) ⇄ dedicated Monero page (#xmr-page).
// Synced with the URL hash (#xmr). No innerHTML.

export type NeatPage = "send" | "xmr";
export const PAGE_EVENT = "neat:page";

export interface PageEventDetail {
  page: NeatPage;
  previous: NeatPage;
}

export function currentPage(): NeatPage {
  const xmrPage = document.getElementById("xmr-page");
  return xmrPage && !xmrPage.hidden ? "xmr" : "send";
}

export function showPage(page: NeatPage, opts?: { updateHash?: boolean }): void {
  const xmrPage = document.getElementById("xmr-page");
  if (!xmrPage) return;
  const previous = currentPage();
  const article = document.querySelector<HTMLElement>("main > article");
  if (article) article.hidden = page === "xmr";
  xmrPage.hidden = page !== "xmr";

  document.getElementById("nav-tab-send")?.setAttribute("aria-pressed", String(page === "send"));
  document.getElementById("nav-tab-xmr")?.setAttribute("aria-pressed", String(page === "xmr"));
  document.getElementById("header-xmr-vault-btn")?.setAttribute("aria-pressed", String(page === "xmr"));
  document.body.dataset.page = page;

  if (opts?.updateHash !== false) {
    if (page === "xmr" && window.location.hash !== "#xmr") {
      history.pushState(null, "", "#xmr");
    } else if (page === "send" && window.location.hash === "#xmr") {
      history.pushState(null, "", window.location.pathname + window.location.search);
    }
  }

  if (previous !== page) {
    window.scrollTo({ top: 0 });
    window.dispatchEvent(new CustomEvent<PageEventDetail>(PAGE_EVENT, { detail: { page, previous } }));
  }
}

let navWired = false;

export function initPageNav(): void {
  if (navWired) return;
  navWired = true;

  document.getElementById("nav-tab-send")?.addEventListener("click", () => showPage("send"));
  document.getElementById("nav-tab-xmr")?.addEventListener("click", () => showPage("xmr"));

  const brand = document.querySelector<HTMLElement>("header h1");
  brand?.addEventListener("click", () => showPage("send"));
  brand?.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter" || ev.key === " ") {
      ev.preventDefault();
      showPage("send");
    }
  });

  const syncFromHash = () => showPage(window.location.hash === "#xmr" ? "xmr" : "send", { updateHash: false });
  window.addEventListener("hashchange", syncFromHash);
  window.addEventListener("popstate", syncFromHash);

  if (window.location.hash === "#xmr") showPage("xmr", { updateHash: false });
}
