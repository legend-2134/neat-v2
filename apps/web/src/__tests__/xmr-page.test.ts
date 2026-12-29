import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(__dirname, "..");
const html = readFileSync(resolve(__dirname, "../../index.html"), "utf8");

describe("dedicated Monero page", () => {
  it("renders the Private Send / Monero switcher in the header", () => {
    const header = html.slice(html.indexOf("<header"), html.indexOf("</header>"));
    expect(header).toMatch(/id="nav-tab-send"[^>]*aria-pressed="true"/);
    expect(header).toMatch(/id="nav-tab-xmr"[^>]*aria-pressed="false"/);
    expect(header).toContain('id="header-xmr-vault-btn"');
  });

  it("hosts the Monero vault on #xmr-page inside <main>, not in the ZK drawer", () => {
    const page = html.indexOf('<section id="xmr-page" hidden');
    const panel = html.indexOf('id="xmr-vault-panel"');
    expect(page).toBeGreaterThan(html.indexOf("<main>"));
    expect(panel).toBeGreaterThan(page);
    expect(panel).toBeLessThan(html.indexOf("</main>"));
    const drawer = html.slice(html.indexOf('<dialog id="wallet-card"'), html.indexOf('<dialog id="zk-delivery"'));
    expect(drawer).not.toContain('id="xmr-vault-panel"');
    expect(drawer).toContain('id="vault-tab-xmr"');
  });

  it("keeps every Monero id present exactly once", () => {
    const ids = [
      "xmr-page", "xmr-atomic-card", "xmr-atomic-dir", "xmr-dir-buy", "xmr-dir-sell", "xmr-dir-route",
      "xmr-atomic-amt-label", "xmr-atomic-amount", "xmr-atomic-token", "xmr-atomic-out", "xmr-atomic-out-token",
      "xmr-atomic-out-usd", "xmr-quantum-wrap", "xmr-quantum-shield", "xmr-atomic-route", "xmr-atomic-meta",
      "xmr-vault-saved-addr", "xmr-open-settings-btn", "xmr-atomic-status", "xmr-atomic-depth", "xmr-pq-badge",
      "xmr-local-wallet", "vault-state", "pin", "vault-create", "vault-unlock", "vault-tools", "xmr-received",
      "withdraw", "withdraw-amount", "withdraw-balance", "withdraw-to", "withdraw-venues", "withdraw-review",
      "withdraw-execute", "withdraw-note", "xmr-address", "copy", "seed", "vault-backup", "backup", "send-to",
      "send-amount", "sweep", "send-review", "send-confirm", "send-note", "wallet-status", "header-xmr-vault-btn",
      "vault-tab-xmr", "vault-tab-zk", "settings-xmr-hidden-card", "nav-tab-send", "nav-tab-xmr",
    ];
    for (const id of ids) expect(html.split(`id="${id}"`), id).toHaveLength(2);
  });

  it("uses no innerHTML anywhere in src/v2", () => {
    const dir = resolve(root, "v2");
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
      // Matches real use (`.innerHTML`, outerHTML assignment, insertAdjacentHTML), not prose in comments.
      expect(readFileSync(resolve(dir, f), "utf8"), f).not.toMatch(/\.innerHTML\b|\.outerHTML\s*=|insertAdjacentHTML/);
    }
  });

  it("every literal $(\"id\") lookup in v2/ui.ts and main.ts exists in index.html", () => {
    const re = /\$(?:<[^>]+>)?\(\s*"([A-Za-z0-9_-]+)"\s*\)/g;
    const missing: string[] = [];
    for (const f of ["v2/ui.ts", "main.ts"]) {
      const src = readFileSync(resolve(root, f), "utf8");
      for (const m of src.matchAll(re)) {
        if (!html.includes(`id="${m[1]}"`)) missing.push(`${f}: ${m[1]}`);
      }
    }
    expect(missing).toEqual([]);
  });
});
