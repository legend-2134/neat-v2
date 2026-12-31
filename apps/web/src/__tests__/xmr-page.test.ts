import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { generateHybridPqKeypair, openHybridPqBytes } from "../v2/pq-seal";
import {
  computePqPubkeyCommitment,
  fetchAndVerifyXmrEnclaveHealth,
  solveXmrHashcashPow,
  submitSealedXmrSwapJob,
} from "../v2/xmr-rofl";

const root = resolve(__dirname, "..");
const html = readFileSync(resolve(__dirname, "../../legacy.html"), "utf8");
const prodHtml = readFileSync(resolve(__dirname, "../../index.html"), "utf8");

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

  it("uses no innerHTML anywhere in src/v2 or src/redesign and ships clean production index.html", () => {
    for (const sub of ["v2", "redesign"]) {
      const dir = resolve(root, sub);
      for (const f of readdirSync(dir).filter((n) => n.endsWith(".ts"))) {
        expect(readFileSync(resolve(dir, f), "utf8"), `${sub}/${f}`).not.toMatch(/\.innerHTML\b|\.outerHTML\s*=|insertAdjacentHTML/);
      }
    }
    expect(prodHtml).not.toContain('name="robots"');
    expect(prodHtml).not.toContain("Design preview");
    expect(prodHtml).toContain("4SwB5aiV3bQb2Pdzq7sUPW7B7nAjYwdbo56LZTXuEzyY");
    expect(prodHtml).toContain("4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k");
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

  it("verifies Sapphire PQ+Ed25519 enclave commitment, rejects MITM mismatch & forged deposit address, and seals live XMR swap job", async () => {
    const enclaveKp = generateHybridPqKeypair();
    const attestSk = new Uint8Array(32).fill(0x5a);
    const attestPk = ed25519.getPublicKey(attestSk);
    const xHex = `0x${Buffer.from(enclaveKp.publicKey.x25519PublicKey).toString("hex")}`;
    const mlHex = `0x${Buffer.from(enclaveKp.publicKey.mlKem768PublicKey).toString("hex")}`;
    const attestHex = `0x${Buffer.from(attestPk).toString("hex")}`;
    const commitment = computePqPubkeyCommitment(enclaveKp.publicKey, attestPk);
    const pendingWord = `0x${"0".repeat(63)}1${"0".repeat(64 * 6)}`;

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/xmr/health")) {
        return new Response(
          JSON.stringify({
            status: "ok",
            version: "v3.5",
            pq_kem: "ML-KEM-768+X25519+AES-256-GCM",
            pow_difficulty_bits: 8,
            neat_x25519_pubkey: xHex,
            neat_mlkem768_pubkey: mlHex,
            neat_attest_ed25519_pubkey: attestHex,
            pq_pubkey_commitment: commitment,
            sapphire_job_queue: "0x88744299A8d166Fb4D0273bEc8c4182C56241fd8",
            basicswap_ready: true,
            supported_modes: ["sol_to_xmr"],
            quantum_shield_enabled: false,
            fee_bps_total: 30,
          }),
          { status: 200 },
        );
      }
      if (url.includes("sapphire") || url.includes("1rpc")) {
        const rpcBody = JSON.parse(String(init?.body || "{}")) as { params?: [{ data?: string }] };
        const data = rpcBody.params?.[0]?.data || "";
        // pqPubkeyCommitment() selector 0xf7c3367b vs getJobStatus(bytes32)
        const result = data.startsWith("0xf7c3367b") ? commitment : pendingWord;
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }), { status: 200 });
      }
      if (url.endsWith("/v1/xmr/jobs")) {
        const body = JSON.parse(String(init?.body)) as { job_id: string; encrypted_payload_hex: string };
        const jobIdBytes = Buffer.from(body.job_id.slice(2), "hex");
        const ct = Buffer.from(body.encrypted_payload_hex.slice(2), "hex");
        const pt = openHybridPqBytes(enclaveKp.secretKey, enclaveKp.publicKey, jobIdBytes, ct, "job");
        const parsed = JSON.parse(new TextDecoder().decode(pt)) as { mode: string; preferred_bridge_coin: string };
        expect(parsed.mode).toBe("sol_to_xmr");
        expect(parsed.preferred_bridge_coin).toBe("LTC");
        const ingressAddr = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
        const msg = Buffer.concat([
          Buffer.from("neat-xmr-ingress-v3:", "utf8"),
          jobIdBytes,
          Buffer.from(ingressAddr, "utf8"),
        ]);
        const sig = ed25519.sign(msg, attestSk);
        return new Response(
          JSON.stringify({
            status: "queued",
            job_id: body.job_id,
            job_sol_ingress_addr: ingressAddr,
            ingress_attestation_sig_hex: `0x${Buffer.from(sig).toString("hex")}`,
            sapphire_persisted: true,
          }),
          { status: 201 },
        );
      }
      throw new Error(`unexpected url ${url}`);
    };

    const health = await fetchAndVerifyXmrEnclaveHealth({
      relayUrl: "https://xmr-enclave.test",
      sapphireRpcUrl: "https://sapphire.oasis.io",
      sapphireXmrJobQueue: "0x88744299A8d166Fb4D0273bEc8c4182C56241fd8",
      fetchImpl: mockFetch,
    });
    expect(health.onChainCommitmentVerified).toBe(true);

    // MITM key mismatch against Sapphire MUST reject!
    await expect(
      fetchAndVerifyXmrEnclaveHealth({
        relayUrl: "https://xmr-enclave.test",
        sapphireRpcUrl: "https://sapphire.oasis.io",
        sapphireXmrJobQueue: "0x88744299A8d166Fb4D0273bEc8c4182C56241fd8",
        fetchImpl: async (input) => {
          const url = String(input);
          if (url.includes("sapphire") || url.includes("1rpc")) {
            return new Response(
              JSON.stringify({ jsonrpc: "2.0", id: 1, result: `0x${"ab".repeat(32)}` }),
              { status: 200 },
            );
          }
          return mockFetch(input);
        },
      }),
    ).rejects.toThrow(/SECURITY ALERT/);

    // PoW + PQ sealed job submit round-trip
    const pow = await solveXmrHashcashPow(new Uint8Array(32).fill(7), new Uint8Array([1, 2, 3]), 8);
    expect(pow.length).toBeGreaterThan(0);

    const submitted = await submitSealedXmrSwapJob({
      health,
      mode: "sol_to_xmr",
      preferredBridgeCoin: "LTC",
      destXmrAddress: "4" + "1".repeat(94),
      fetchImpl: mockFetch,
    });
    expect(submitted.sapphirePersisted).toBe(true);
    expect(submitted.jobSolIngressAddr).toBe("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d");
    expect(submitted.recovery.version).toBe("neat-xmr-recovery-v3.3");

    // MITM deposit-address substitution MUST be caught by Ed25519 attestation verification!
    await expect(
      submitSealedXmrSwapJob({
        health,
        mode: "sol_to_xmr",
        preferredBridgeCoin: "LTC",
        destXmrAddress: "4" + "1".repeat(94),
        fetchImpl: async (input, init) => {
          const resp = await mockFetch(input, init);
          if (String(input).endsWith("/v1/xmr/jobs")) {
            const j = (await resp.json()) as Record<string, unknown>;
            j.job_sol_ingress_addr = "AttackerWallet111111111111111111111111111111";
            return new Response(JSON.stringify(j), { status: 201 });
          }
          return resp;
        },
      }),
    ).rejects.toThrow(/SECURITY ALERT/);
  });
});
