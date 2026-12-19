/// <reference types="node" />
// Real smoke test (gated: OTC_SMOKE=1): builds and starts the real `otc-board` binary on
// 127.0.0.1 with a temp SQLite DB and a tiny local mock Solana JSON-RPC, then drives it
// through otc.ts exactly like the web app does: signed offer -> list -> take -> R1 and R2
// from both parties (real wasm sessions; the board runs its own PoK verification) ->
// signed reads by both parties. Nothing touches a real network.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  BoardError, bytesToHex, KIND, msgSigningBytes, OtcBoard, rankFills, ROUND, signOffer, signPost, signRead, signTake, verifiedOffers,
  type MessageView, type OfferView,
} from "../otc";
import * as wasm from "../wasm/xmr_wasm.js";
import { initWasm, randomIdentity, webcryptoVerify, type TestIdentity } from "./otc-helpers";

const SMOKE = process.env.OTC_SMOKE === "1";
const repo = fileURLToPath(new URL("../../../../", import.meta.url));

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const s = createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = (s.address() as AddressInfo).port;
      s.close(() => resolve(p));
    });
  });
}

describe.skipIf(!SMOKE)("OTC smoke: real otc-board binary + mock Solana RPC", () => {
  let rpc: Server;
  let board: ChildProcess;
  let dir: string;
  let base: string;
  const rpcCalls: string[] = [];
  let boardLog = "";

  beforeAll(async () => {
    initWasm();
    const build = spawnSync("cargo", ["build", "-p", "otc-board", "--bin", "otc-board"], { cwd: repo, encoding: "utf8" });
    if (build.status !== 0) throw new Error(`cargo build failed:\n${build.stderr}`);

    // Mock Solana JSON-RPC: every balance is 100 SOL, slot 1000. Read-only; nothing is ever sent.
    rpc = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const j = JSON.parse(body);
        rpcCalls.push(j.method);
        const result = j.method === "getBalance" ? { context: { slot: 1000 }, value: 100_000_000_000 } : j.method === "getSlot" ? 1000 : null;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(result === null ? { jsonrpc: "2.0", id: j.id, error: { code: -32601, message: "method not mocked" } } : { jsonrpc: "2.0", id: j.id, result }));
      });
    });
    await new Promise<void>((r) => rpc.listen(0, "127.0.0.1", () => r()));
    const rpcUrl = `http://127.0.0.1:${(rpc.address() as AddressInfo).port}`;

    dir = mkdtempSync(join(tmpdir(), "otc-smoke-"));
    const port = await freePort();
    base = `http://127.0.0.1:${port}`;
    const programId = (await randomIdentity()).address;
    board = spawn(join(repo, "target/debug/otc-board"), ["--bind", `127.0.0.1:${port}`, "--db", join(dir, "board.sqlite3"), "--solana-rpc", rpcUrl, "--program-id", programId], { stdio: ["ignore", "pipe", "pipe"] });
    board.stderr!.on("data", (d) => (boardLog += d));
    board.stdout!.on("data", (d) => (boardLog += d));
    for (let i = 0; i < 100; i++) {
      try {
        const h = await new OtcBoard(base).health();
        if (h.ok) return;
      } catch { /* not up yet */ }
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`otc-board did not start:\n${boardLog}`);
  }, 600_000);

  afterAll(async () => {
    board?.kill("SIGINT");
    await new Promise((r) => rpc?.close(() => r(undefined)));
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it("posts a signed offer, lists it, takes it, relays R1/R2 from both parties with signed reads", async () => {
    const client = new OtcBoard(base);
    const health = await client.health();
    const now = () => health.now_unix + Math.floor(performance.now() / 1000) - startedAt;
    const startedAt = Math.floor(performance.now() / 1000);
    const maker: TestIdentity = await randomIdentity();
    const taker: TestIdentity = await randomIdentity();

    // 1. maker signs an offer with node WebCrypto Ed25519 and POSTs it
    const offer = await signOffer(maker, {
      offer_id: bytesToHex(crypto.getRandomValues(new Uint8Array(16))), side: "XMR_TO_SOL",
      min_sol_lamports: 100_000_000, max_sol_lamports: 2_000_000_000, rate_piconeros_per_sol: 400_000_000_000,
      required_xmr_confs: 3, t1_window_slots: 1_500, t2_window_slots: 18_000, expires_at_unix: now() + 600,
    });
    const posted = await client.postOffer(offer);
    expect(posted.offer_id).toBe(offer.offer_id);
    // A tampered copy is refused by the real board (401 bad_signature).
    await expect(client.postOffer({ ...offer, offer_id: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) }))
      .rejects.toMatchObject({ status: 401, code: "bad_signature" });

    // 2. GET it back through otc.ts, verify the maker signature client-side, pick the best fill
    const listed = await client.listOffers("XMR_TO_SOL");
    const mine = listed.filter((o) => o.offer_id === offer.offer_id);
    expect(mine).toHaveLength(1);
    const verified = await verifiedOffers(listed, webcryptoVerify);
    const fills = rankFills(verified, 400_000_000_000n, now());
    expect(fills[0].offer.offer_id).toBe(offer.offer_id);
    expect(fills[0].solLamports).toBe(1_000_000_000n);
    expect((await client.getOffer(offer.offer_id)).signature).toBe(offer.signature);

    // 3. taker opens a room
    const swapId = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
    const room = await client.take(await signTake(taker, swapId, offer.offer_id, fills[0].solLamports, now()));
    expect(room).toMatchObject({ swap_id: swapId, alice_sol_pubkey: taker.address, bob_sol_pubkey: maker.address, sol_lamports: 1_000_000_000, xmr_piconeros: 400_000_000_000, status: "handshake" });
    expect((await client.listSwaps(taker.address)).map((r) => r.swap_id)).toContain(swapId);

    // 4. R1 from both sides (real wasm sessions: the board checks prime-order points)
    const alice = new wasm.PtlcSession("alice", swapId, taker.address, maker.address);
    const bob = new wasm.PtlcSession("bob", swapId, taker.address, maker.address);
    const aR1 = alice.announce(), bR1 = bob.announce();
    await client.postMessage(swapId, await signPost(taker, swapId, ROUND.announce, KIND.announce, aR1, now()));
    await client.postMessage(swapId, await signPost(maker, swapId, ROUND.announce, KIND.announce, bR1, now()));

    // 5. read back with signed reads from both parties; verify every relayed signature locally
    const readAs = async (who: TestIdentity, since = 0): Promise<MessageView[]> =>
      (await client.messages(swapId, await signRead(who, swapId, now()), since, 0)).messages;
    for (const who of [taker, maker]) {
      const got = await readAs(who);
      expect(got.map((m) => [m.sender_sol_pubkey, m.kind])).toEqual([[taker.address, "announce"], [maker.address, "announce"]]);
      for (const m of got) {
        expect(await webcryptoVerify(m.sender_sol_pubkey, await msgSigningBytes(swapId, m.sender_sol_pubkey, m.round, m.kind, m.body, m.timestamp), m.signature)).toBe(true);
      }
      expect(got[0].body).toBe(aR1);
      expect(got[1].body).toBe(bR1);
    }

    // 6. R2 both ways: the board runs verify_counterparty on each PoK before relaying
    await client.postMessage(swapId, await signPost(taker, swapId, ROUND.handshake, KIND.handshake, alice.handshakeMessage(bR1), now()));
    await client.postMessage(swapId, await signPost(maker, swapId, ROUND.handshake, KIND.handshake, bob.handshakeMessage(aR1), now()));
    const r2 = await readAs(taker, 2);
    expect(r2.map((m) => m.kind)).toEqual(["handshake", "handshake"]);
    const shared = JSON.parse(alice.verify(bR1, r2[1].body, "mainnet"));
    expect(JSON.parse(bob.verify(aR1, r2[0].body, "mainnet"))).toEqual(shared);
    expect(shared.address).toMatch(/^4/);

    // 7. the board's access control and replay rules hold for the web encodings
    const outsider = await randomIdentity();
    await expect(client.messages(swapId, await signRead(outsider, swapId, now()))).rejects.toMatchObject({ status: 403 });
    const badRead = { ...(await signRead(taker, swapId, now())), timestamp: now() + 1 };
    await expect(client.messages(swapId, badRead)).rejects.toMatchObject({ status: 401, code: "bad_signature" });
    await expect(client.postMessage(swapId, await signPost(taker, swapId, ROUND.announce, KIND.announce, aR1, now()))).rejects.toBeInstanceOf(BoardError);
    await expect(client.take(await signTake(taker, swapId, offer.offer_id, 1_000_000_000n, now()))).rejects.toMatchObject({ status: 409 });

    expect(rpcCalls).toContain("getBalance");
    expect(rpcCalls.every((m) => m === "getBalance" || m === "getSlot")).toBe(true);
    const _typed: OfferView = posted;
    void _typed;
  }, 60_000);
});
