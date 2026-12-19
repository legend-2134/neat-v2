import { beforeAll, describe, expect, it } from "vitest";
import { base58Encode, base64ToBytes, bytesToBase64 } from "../base58";
import {
  bytesToHex, cancelSigningBytes, concat, DEFAULT_TAKER_CONFIG, KIND, msgSigningBytes, offerSigningBytes, OtcBoard, parseTx,
  preferOtc, rankFills, readSigningBytes, ROUND, runTaker, signCancel, signOffer, signPost, signRead, signTake, takeSigningBytes,
  TakerAbort, verifiedOffers, verifyOffer, xmrFor, fillFor, hexToBytes, pubkeyBytes, u64le,
  type MessageView, type OfferView, type PostMessage, type RoomView, type TakeRequest, type TakerConfig, type TakerDeps, type TakerProgress,
} from "../otc";
import * as wasm from "../wasm/xmr_wasm.js";
import fixture from "./fixtures/otc-wire.json";
import { identityFromSeed, initWasm, randomIdentity, webcryptoVerify, type TestIdentity } from "./otc-helpers";

const wasmVerify = (p: string, m: Uint8Array, s: string) => wasm.ed25519Verify(p, m, s);

beforeAll(() => initWasm());

// ---------------------------------------------------------------- byte layouts vs the Rust crate

describe("wire encodings match apps/otc-board (fixture written by `cargo test -p otc-board --test web_fixture`)", () => {
  it("rebuilds every signing payload byte-for-byte and reproduces the Rust signatures", async () => {
    const maker = await identityFromSeed(new Uint8Array(32).fill(0x11));
    const taker = await identityFromSeed(new Uint8Array(32).fill(0x22));
    expect(maker.address).toBe(fixture.maker_pubkey);
    expect(taker.address).toBe(fixture.taker_pubkey);

    const offer = fixture.offer as OfferView;
    expect(bytesToHex(offerSigningBytes(offer))).toBe(fixture.offer_signing_hex);
    expect(offerSigningBytes(offer).length).toBe(126);
    const { signature: _s, maker_sol_pubkey: _m, ...terms } = fixture.offer as OfferView;
    expect(await signOffer(maker, terms)).toEqual(fixture.offer); // Ed25519 is deterministic
    expect(await verifyOffer(offer, wasmVerify)).toBe(true);
    expect(await verifyOffer(offer, webcryptoVerify)).toBe(true);
    expect(await verifyOffer({ ...offer, rate_piconeros_per_sol: offer.rate_piconeros_per_sol + 1 }, wasmVerify)).toBe(false);

    const t = fixture.take;
    expect(bytesToHex(takeSigningBytes(t.swap_id, t.offer_id, t.taker_sol_pubkey, BigInt(t.sol_lamports), t.timestamp))).toBe(fixture.take_signing_hex);
    expect(await signTake(taker, t.swap_id, t.offer_id, BigInt(t.sol_lamports), t.timestamp)).toEqual(t);

    expect(bytesToHex(cancelSigningBytes(offer.offer_id, fixture.cancel.timestamp))).toBe(fixture.cancel_signing_hex);
    expect(await signCancel(maker, offer.offer_id, fixture.cancel.timestamp)).toEqual(fixture.cancel);

    const m = fixture.message;
    expect(bytesToHex(await msgSigningBytes(fixture.swap_id, m.sender_sol_pubkey, m.round, m.kind, m.body, m.timestamp))).toBe(fixture.message_signing_hex);
    expect(await signPost(taker, fixture.swap_id, m.round, m.kind, m.body, m.timestamp)).toEqual(m);
    expect(await wasmVerify(m.sender_sol_pubkey, hexToBytes(fixture.message_signing_hex), m.signature)).toBe(true);

    const r = fixture.read;
    expect(bytesToHex(readSigningBytes(fixture.swap_id, r.pubkey, r.timestamp))).toBe(fixture.read_signing_hex);
    expect(await signRead(taker, fixture.swap_id, r.timestamp)).toEqual(r);

    expect(xmrFor(BigInt(offer.rate_piconeros_per_sol), 1_000_000_000n)).toBe(BigInt(fixture.xmr_for_1_sol));
    expect(xmrFor(BigInt(offer.rate_piconeros_per_sol), 123_456_789n)).toBe(BigInt(fixture.xmr_for_0_123456789_sol));
  });

  it("rejects out-of-range integers and malformed keys instead of encoding them", () => {
    expect(() => u64le(-1)).toThrow();
    expect(() => u64le(2 ** 53)).toThrow(/safe integer/);
    expect(bytesToHex(u64le((1n << 64n) - 1n))).toBe("ff".repeat(8));
    expect(() => u64le(1n << 64n)).toThrow();
    expect(() => pubkeyBytes("1111")).toThrow();
    expect(() => hexToBytes("abc")).toThrow();
  });
});

describe("board client", () => {
  it("hits the documented routes with signed read headers and surfaces JSON errors", async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const fake = (async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith("/messages?since=3&wait_ms=500")) return new Response(JSON.stringify({ messages: [], next_since: 3 }));
      if (url.includes("/offers?side=XMR_TO_SOL")) return new Response(JSON.stringify({ offers: [fixture.offer] }));
      return new Response(JSON.stringify({ error: "not_found", message: "not found" }), { status: 404 });
    }) as unknown as typeof fetch;
    const b = new OtcBoard("https://otc.example/", fake);
    expect((await b.listOffers("XMR_TO_SOL"))[0].offer_id).toBe(fixture.offer.offer_id);
    await b.messages("ab".repeat(32), fixture.read, 3, 500);
    const h = calls[1].init!.headers as Record<string, string>;
    expect(calls[1].url).toBe(`https://otc.example/api/otc/swaps/${"ab".repeat(32)}/messages?since=3&wait_ms=500`);
    expect([h["x-otc-pubkey"], h["x-otc-timestamp"], h["x-otc-signature"]]).toEqual([fixture.read.pubkey, String(fixture.read.timestamp), fixture.read.signature]);
    await expect(b.getSwap("00")).rejects.toMatchObject({ status: 404, code: "not_found" });
  });
});

describe("offer selection + route decision", () => {
  const base = fixture.offer as OfferView;
  const mk = (id: string, rate: number, confs = 10, created = 1, side = "XMR_TO_SOL"): OfferView =>
    ({ ...base, offer_id: id, rate_piconeros_per_sol: rate, required_xmr_confs: confs, created_at_unix: created, side } as OfferView);
  it("picks the most SOL for the XMR sold, within size limits, skipping expired / wrong-side offers", () => {
    const xmr = 412_345_678_901n; // ~1 SOL at the fixture rate
    const offers = [mk("a".repeat(32), 412_345_678_901), mk("b".repeat(32), 400_000_000_000, 3), mk("c".repeat(32), 1, 1), mk("d".repeat(32), 300_000_000_000, 1, 1, "SOL_TO_XMR")];
    const fills = rankFills(offers, xmr, 1_800_000_000);
    expect(fills.map((f) => f.offer.offer_id[0])).toEqual(["b", "a"]); // "c" exceeds max size, "d" wrong side
    expect(fills[0].solLamports).toBe((xmr * 1_000_000_000n) / 400_000_000_000n);
    expect(fills[0].xmrPiconeros).toBe(xmrFor(400_000_000_000n, fills[0].solLamports));
    expect(fills[0].xmrPiconeros <= xmr).toBe(true);
    expect(fillFor(mk("e".repeat(32), 400_000_000_000), xmr, base.expires_at_unix)).toBeNull(); // expired
    // 1 piconero is below every minimum except the absurd rate-1 offer.
    expect(rankFills(offers, 1n, 1_800_000_000).map((f) => f.offer.offer_id[0])).toEqual(["c"]);
    expect(rankFills(offers.slice(0, 2), 1n, 1_800_000_000)).toEqual([]);
  });
  it("prefers OTC when THORChain is not LIVE or quotes less", () => {
    const f = rankFills([mk("a".repeat(32), 412_345_678_901)], 412_345_678_901n, 0)[0];
    expect(preferOtc("PENDING_LAUNCH", "p2p", null, f)).toBe(true);
    expect(preferOtc("PAUSED", "thorchain", 10n ** 12n, f)).toBe(true);
    expect(preferOtc("LIVE", "thorchain", f.solLamports - 1n, f)).toBe(true);
    expect(preferOtc("LIVE", "thorchain", f.solLamports + 1n, f)).toBe(false);
    expect(preferOtc("PENDING_LAUNCH", null, null, null)).toBe(false);
  });
  it("drops offers whose maker signature does not verify", async () => {
    const good = fixture.offer as OfferView;
    const forged = { ...good, max_sol_lamports: good.max_sol_lamports * 2 };
    expect(await verifiedOffers([forged, good], wasmVerify)).toEqual([good]);
  });
});

// ---------------------------------------------------------------- taker state machine (real wasm sessions, fake board / chain / XMR)

const SLOT0 = 10_000;

interface WorldOpts {
  /** Mutates the escrow bytes the maker funds (escrow mismatch). */
  tamperEscrow?: (data: Uint8Array) => void;
  /** Signs the partial lock_claim with this identity instead of the maker. */
  partialSigner?: TestIdentity;
  /** Slot reported once lock_claim is finalized (reveal guard). */
  slotAfterClaim?: (t1r: number) => number;
  /** A forged "maker" round-1 message (bad signature) the board injects first. */
  injectForgery?: boolean;
}

async function world(opts: WorldOpts = {}) {
  const taker = await randomIdentity();
  const maker = await randomIdentity();
  const program = (await randomIdentity()).address;
  const offer = await signOffer(maker, {
    offer_id: bytesToHex(crypto.getRandomValues(new Uint8Array(16))), side: "XMR_TO_SOL", min_sol_lamports: 100_000_000, max_sol_lamports: 5_000_000_000,
    rate_piconeros_per_sol: 400_000_000_000, required_xmr_confs: 3, t1_window_slots: 1_500, t2_window_slots: 18_000, expires_at_unix: 1_900_000_000,
  });
  const offerView: OfferView = { ...offer, created_at_unix: 1 };
  const sol = 1_000_000_000n;
  const log: string[] = [];
  const msgs: MessageView[] = [];
  const progress: TakerProgress[] = [];
  const journal: { status: string; t1c: number }[] = [];
  const accounts = new Map<string, { owner: string; lamports: number; data: Uint8Array }>();
  const statuses = new Map<string, string>();
  let room: RoomView | null = null;
  let bob: wasm.PtlcSession | null = null;
  let escrowAddr = "";
  let t1c = 0, t1r = 0, t2 = 0;
  let slot = SLOT0;
  let seq = 0;
  let finalizeTx: Uint8Array | null = null;

  const push = (m: PostMessage) => msgs.push({ ...m, seq: ++seq, swap_id: room!.swap_id, received_at_unix: 0 });
  const makerPost = async (round: number, kind: string, body: string) => push(await signPost(maker, room!.swap_id, round, kind, body, 1_800_000_000));
  const has = (who: string, kind: string) => msgs.some((m) => m.sender_sol_pubkey === who && m.kind === kind);
  const body = (who: string, kind: string) => msgs.find((m) => m.sender_sol_pubkey === who && m.kind === kind)!.body;

  /** The simulated maker reacts whenever the taker reads. */
  async function makerTick() {
    if (!room) return;
    if (!bob) bob = new wasm.PtlcSession("bob", room.swap_id, taker.address, maker.address);
    if (has(taker.address, KIND.announce) && !has(maker.address, KIND.announce)) {
      if (opts.injectForgery) push({ ...(await signPost(taker, room.swap_id, ROUND.announce, KIND.announce, bob.announce(), 1)), sender_sol_pubkey: maker.address });
      await makerPost(ROUND.announce, KIND.announce, bob.announce());
    }
    if (has(taker.address, KIND.handshake) && !has(maker.address, KIND.handshake)) {
      await makerPost(ROUND.handshake, KIND.handshake, bob.handshakeMessage(body(taker.address, KIND.announce)));
      const v = JSON.parse(bob.verify(body(taker.address, KIND.announce), body(taker.address, KIND.handshake), "mainnet"));
      // Fund the escrow on the fake chain with the agreed points.
      escrowAddr = JSON.parse(wasm.escrowPda(program, room.swap_id, maker.address)).address;
      t1c = slot + 3 * 300 + 1_200; t1r = t1c + 1_500; t2 = t1r + 18_000;
      const d = new Uint8Array(232);
      d[0] = 1; d[1] = 0; d[2] = 255;
      d.set(hexToBytes(room.swap_id), 8); d.set(pubkeyBytes(taker.address), 40); d.set(pubkeyBytes(maker.address), 72);
      d.set(hexToBytes(v.s_a_point), 104); d.set(hexToBytes(v.s_b_point), 136);
      d.set(u64le(sol), 200); d.set(u64le(t1c), 208); d.set(u64le(t1r), 216); d.set(u64le(t2), 224);
      opts.tamperEscrow?.(d);
      accounts.set(escrowAddr, { owner: program, lamports: Number(sol) + 2_500_000, data: d });
      await makerPost(ROUND.coordination, KIND.escrowInit, JSON.stringify({
        escrow_pda: escrowAddr, init_tx_sig: base58Encode(new Uint8Array(64).fill(7)), amount_lamports: Number(sol),
        t1_cancel_start: t1c, t1_claim_reveal_end: t1r, t2_slash_start: t2,
      }));
    }
    if (has(taker.address, KIND.xmrLock) && !has(maker.address, KIND.lockClaimPartial)) {
      // Bob-only lock_claim, laid out by hand: header (2,1,1), keys [alice, bob, escrow, program], ix accounts [0,2,1], data [1].
      const msg = concat(Uint8Array.of(2, 1, 1, 4), pubkeyBytes(taker.address), pubkeyBytes(maker.address), pubkeyBytes(escrowAddr), pubkeyBytes(program),
        crypto.getRandomValues(new Uint8Array(32)), Uint8Array.of(1, 3, 3, 0, 2, 1, 1, 1));
      const sig = await (opts.partialSigner ?? maker).sign(msg);
      const tx = concat(Uint8Array.of(2), new Uint8Array(64), sig, msg);
      await makerPost(ROUND.coordination, KIND.lockClaimPartial, JSON.stringify({ tx_base64: bytesToBase64(tx) }));
    }
  }

  const deps: TakerDeps = {
    board: {
      health: async () => ({ ok: true, program_id: program, schema_version: 1, now_unix: 1_800_000_000 }),
      listOffers: async () => [offerView],
      getOffer: async () => offerView,
      getSwap: async () => room!,
      take: async (t: TakeRequest) => {
        log.push("take");
        expect(await webcryptoVerify(t.taker_sol_pubkey, takeSigningBytes(t.swap_id, t.offer_id, t.taker_sol_pubkey, BigInt(t.sol_lamports), t.timestamp), t.signature)).toBe(true);
        room = {
          swap_id: t.swap_id, offer_id: t.offer_id, side: "XMR_TO_SOL", maker_sol_pubkey: maker.address, taker_sol_pubkey: taker.address,
          alice_sol_pubkey: taker.address, bob_sol_pubkey: maker.address, sol_lamports: t.sol_lamports,
          xmr_piconeros: Number(xmrFor(BigInt(offer.rate_piconeros_per_sol), BigInt(t.sol_lamports))), required_xmr_confs: offer.required_xmr_confs,
          t1_window_slots: offer.t1_window_slots, t2_window_slots: offer.t2_window_slots, created_at_unix: 0, expires_at_unix: 0,
          status: "handshake", escrow_pda: null, t2_slash_start: null,
        };
        return room;
      },
      postMessage: async (swapId: string, m: PostMessage) => {
        log.push(`post:${m.kind}`);
        expect(swapId).toBe(room!.swap_id);
        expect(await webcryptoVerify(m.sender_sol_pubkey, await msgSigningBytes(swapId, m.sender_sol_pubkey, m.round, m.kind, m.body, m.timestamp), m.signature)).toBe(true);
        push(m);
        return msgs[msgs.length - 1];
      },
      messages: async (swapId, auth, since = 0) => {
        expect(await webcryptoVerify(auth.pubkey, readSigningBytes(swapId, auth.pubkey, auth.timestamp), auth.signature)).toBe(true);
        await makerTick();
        const out = msgs.filter((m) => m.seq > since);
        return { messages: out, next_since: out.length ? out[out.length - 1].seq : since };
      },
    },
    signer: taker,
    verify: wasmVerify,
    wasm: {
      newSession: (role, id, a, b) => new wasm.PtlcSession(role, id, a, b),
      escrowPda: (p, id, b) => JSON.parse(wasm.escrowPda(p, id, b)).address,
      decodeEscrow: (d) => wasm.decodeEscrow(d),
      verifyLockClaimPartial: (...a) => wasm.verifyLockClaimPartial(...a),
      verifyLockClaimSigned: (...a) => wasm.verifyLockClaimSigned(...a),
    },
    solana: {
      getAccountInfo: async (a) => { const x = accounts.get(a); return x ? { owner: x.owner, lamports: x.lamports, dataBase64: bytesToBase64(x.data) } : null; },
      getSlot: async () => slot,
      latestBlockhash: async () => base58Encode(crypto.getRandomValues(new Uint8Array(32))),
      sendTransaction: async (b64) => {
        const tx = parseTx(base64ToBytes(b64));
        const sig = base58Encode(tx.signatures[0]);
        const acct = accounts.get(escrowAddr)!;
        if (tx.signatures.length === 2) {
          log.push("send:lock_claim");
          acct.data[1] = 1; // ClaimLocked
          if (opts.slotAfterClaim) slot = opts.slotAfterClaim(t1r);
        } else {
          log.push("send:finalize_claim");
          finalizeTx = base64ToBytes(b64);
          acct.data[1] = 3; // Claimed
          acct.data.set(tx.message.slice(tx.message.length - 32), 168);
        }
        statuses.set(sig, "processed");
        return sig;
      },
      signatureStatus: async (sig) => {
        // processed -> confirmed -> finalized across polls
        const s = statuses.get(sig);
        const next = s === "processed" ? "confirmed" : "finalized";
        statuses.set(sig, next);
        return { confirmationStatus: next, err: null };
      },
    },
    signTransaction: async (raw) => {
      log.push("wallet:signTransaction");
      const tx = parseTx(raw);
      const out = raw.slice();
      out.set(await taker.sign(tx.message), 1); // fee payer = slot 0
      return out;
    },
    lockXmr: async (intent) => {
      log.push(`lockXmr:${intent.amount}`);
      expect(intent.destination).toMatch(/^4/);
      return { tx_hash: "ab".repeat(32), fee: "30000000" };
    },
    journal: (entry) => { const j = JSON.parse(entry); log.push(`journal:${j.status}`); journal.push({ status: j.status, t1c: j.t1_cancel_start }); expect(j.s_local).toMatch(/^[0-9a-f]{64}$/); },
    progress: (p) => progress.push(p),
    nowUnix: () => 1_800_000_000,
    sleep: async () => {},
    randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
  };
  const cfg: TakerConfig = { ...DEFAULT_TAKER_CONFIG, programId: program, network: "mainnet", waitMs: 0, pollMs: 0, maxPolls: 20, maxStatusPolls: 10 };
  return { deps, cfg, offerView, sol, log, msgs, journal, progress, taker, maker, get finalizeTx() { return finalizeTx; }, get escrow() { return accounts.get(escrowAddr); } };
}

const idx = (log: string[], e: string) => { const i = log.indexOf(e); expect(i, e).toBeGreaterThanOrEqual(0); return i; };

describe("taker state machine", () => {
  it("happy path: take -> R1/R2 -> verified escrow -> XMR lock -> co-signed lock_claim (finalized) -> finalize_claim -> notice", async () => {
    const w = await world({ injectForgery: true });
    const res = await runTaker(w.deps, w.cfg, { offer: w.offerView, solLamports: w.sol });
    expect(res.finalizeSig).toBeTruthy();
    const L = w.log;
    // Journal is written before the room exists and before every broadcast.
    expect(idx(L, "journal:Prepared")).toBeLessThan(idx(L, "take"));
    const lock = idx(L, `lockXmr:${xmrFor(400_000_000_000n, w.sol)}`);
    expect(L.lastIndexOf("journal:Prepared", lock)).toBeGreaterThan(idx(L, "post:handshake"));
    expect(w.journal.find((j) => j.status === "Prepared" && j.t1c > 0)).toBeTruthy(); // real timelocks before the lock
    expect(L[lock + 1]).toBe("journal:Broadcast");
    expect(L[idx(L, "send:lock_claim") - 1]).toBe("journal:Broadcast");
    expect(L[idx(L, "send:finalize_claim") - 2]).toBe("journal:Broadcast"); // journal, wallet sign, send
    expect(idx(L, "send:lock_claim")).toBeLessThan(idx(L, "send:finalize_claim"));
    expect(idx(L, "journal:Settled")).toBeLessThan(idx(L, "post:finalize_notice"));
    expect(L.filter((e) => e.startsWith("post:"))).toEqual(["post:announce", "post:handshake", "post:xmr_lock", "post:finalize_notice"]);
    // The board saw a body shaped like XmrLockBody, with the exact amount.
    const lockBody = JSON.parse(w.msgs.find((m) => m.kind === KIND.xmrLock)!.body);
    expect(lockBody).toEqual({ tx_hash: "ab".repeat(32), amount_piconero: Number(xmrFor(400_000_000_000n, w.sol)) });
    // finalize_claim: Alice-signed, data [2] || s_a, and the fake chain recorded the revealed secret.
    const f = parseTx(w.finalizeTx!);
    expect(f.signatures).toHaveLength(1);
    expect(await webcryptoVerify(w.taker.address, f.message, base58Encode(f.signatures[0]))).toBe(true);
    expect(f.message[f.message.length - 33]).toBe(2);
    expect(w.escrow!.data[1]).toBe(3);
    expect(w.progress.at(-1)!.step).toBe("done");
    expect(w.progress.every((p) => !JSON.stringify(p).includes("s_local"))).toBe(true);
  });

  it("aborts on an escrow mismatch before any XMR moves and closes the journal entry", async () => {
    const w = await world({ tamperEscrow: (d) => { d[104] ^= 1; } }); // wrong S_a point on chain
    const err = await runTaker(w.deps, w.cfg, { offer: w.offerView, solLamports: w.sol }).catch((e) => e);
    expect(err).toBeInstanceOf(TakerAbort);
    expect(err).toMatchObject({ step: "escrow", reason: "escrow_mismatch", xmrAtRisk: false });
    expect(err.message).toMatch(/s_a_point/);
    expect(w.log.some((e) => e.startsWith("lockXmr"))).toBe(false);
    expect(w.journal.at(-1)!.status).toBe("Failed");
  });

  it("aborts when the escrow amount is short", async () => {
    const w = await world({ tamperEscrow: (d) => d.set(u64le(999_999_999), 200) });
    await expect(runTaker(w.deps, w.cfg, { offer: w.offerView, solLamports: w.sol })).rejects.toMatchObject({ reason: "escrow_mismatch" });
    expect(w.log.some((e) => e.startsWith("lockXmr"))).toBe(false);
  });

  it("refuses to reveal s_a inside the reveal guard (slot >= t1_claim_reveal_end - 300)", async () => {
    const w = await world({ slotAfterClaim: (t1r) => t1r - 300 });
    const err = await runTaker(w.deps, w.cfg, { offer: w.offerView, solLamports: w.sol }).catch((e) => e);
    expect(err).toMatchObject({ step: "finalize", reason: "reveal_guard", xmrAtRisk: true });
    expect(w.log).toContain("send:lock_claim");
    expect(w.log).not.toContain("send:finalize_claim");
    // One slot earlier is still allowed.
    const ok = await world({ slotAfterClaim: (t1r) => t1r - 301 });
    await runTaker(ok.deps, ok.cfg, { offer: ok.offerView, solLamports: ok.sol });
    expect(ok.log).toContain("send:finalize_claim");
  });

  it("rejects a lock_claim partial not signed by the maker and never submits it", async () => {
    const w = await world({ partialSigner: await randomIdentity() });
    const err = await runTaker(w.deps, w.cfg, { offer: w.offerView, solLamports: w.sol }).catch((e) => e);
    expect(err).toMatchObject({ step: "cosign", reason: "bad_partial", xmrAtRisk: true });
    expect(err.message).toMatch(/Bob's signature/);
    expect(w.log.some((e) => e.startsWith("send:"))).toBe(false);
    expect(w.log).not.toContain("wallet:signTransaction");
  });

  it("refuses a forged offer and a room whose terms differ from the signed offer", async () => {
    const w = await world();
    await expect(runTaker(w.deps, w.cfg, { offer: { ...w.offerView, rate_piconeros_per_sol: 1 }, solLamports: w.sol })).rejects.toMatchObject({ reason: "offer_signature" });
    const v = await world();
    const take = v.deps.board.take;
    v.deps.board.take = async (t) => ({ ...(await take(t)), xmr_piconeros: 1 });
    await expect(runTaker(v.deps, v.cfg, { offer: v.offerView, solLamports: v.sol })).rejects.toMatchObject({ reason: "room_mismatch" });
    expect(v.journal.at(-1)!.status).toBe("Failed");
  });
});
