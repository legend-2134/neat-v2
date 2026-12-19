// Crash recovery: run the real taker (real wasm sessions + a REAL vault/journal) against a fake
// board / chain / XMR, "reload the browser" at a chosen point (all in-memory state discarded),
// rebuild a fresh Vault from the sealed vault blob + sealed journal blob, and let the resume
// driver finish the swap: co-sign + finalize, finalize only, refund sweep + close, slash + close.
import { beforeAll, describe, expect, it } from "vitest";
import { base58Encode, base64ToBytes, bytesToBase64 } from "../base58";
import {
  bytesToHex, concat, DEFAULT_TAKER_CONFIG, hexToBytes, KIND, msgSigningBytes, parseTx, pubkeyBytes, readSigningBytes, ROUND, runTaker,
  signOffer, signPost, TakerAbort, u64le, xmrFor,
  type EscrowJson, type MessageView, type OfferView, type PostMessage, type RoomView, type TakeRequest, type TakerConfig, type TakerDeps,
} from "../otc";
import { driveResume, executeResume, inspectSwap, planResume, resumableSwaps, type PendingPtlc, type ResumeDeps } from "../resume";
import * as wasm from "../wasm/xmr_wasm.js";
import { refundSweep, type MoneroIo, type SignerPort, type SweepArgs } from "../xmr-send";
import { initWasm, randomIdentity, webcryptoVerify } from "./otc-helpers";

beforeAll(() => initWasm());

const PIN = "731905";
const SLOT0 = 10_000;
const LOCK_TX = "ab".repeat(32);
const LOCK_OUTPUT = { tx_pubkey: "11".repeat(32), index_in_tx: "1", one_time_key: "22".repeat(32), amount_xor: "33".repeat(8), commitment: "44".repeat(32), view_tag: 7 };
const wasmVerify = (p: string, m: Uint8Array, s: string) => wasm.ed25519Verify(p, m, s);

type CrashPoint = "before_lock" | "after_lock" | "claim_locked";

interface Opts { crash: CrashPoint; makerCosigns?: boolean }

/** Data tag of a single-signer xmr-ptlc instruction (finalize [2]||s_a, slash [6], close [7]). */
function opTag(message: Uint8Array): number {
  const n = message.length;
  if (message[n - 34] === 33) return message[n - 33];
  if (message[n - 2] === 1) return message[n - 1];
  throw new Error("unrecognised instruction");
}

async function world(opts: Opts) {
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
  const accounts = new Map<string, { owner: string; lamports: number; data: Uint8Array }>();
  const statuses = new Map<string, string>();
  const chain = { slot: SLOT0, t1c: 0, t1r: 0, t2: 0, escrow: "", crashed: false };
  let room: RoomView | null = null;
  let bob: wasm.PtlcSession | null = null;
  let seq = 0;
  let finalizeTx: Uint8Array | null = null;

  // ---- the persistent browser storage: sealed vault + sealed journal (nothing else survives a reload)
  const vault0 = wasm.Vault.create(PIN, new Uint8Array());
  const storage = { sealed: vault0.sealedHex(), journal: "" };

  const push = (m: PostMessage) => msgs.push({ ...m, seq: ++seq, swap_id: room!.swap_id, received_at_unix: 0 });
  const makerPost = async (round: number, kind: string, body: string) => push(await signPost(maker, room!.swap_id, round, kind, body, 1_800_000_000));
  const has = (who: string, kind: string) => msgs.some((m) => m.sender_sol_pubkey === who && m.kind === kind);
  const body = (who: string, kind: string) => msgs.find((m) => m.sender_sol_pubkey === who && m.kind === kind)!.body;
  const crash = (point: CrashPoint) => {
    if (!chain.crashed && opts.crash === point) { chain.crashed = true; log.push(`CRASH:${point}`); throw new Error("simulated browser reload"); }
  };

  async function makerTick() {
    if (!room) return;
    if (!bob) bob = new wasm.PtlcSession("bob", room.swap_id, taker.address, maker.address);
    if (has(taker.address, KIND.announce) && !has(maker.address, KIND.announce)) await makerPost(ROUND.announce, KIND.announce, bob.announce());
    if (has(taker.address, KIND.handshake) && !has(maker.address, KIND.handshake)) {
      await makerPost(ROUND.handshake, KIND.handshake, bob.handshakeMessage(body(taker.address, KIND.announce)));
      const v = JSON.parse(bob.verify(body(taker.address, KIND.announce), body(taker.address, KIND.handshake), "mainnet"));
      chain.escrow = JSON.parse(wasm.escrowPda(program, room.swap_id, maker.address)).address;
      chain.t1c = chain.slot + 3 * 300 + 1_200; chain.t1r = chain.t1c + 1_500; chain.t2 = chain.t1r + 18_000;
      const d = new Uint8Array(232);
      d[0] = 1; d[1] = 0; d[2] = 255;
      d.set(hexToBytes(room.swap_id), 8); d.set(pubkeyBytes(taker.address), 40); d.set(pubkeyBytes(maker.address), 72);
      d.set(hexToBytes(v.s_a_point), 104); d.set(hexToBytes(v.s_b_point), 136);
      d.set(u64le(sol), 200); d.set(u64le(chain.t1c), 208); d.set(u64le(chain.t1r), 216); d.set(u64le(chain.t2), 224);
      accounts.set(chain.escrow, { owner: program, lamports: Number(sol) + 2_500_000, data: d });
      await makerPost(ROUND.coordination, KIND.escrowInit, JSON.stringify({
        escrow_pda: chain.escrow, init_tx_sig: base58Encode(new Uint8Array(64).fill(7)), amount_lamports: Number(sol),
        t1_cancel_start: chain.t1c, t1_claim_reveal_end: chain.t1r, t2_slash_start: chain.t2,
      }));
    }
    if (opts.makerCosigns !== false && has(taker.address, KIND.xmrLock) && !has(maker.address, KIND.lockClaimPartial)) {
      const msg = concat(Uint8Array.of(2, 1, 1, 4), pubkeyBytes(taker.address), pubkeyBytes(maker.address), pubkeyBytes(chain.escrow), pubkeyBytes(program),
        crypto.getRandomValues(new Uint8Array(32)), Uint8Array.of(1, 3, 3, 0, 2, 1, 1, 1));
      const tx = concat(Uint8Array.of(2), new Uint8Array(64), await maker.sign(msg), msg);
      await makerPost(ROUND.coordination, KIND.lockClaimPartial, JSON.stringify({ tx_base64: bytesToBase64(tx) }));
    }
  }

  /** Bob's spend share (he reveals it in execute_refund), from his own wasm journal entry. */
  const bobSecret = () => JSON.parse(bob!.journalEntry("x", taker.address, 0n, 0n, 0n)).s_local as string;

  const board: TakerDeps["board"] = {
    health: async () => ({ ok: true, program_id: program, schema_version: 1, now_unix: 1_800_000_000 }),
    listOffers: async () => [offerView],
    getOffer: async () => offerView,
    getSwap: async () => room!,
    take: async (t: TakeRequest) => {
      log.push("take");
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
      expect(await webcryptoVerify(m.sender_sol_pubkey, await msgSigningBytes(swapId, m.sender_sol_pubkey, m.round, m.kind, m.body, m.timestamp), m.signature)).toBe(true);
      push(m);
      return msgs[msgs.length - 1];
    },
    messages: async (swapId, auth, since = 0) => {
      expect(await webcryptoVerify(auth.pubkey, readSigningBytes(swapId, auth.pubkey, auth.timestamp), auth.signature)).toBe(true);
      if (has(taker.address, KIND.xmrLock)) crash("after_lock");
      await makerTick();
      const out = msgs.filter((m) => m.seq > since);
      return { messages: out, next_since: out.length ? out[out.length - 1].seq : since };
    },
  };

  const solana: TakerDeps["solana"] = {
    getAccountInfo: async (a) => { const x = accounts.get(a); return x ? { owner: x.owner, lamports: x.lamports, dataBase64: bytesToBase64(x.data) } : null; },
    getSlot: async () => chain.slot,
    latestBlockhash: async () => { if (accounts.get(chain.escrow)?.data[1] === 1) crash("claim_locked"); return base58Encode(crypto.getRandomValues(new Uint8Array(32))); },
    sendTransaction: async (b64) => {
      const tx = parseTx(base64ToBytes(b64));
      const sig = base58Encode(tx.signatures[0]);
      const acct = accounts.get(chain.escrow)!;
      if (tx.signatures.length === 2) {
        log.push("send:lock_claim");
        acct.data[1] = 1;
      } else {
        const tag = opTag(tx.message);
        if (tag === 2) {
          if (acct.data[1] !== 1 || chain.slot >= chain.t1r) throw new Error("finalize_claim: BadState/TooLate");
          log.push("send:finalize_claim");
          finalizeTx = base64ToBytes(b64);
          acct.data[1] = 3;
          acct.data.set(tx.message.slice(tx.message.length - 32), 168);
        } else if (tag === 6) {
          if (chain.slot < chain.t2 || acct.data[1] >= 3) throw new Error("slash_grief: TooEarly/BadState");
          log.push("send:slash_grief");
          acct.data[1] = 5;
          acct.lamports -= Number(sol);
        } else if (tag === 7) {
          if (acct.data[1] !== 4 && acct.data[1] !== 5) throw new Error("close_escrow: BadState");
          log.push("send:close_escrow");
          accounts.delete(chain.escrow);
        } else throw new Error(`unexpected tag ${tag}`);
      }
      statuses.set(sig, "processed");
      return sig;
    },
    signatureStatus: async (sig) => {
      const next = statuses.get(sig) === "processed" ? "confirmed" : "finalized";
      statuses.set(sig, next);
      return { confirmationStatus: next, err: null };
    },
  };

  const signTransaction = async (raw: Uint8Array) => {
    log.push("wallet:signTransaction");
    const out = raw.slice();
    out.set(await taker.sign(parseTx(raw).message), 1);
    return out;
  };

  const takerDeps: TakerDeps = {
    board, signer: taker, verify: wasmVerify, solana, signTransaction,
    wasm: {
      newSession: (role, id, a, b) => new wasm.PtlcSession(role, id, a, b),
      escrowPda: (p, id, b) => JSON.parse(wasm.escrowPda(p, id, b)).address,
      decodeEscrow: (d) => wasm.decodeEscrow(d),
      verifyLockClaimPartial: (...a) => wasm.verifyLockClaimPartial(...a),
      verifyLockClaimSigned: (...a) => wasm.verifyLockClaimSigned(...a),
    },
    lockXmr: async (intent, onSigned) => {
      crash("before_lock");
      log.push(`lockXmr:${intent.amount}`);
      onSigned?.({ tx_hash: LOCK_TX, payment_output: LOCK_OUTPUT }); // journaled before the broadcast
      log.push("xmr:broadcast");
      return { tx_hash: LOCK_TX, fee: "30000000" };
    },
    journal: (entry) => { log.push(`journal:${JSON.parse(entry).status}:${JSON.parse(entry).step}`); storage.journal = vault0.journalRecord(entry); },
    progress: () => {},
    nowUnix: () => 1_800_000_000,
    sleep: async () => {},
    randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)),
  };
  const cfg: TakerConfig = { ...DEFAULT_TAKER_CONFIG, programId: program, network: "mainnet", waitMs: 0, pollMs: 0, maxPolls: 20, maxStatusPolls: 10 };

  /** Runs the taker until the simulated reload, then throws away every in-memory object. */
  async function runUntilCrash() {
    const err = await runTaker(takerDeps, cfg, { offer: offerView, solLamports: sol }).catch((e) => e);
    expect(err).toBeInstanceOf(TakerAbort);
    expect(err.xmrAtRisk).toBe(true);
    expect(log).toContain(`CRASH:${opts.crash}`);
    vault0.free();
  }

  // ---- after the reload: monerod + signer fakes for the refund sweep
  const io = { calls: [] as string[], bodies: [] as string[] };
  let sweepBroadcastHook: ((path: string, body: string) => string | undefined) | null = null;
  let sweepAttempt = 0;
  const moneroIo: MoneroIo = {
    lws: async () => { throw new Error("no LWS needed for a sweep"); },
    node: async (path, b) => {
      io.calls.push(path); io.bodies.push(b);
      if (sweepBroadcastHook) {
        const overridden = sweepBroadcastHook(path, b);
        if (overridden !== undefined) return overridden;
      }
      if (path === "/get_transactions") return JSON.stringify({ status: "OK", untrusted: false, txs: [{ tx_hash: LOCK_TX, block_height: 3_000_123, in_pool: false, output_indices: [91_000_000, 91_000_001] }] });
      if (path === "/send_raw_transaction") { log.push("xmr:sweep_broadcast"); return JSON.stringify({ status: "OK" }); }
      return JSON.stringify({ result: { status: "OK" } });
    },
  };
  const signerCalls = { plans: [] as string[], sweeps: [] as SweepArgs[] };
  const signer: SignerPort = {
    requests: async () => ({ distribution: '{"method":"get_output_distribution"}', fee: '{"method":"get_fee_estimate"}' }),
    plan: async (_id, req) => { signerCalls.plans.push(req); return { get_outs_body: '{"outputs":[]}', count: 75 }; },
    sign: async () => { throw new Error("not a lock"); },
    sweep: async (_id, a) => {
      signerCalls.sweeps.push(a); log.push("signer:sweep");
      const hash = (++sweepAttempt === 1 ? "cd" : "dc").repeat(32);
      return JSON.stringify({ tx_hex: "00", tx_hash: hash, key_images: ["ef".repeat(32)], fee: "30000000", weight: 1500, change: "399970000000" });
    },
  };

  /** A fresh page: unlock a new Vault from the sealed blobs and wire the resume driver to it. */
  function reload() {
    const v = wasm.Vault.unlock(storage.sealed, PIN, new Uint8Array());
    v.journalLoad(storage.journal);
    const patches: Record<string, unknown>[] = [];
    const deps: ResumeDeps = {
      board, signer: taker, verify: wasmVerify, solana, signTransaction, progress: () => {}, nowUnix: () => 1_800_000_000, sleep: async () => {},
      wasm: {
        decodeEscrow: (d) => wasm.decodeEscrow(d),
        verifyLockClaimPartial: (...a) => wasm.verifyLockClaimPartial(...a),
        verifyLockClaimSigned: (...a) => wasm.verifyLockClaimSigned(...a),
        finalizeClaimTx: (id, p, a, e, bh) => wasm.PtlcSession.fromJournal(v, id).finalizeClaimTx(p, a, e, bh),
        slashGriefTx: (p, a, e, bh) => wasm.slashGriefTx(p, a, e, bh),
        closeEscrowTx: (p, c, e, bh) => wasm.closeEscrowTx(p, c, e, bh),
      },
      pending: () => JSON.parse(v.journalPending()),
      journalUpdate: (id, patch) => { patches.push(patch); log.push(`journal:${patch.status}:${patch.step}`); storage.journal = v.journalUpdate(id, JSON.stringify(patch)); },
      lockXmr: takerDeps.lockXmr,
      refundSweep: (req) => refundSweep({
        swapId: req.swapId, network: "mainnet", sealedHex: storage.sealed, pin: PIN, journalHex: storage.journal, sB: req.sB,
        lockTxHash: req.lockTxHash, lockOutput: req.lockOutput, io: moneroIo, signer, onSigned: (s) => req.onSigned(s.tx_hash),
      }),
    };
    return { v, deps, patches };
  }

  return {
    runUntilCrash, reload, cfg, chain, accounts, log, io, signerCalls, bobSecret, storage, taker,
    setSweepNodeHook: (fn: ((path: string, body: string) => string | undefined) | null) => { sweepBroadcastHook = fn; },
    get finalizeTx() { return finalizeTx; }, get escrow() { return accounts.get(chain.escrow); },
  };
}

const at = (log: string[], e: string) => { const i = log.indexOf(e); expect(i, e).toBeGreaterThanOrEqual(0); return i; };

describe("resume after a mid-swap browser reload (real wasm vault + journal)", () => {
  it("reload just after the XMR lock: the journal holds everything, the maker co-signs, resume finalizes -> Settled", async () => {
    const w = await world({ crash: "after_lock" });
    await w.runUntilCrash();
    // The lock tx hash + output were journaled BEFORE the XMR broadcast.
    expect(at(w.log, "journal:Broadcast:xmr_lock_signed")).toBeLessThan(at(w.log, "xmr:broadcast"));
    const { v, deps } = w.reload();
    const [e] = resumableSwaps(JSON.parse(v.journalPending()));
    expect(e).toMatchObject({ step: "xmr_locked", xmr_lock_tx_hash: LOCK_TX, local_sol: w.taker.address, has_counterparty_view: true, amount_piconeros: "400000000000" });
    expect(e.lock_output).toMatchObject({ one_time_key: LOCK_OUTPUT.one_time_key, index_in_tx: 1 });
    expect(JSON.stringify(e)).not.toMatch(/s_local|v_local|v_counterparty/);
    const { plan } = await inspectSwap(deps, e, w.cfg.revealGuardSlots);
    expect(plan.action).toBe("cosign");

    const before = w.log.length;
    const out = await driveResume(deps, w.cfg, e.swap_id);
    expect(out.map((o) => o.action)).toEqual(["cosign"]);
    expect(out[0].result!.finalizeSig).toBeTruthy();
    const L = w.log.slice(before);
    expect(L.filter((x) => x.startsWith("lockXmr"))).toEqual([]); // no second XMR lock
    expect(L[at(L, "send:lock_claim") - 1]).toBe("journal:Broadcast:claim_lock_sent");
    expect(L[at(L, "send:finalize_claim") - 2]).toBe("journal:Broadcast:finalize_sent");
    expect(at(L, "journal:Settled:settled")).toBeGreaterThan(at(L, "send:finalize_claim"));
    expect(w.escrow!.data[1]).toBe(3);
    // The finalize tx built by the session rebuilt from the journal is Alice-signed, [2] || s_a.
    const f = parseTx(w.finalizeTx!);
    expect(f.message[f.message.length - 33]).toBe(2);
    expect(await webcryptoVerify(w.taker.address, f.message, base58Encode(f.signatures[0]))).toBe(true);
    expect(bytesToHex(w.escrow!.data.slice(168, 200))).toBe(bytesToHex(f.message.slice(f.message.length - 32)));
    expect(JSON.parse(v.journalPending())).toEqual([]);
    // A second fresh reload sees nothing pending either (Settled was sealed + persisted).
    const again = w.reload();
    expect(JSON.parse(again.v.journalPending())).toEqual([]);
  });

  it("reload once ClaimLocked: resume confirms ClaimLocked at FINALIZED and finalizes from the rebuilt session", async () => {
    const w = await world({ crash: "claim_locked" });
    await w.runUntilCrash();
    expect(w.log).not.toContain("send:finalize_claim");
    const { v, deps } = w.reload();
    const [e] = resumableSwaps(JSON.parse(v.journalPending()));
    expect(e.step).toBe("claim_locked");
    const { plan } = await inspectSwap(deps, e, w.cfg.revealGuardSlots);
    expect(plan).toMatchObject({ action: "finalize", escrowState: "ClaimLocked" });
    const out = await executeResume(deps, w.cfg, e, plan);
    expect(out.result!.finalizeSig).toBeTruthy();
    expect(w.escrow!.data[1]).toBe(3);
    expect(JSON.parse(v.journalPending())).toEqual([]);

    // Past the reveal guard the same state only waits (s_a is never revealed), countdown to t2.
    const w2 = await world({ crash: "claim_locked" });
    await w2.runUntilCrash();
    const r2 = w2.reload();
    const [e2] = resumableSwaps(JSON.parse(r2.v.journalPending()));
    w2.chain.slot = w2.chain.t1r - 300;
    const { plan: p2 } = await inspectSwap(r2.deps, e2, w2.cfg.revealGuardSlots);
    expect(p2.action).toBe("wait");
    expect(p2.slotsToT2).toBe(BigInt(w2.chain.t2 - w2.chain.slot));
    expect((await driveResume(r2.deps, w2.cfg, e2.swap_id)).map((o) => o.action)).toEqual(["wait"]);
    expect(w2.log).not.toContain("send:finalize_claim");
  });

  it("refund path: the escrow reports Refunded with s_b -> journal s_b, ONE get_outs, sweep signed with s_b, broadcast, close_escrow -> Settled", async () => {
    const w = await world({ crash: "after_lock", makerCosigns: false });
    await w.runUntilCrash();
    // Maker never co-signs: lock_cancel at t1c + execute_refund reveals s_b in the PDA.
    const sB = w.bobSecret();
    w.chain.slot = w.chain.t1c + 10;
    w.escrow!.data[1] = 4;
    w.escrow!.data.set(hexToBytes(sB), 168);
    w.escrow!.lamports -= 1_000_000_000;
    const { v, deps, patches } = w.reload();
    const [e] = resumableSwaps(JSON.parse(v.journalPending()));
    const { plan } = await inspectSwap(deps, e, w.cfg.revealGuardSlots);
    expect(plan).toMatchObject({ action: "sweep", escrowState: "Refunded" });

    const out = await driveResume(deps, w.cfg, e.swap_id);
    expect(out.map((o) => o.action)).toEqual(["sweep"]);
    expect(out[0].xmrSweepTx).toBe("cd".repeat(32));
    // monerod: locate -> distribution -> exactly ONE get_outs -> fee -> exactly ONE broadcast
    expect(w.io.calls).toEqual(["/get_transactions", "/json_rpc", "/get_outs", "/json_rpc", "/send_raw_transaction"]);
    expect(JSON.parse(w.io.bodies[0]).txs_hashes).toEqual([LOCK_TX]);
    // The signer got the lock output (with the node's global index) and the swap's s_b.
    const planReq = JSON.parse(w.signerCalls.plans[0]);
    expect(planReq.inputs).toEqual([{ ...LOCK_OUTPUT, global_index: "91000001", height: "3000123" }]);
    expect(w.signerCalls.sweeps).toHaveLength(1);
    const sw = w.signerCalls.sweeps[0];
    expect(JSON.parse(sw.intent_json)).toMatchObject({ kind: "ptlc_refund_sweep", network: "mainnet", swap_id: e.swap_id, s_b: sB });
    expect(sw.sealed_hex).toBe(w.storage.sealed);
    expect(sw.pin).toBe(PIN);
    // The journal handed to the signer already carries s_b (journaled before close can wipe it).
    const probe = wasm.Vault.unlock(w.storage.sealed, PIN, new Uint8Array());
    probe.journalLoad(sw.journal_hex);
    expect(resumableSwaps(JSON.parse(probe.journalPending()))[0]).toMatchObject({ has_revealed_secret: true, step: "refund_secret_read" });
    // Order: s_b journaled -> sweep signed -> journaled -> XMR broadcast -> close_escrow -> Settled.
    expect(patches.map((p) => p.step)).toEqual(["refund_secret_read", "sweep_signed", "sweep_sent", "close_sent", "closed"]);
    expect(patches[0].revealed_secret).toBe(sB);
    expect(patches[1].sweep_tx_hash).toBe("cd".repeat(32));
    const L = w.log;
    expect(at(L, "signer:sweep")).toBeLessThan(at(L, "journal:Broadcast:sweep_signed"));
    expect(at(L, "journal:Broadcast:sweep_signed")).toBeLessThan(at(L, "xmr:sweep_broadcast"));
    expect(at(L, "xmr:sweep_broadcast")).toBeLessThan(at(L, "send:close_escrow"));
    expect(w.escrow).toBeUndefined();
    expect(JSON.parse(v.journalPending())).toEqual([]);
  });

  it("refund path: a wrong revealed_secret on chain is refused before any sweep", async () => {
    const w = await world({ crash: "after_lock", makerCosigns: false });
    await w.runUntilCrash();
    w.chain.slot = w.chain.t1c + 10;
    w.escrow!.data[1] = 4;
    w.escrow!.data.set(new Uint8Array(32).fill(5), 168); // not Bob's share
    const { v, deps } = w.reload();
    const [e] = resumableSwaps(JSON.parse(v.journalPending()));
    const { plan } = await inspectSwap(deps, e, w.cfg.revealGuardSlots);
    await expect(executeResume(deps, w.cfg, e, plan)).rejects.toThrow(/does not open/);
    expect(w.io.calls).toEqual([]);
    expect(w.signerCalls.sweeps).toEqual([]);
  });

  it("refund crash-after-broadcast recovery: duplicate sweep rejected as double spend -> is_key_image_spent confirms on-chain -> close_escrow recovers rent", async () => {
    const w = await world({ crash: "after_lock", makerCosigns: false });
    await w.runUntilCrash();
    const sB = w.bobSecret();
    w.chain.slot = w.chain.t1c + 10;
    w.escrow!.data[1] = 4;
    w.escrow!.data.set(hexToBytes(sB), 168);
    w.escrow!.lamports -= 1_000_000_000;

    // Attempt 1: sweep is signed and broadcast to monerod, then browser crashes BEFORE sweep_sent / close_escrow.
    w.setSweepNodeHook((path) => {
      if (path === "/send_raw_transaction") {
        w.log.push("xmr:sweep_broadcast_then_crash");
        throw new Error("simulated crash right after monerod accepted broadcast");
      }
      return undefined;
    });
    const first = w.reload();
    const [e1] = resumableSwaps(JSON.parse(first.v.journalPending()));
    await expect(driveResume(first.deps, w.cfg, e1.swap_id)).rejects.toThrow(/simulated crash/);
    first.v.free();
    expect(w.escrow).toBeDefined(); // escrow rent still locked on-chain!

    // Attempt 2 (fresh reload): journal is stuck at sweep_signed with the first sweep tx hash.
    // Re-signed sweep is rejected as a double spend, and monerod reports the key image spent on-chain (status 1).
    const ki = "ef".repeat(32);
    w.setSweepNodeHook((path) => {
      if (path === "/send_raw_transaction") {
        w.log.push("xmr:sweep_double_spend");
        return JSON.stringify({ status: "Failed", double_spend: true, reason: "double spend" });
      }
      if (path === "/is_key_image_spent") {
        return JSON.stringify({ status: "OK", untrusted: false, spent_status: [1] });
      }
      return undefined;
    });
    const second = w.reload();
    const [e2] = resumableSwaps(JSON.parse(second.v.journalPending()));
    expect(e2).toMatchObject({ step: "sweep_signed", sweep_tx_hash: "cd".repeat(32) });

    const out = await driveResume(second.deps, w.cfg, e2.swap_id);
    expect(out.map((o) => o.action)).toEqual(["sweep"]);
    expect(out[0].xmrSweepTx).toBe("cd".repeat(32)); // preserves the original broadcast tx hash
    expect(out[0].sigs).toHaveLength(1); // close_escrow landed
    expect(w.io.calls).toContain("/is_key_image_spent");
    const kiIdx = w.io.calls.lastIndexOf("/is_key_image_spent");
    expect(JSON.parse(w.io.bodies[kiIdx])).toEqual({ key_images: [ki] });
    expect(second.patches.map((p) => p.step)).toEqual(["refund_secret_read", "sweep_signed", "sweep_recovered", "close_sent", "closed"]);
    expect(w.escrow).toBeUndefined(); // escrow closed, rent recovered!
    expect(JSON.parse(second.v.journalPending())).toEqual([]);
    second.v.free();

    // Negative check: if key image is only in mempool (status 2), fail closed and do NOT close the escrow.
    const wPool = await world({ crash: "after_lock", makerCosigns: false });
    await wPool.runUntilCrash();
    const sB2 = wPool.bobSecret();
    wPool.chain.slot = wPool.chain.t1c + 10;
    wPool.escrow!.data[1] = 4;
    wPool.escrow!.data.set(hexToBytes(sB2), 168);
    wPool.escrow!.lamports -= 1_000_000_000;
    wPool.setSweepNodeHook((path) => {
      if (path === "/send_raw_transaction") return JSON.stringify({ status: "Failed", double_spend: true, reason: "double spend" });
      if (path === "/is_key_image_spent") return JSON.stringify({ status: "OK", untrusted: false, spent_status: [2] });
      return undefined;
    });
    const rPool = wPool.reload();
    const [ePool] = resumableSwaps(JSON.parse(rPool.v.journalPending()));
    await expect(driveResume(rPool.deps, wPool.cfg, ePool.swap_id)).rejects.toThrow(/not yet spent on-chain/);
    expect(wPool.escrow).toBeDefined(); // escrow NOT closed while key image is unconfirmed
    rPool.v.free();
  });

  it("slash path: past t2 with the escrow still Open -> slash_grief then close_escrow -> Settled", async () => {
    const w = await world({ crash: "after_lock", makerCosigns: false });
    await w.runUntilCrash();
    const { v, deps, patches } = w.reload();
    const [e] = resumableSwaps(JSON.parse(v.journalPending()));
    w.chain.slot = w.chain.t2 - 1;
    expect((await inspectSwap(deps, e, w.cfg.revealGuardSlots)).plan.action).toBe("wait");
    w.chain.slot = w.chain.t2;
    const out = await driveResume(deps, w.cfg, e.swap_id);
    expect(out.map((o) => o.action)).toEqual(["slash"]);
    expect(out[0].sigs).toHaveLength(2);
    expect(patches.map((p) => p.step)).toEqual(["slash_sent", "slashed", "close_sent", "closed"]);
    const L = w.log;
    expect(L[at(L, "send:slash_grief") - 2]).toBe("journal:Broadcast:slash_sent"); // journal, wallet sign, send
    expect(at(L, "send:slash_grief")).toBeLessThan(at(L, "send:close_escrow"));
    expect(w.escrow).toBeUndefined();
    expect(JSON.parse(v.journalPending())).toEqual([]);
    expect(w.io.calls).toEqual([]); // no XMR action on a slash
  });
});

describe("resume before the XMR lock", () => {
  it("offers continue / abort; continue locks the XMR (journaled first) and finishes, abort closes the entry", async () => {
    const w = await world({ crash: "before_lock" });
    await w.runUntilCrash();
    expect(w.log.filter((x) => x.startsWith("lockXmr"))).toEqual([]);
    const { v, deps } = w.reload();
    const [e] = resumableSwaps(JSON.parse(v.journalPending()));
    expect(e).toMatchObject({ step: "escrow_verified", xmr_lock_tx_hash: "" });
    // No choice -> nothing happens.
    expect((await driveResume(deps, w.cfg, e.swap_id)).map((o) => o.action)).toEqual(["continue_or_abort"]);
    const out = await driveResume(deps, w.cfg, e.swap_id, () => "continue");
    expect(out.map((o) => o.action)).toEqual(["continue_or_abort"]);
    expect(out[0].result!.finalizeSig).toBeTruthy();
    expect(at(w.log, "journal:Broadcast:xmr_lock_signed")).toBeLessThan(at(w.log, "xmr:broadcast"));
    expect(w.escrow!.data[1]).toBe(3);
    expect(JSON.parse(v.journalPending())).toEqual([]);

    const a = await world({ crash: "before_lock" });
    await a.runUntilCrash();
    const ra = a.reload();
    const [ea] = resumableSwaps(JSON.parse(ra.v.journalPending()));
    await driveResume(ra.deps, a.cfg, ea.swap_id, () => "abort");
    expect(ra.patches).toEqual([{ status: "Failed", step: "aborted" }]);
    expect(JSON.parse(ra.v.journalPending())).toEqual([]);
    expect(a.log.filter((x) => x.startsWith("lockXmr"))).toEqual([]);
  });
});

describe("planResume decision table", () => {
  const entry = (p: Partial<PendingPtlc> = {}): PendingPtlc => ({
    kind: "ptlc", swap_id: "aa".repeat(32), role: "alice", pda: "Pda", counterparty_sol: "Bob", t1_cancel_start: 1_000, t1_claim_reveal_end: 2_500,
    t2_slash_start: 20_500, status: "Broadcast", local_sol: "Alice", counterparty_spend_pub: "bb".repeat(32), p_swap: "cc".repeat(32),
    shared_address: "4xyz", program_id: "Prog", amount_piconeros: "1", amount_lamports: "1", required_xmr_confs: 3, step: "xmr_locked",
    xmr_lock_tx_hash: LOCK_TX, lock_output: LOCK_OUTPUT, has_counterparty_view: true, has_revealed_secret: false, ...p,
  });
  const esc = (state: number): EscrowJson => ({
    version: 1, state, state_name: "", bump: 255, swap_id: "aa".repeat(32), alice: "Alice", bob: "Bob", s_a_point: "", s_b_point: "",
    revealed_secret: "", amount: "1", t1_cancel_start: "1000", t1_claim_reveal_end: "2500", t2_slash_start: "20500",
  });
  const act = (e: PendingPtlc, s: EscrowJson | null, slot: number) => planResume(e, s, BigInt(slot), 300).action;
  it("maps (escrow state, slot, journal step) to exactly one action", () => {
    expect(act(entry({ xmr_lock_tx_hash: "", step: "escrow_verified" }), esc(0), 500)).toBe("continue_or_abort");
    expect(act(entry({ xmr_lock_tx_hash: "", step: "taken" }), esc(0), 500)).toBe("abort");
    expect(act(entry({ xmr_lock_tx_hash: "", step: "escrow_verified" }), esc(0), 1_000)).toBe("abort");
    expect(act(entry(), esc(0), 500)).toBe("cosign");
    expect(act(entry(), esc(0), 1_000)).toBe("wait");
    expect(act(entry(), esc(1), 2_199)).toBe("finalize");
    expect(act(entry(), esc(1), 2_200)).toBe("wait");
    expect(act(entry(), esc(2), 5_000)).toBe("wait");
    for (const s of [0, 1, 2]) expect(act(entry(), esc(s), 20_500)).toBe("slash");
    expect(act(entry(), esc(3), 0)).toBe("settle");
    expect(act(entry(), esc(4), 0)).toBe("sweep");
    expect(act(entry({ step: "sweep_signed" }), esc(4), 0)).toBe("sweep"); // broadcast may not have happened
    expect(act(entry({ step: "sweep_sent" }), esc(4), 0)).toBe("close");
    expect(act(entry({ step: "sweep_recovered" }), esc(4), 0)).toBe("close");
    expect(act(entry({ xmr_lock_tx_hash: "" }), esc(4), 0)).toBe("close");
    expect(act(entry(), esc(5), 0)).toBe("close");
    expect(act(entry(), null, 0)).toBe("settle");
    expect(act(entry({ has_revealed_secret: true, step: "refund_secret_read" }), null, 0)).toBe("sweep");
    expect(planResume(entry({ xmr_lock_tx_hash: "", step: "taken", t1_cancel_start: 0 }), null, 0n, 300).settleStatus).toBe("Failed");
    expect(act(entry(), { ...esc(1), alice: "Mallory" }, 0)).toBe("error");
    expect(act(entry(), { ...esc(1), t1_cancel_start: "999" }, 0)).toBe("error");
  });
});
