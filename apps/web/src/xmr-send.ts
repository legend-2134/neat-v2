// Orchestrates one in-browser Monero send: LWS unspent outputs -> ONE sorted get_outs
// call -> sign in the zero-network worker -> broadcast to the user's own node.
// Fail-closed: any node error aborts; nothing is retried.

export interface SignerPort {
  requests(): Promise<{ distribution: string; fee: string }>;
  plan(id: string, requestJson: string): Promise<{ get_outs_body: string; count: number }>;
  sign(id: string, args: { get_outs_response: string; fee_estimate: string; sealed_hex: string; pin: string; intent_json: string }): Promise<string>;
}

export interface MoneroIo {
  /** POST to the user's LWS (Monero side only). */
  lws(path: string, body: string): Promise<string>;
  /** POST to the user's monerod (JSON-RPC at /json_rpc, other paths raw). */
  node(path: string, body: string): Promise<string>;
}

export interface Intent { network: "mainnet" | "stagenet"; kind: "thorchain" | "ptlc_lock"; destination: string; amount: string }

export interface SignedTx { tx_hex: string; tx_hash: string; key_images: string[]; fee: string; weight: number; change: string }

interface LwsOut { amount: string; public_key: string; index: number; global_index: number; rct: string; tx_pub_key: string; height: number; view_tag?: string }

/** Greedy largest-first selection covering `amount` plus a fee margin. */
export function selectInputs(outs: LwsOut[], amount: bigint, feeMargin: bigint): LwsOut[] {
  const sorted = [...outs].sort((a, b) => (BigInt(b.amount) > BigInt(a.amount) ? 1 : -1));
  const picked: LwsOut[] = [];
  let sum = 0n;
  for (const o of sorted) {
    if (sum >= amount + feeMargin) break;
    picked.push(o);
    sum += BigInt(o.amount);
  }
  if (sum < amount + feeMargin) throw new Error(`insufficient XMR: have ${sum}, need ${amount + feeMargin} incl. fee margin`);
  return picked;
}

function toSignerInput(o: LwsOut) {
  if (o.rct.length !== 80) throw new Error("unsupported LWS rct encoding (expected commitment||amount, 40 bytes)");
  return {
    tx_pubkey: o.tx_pub_key, index_in_tx: String(o.index), one_time_key: o.public_key,
    commitment: o.rct.slice(0, 64), amount_xor: o.rct.slice(64), view_tag: o.view_tag ?? null,
    global_index: String(o.global_index), height: String(o.height),
  };
}

export async function sendXmr(opts: {
  swapId: string; intent: Intent; sealedHex: string; pin: string; unspentRequest: string;
  io: MoneroIo; signer: SignerPort; feeMargin?: bigint; onStep?: (s: string) => void;
}): Promise<SignedTx> {
  const step = opts.onStep ?? (() => {});
  step("Fetching spendable outputs from your LWS…");
  const unspent = JSON.parse(await opts.io.lws("/get_unspent_outs", opts.unspentRequest));
  const inputs = selectInputs(unspent.outputs ?? [], BigInt(opts.intent.amount), opts.feeMargin ?? 100_000_000n).map(toSignerInput);

  const { distribution, fee } = await opts.signer.requests();
  step("Fetching the output distribution from your node…");
  const distResp = await opts.io.node("/json_rpc", distribution);
  const { get_outs_body } = await opts.signer.plan(opts.swapId, JSON.stringify({ inputs, distribution: JSON.parse(distResp) }));

  step("Fetching ring members (one sorted request)…");
  const getOuts = await opts.io.node("/get_outs", get_outs_body); // exactly once, never retried
  const feeResp = await opts.io.node("/json_rpc", fee);

  step("Signing inside the zero-network worker…");
  const signed: SignedTx = JSON.parse(await opts.signer.sign(opts.swapId, {
    get_outs_response: getOuts, fee_estimate: feeResp, sealed_hex: opts.sealedHex, pin: opts.pin, intent_json: JSON.stringify(opts.intent),
  }));

  step("Broadcasting to your Monero node…");
  const sent = JSON.parse(await opts.io.node("/send_raw_transaction", JSON.stringify({ tx_as_hex: signed.tx_hex, do_not_relay: false })));
  if (sent.status !== "OK" || sent.double_spend_seen || sent.not_relayed) throw new Error(`node rejected tx: ${sent.reason || sent.status}`);
  return signed;
}

/** Message-passing adapter for the signer worker. */
export function workerSigner(worker: Worker): SignerPort {
  let seq = 0;
  const call = <T>(msg: Record<string, unknown>, expect: string) =>
    new Promise<T>((resolve, reject) => {
      const id = (msg.id as string) ?? `req-${++seq}`;
      const onMsg = (ev: MessageEvent) => {
        const d = ev.data;
        if (d.id !== id && d.type !== "ready") return;
        worker.removeEventListener("message", onMsg);
        if (d.type === "error") reject(new Error(d.message)); else if (d.type === expect) resolve(d as T); else reject(new Error(`unexpected ${d.type}`));
      };
      worker.addEventListener("message", onMsg);
      worker.postMessage({ ...msg, id });
    });
  return {
    requests: () => call<{ distribution: string; fee: string }>({ type: "requests" }, "requests"),
    plan: (id, request_json) => call<{ get_outs_body: string; count: number }>({ type: "plan", id, request_json }, "plan"),
    sign: async (id, a) => (await call<{ result: string }>({ type: "sign", id, ...a }, "signed")).result,
  };
}

/** Starts the worker, hands it the wasm bytes, and confirms its network APIs are gone. */
export async function startSigner(wasmUrl: string): Promise<SignerPort> {
  const bytes = await (await fetch(wasmUrl)).arrayBuffer();
  const worker = new Worker(new URL("./signer.worker.ts", import.meta.url), { type: "module" });
  const ready = await new Promise<{ network_disabled: boolean }>((resolve, reject) => {
    worker.onmessage = (ev) => (ev.data.type === "ready" ? resolve(ev.data) : reject(new Error(ev.data.message)));
    worker.postMessage({ type: "init", wasm: bytes }, [bytes]);
  });
  worker.onmessage = null;
  if (!ready.network_disabled) throw new Error("signer worker could not disable network APIs; refusing to sign");
  return workerSigner(worker);
}
