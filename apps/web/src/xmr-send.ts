// Orchestrates one in-browser Monero send: LWS unspent outputs -> ONE sorted get_outs
// call -> sign in the zero-network worker -> broadcast to the user's own node.
// Fail-closed: any node error aborts; nothing is retried.

export interface SignerPort {
  requests(): Promise<{ distribution: string; fee: string }>;
  plan(id: string, requestJson: string): Promise<{ get_outs_body: string; count: number }>;
  sign(id: string, args: { get_outs_response: string; fee_estimate: string; sealed_hex: string; pin: string; intent_json: string }): Promise<string>;
  /** `ptlc_refund_sweep` (wasm `buildRefundSweep`): consumes the plan like `sign`. */
  sweep?(id: string, args: SweepArgs): Promise<string>;
}

export interface SweepArgs { get_outs_response: string; fee_estimate: string; sealed_hex: string; pin: string; journal_hex: string; intent_json: string }

export interface MoneroIo {
  /** POST to the user's LWS (Monero side only). */
  lws(path: string, body: string): Promise<string>;
  /** POST to the user's monerod (JSON-RPC at /json_rpc, other paths raw). */
  node(path: string, body: string): Promise<string>;
}

export type Intent =
  | { network: "mainnet" | "stagenet"; kind: "thorchain" | "ptlc_lock"; destination: string; amount: string }
  | {
      network: "mainnet" | "stagenet";
      kind: "local_churn";
      destination: string;
      amount: string;
      subaddress_index: number;
    };

/** Public data of a tx output (the signer reports the destination output of a PTLC lock). */
export interface OutputPublic { tx_pubkey: string; index_in_tx: string; one_time_key: string; amount_xor: string; commitment: string; view_tag: number | null }

export interface SignedTx { tx_hex: string; tx_hash: string; key_images: string[]; fee: string; weight: number; change: string; payment_output?: OutputPublic }

export interface RefundSweepResult extends SignedTx {
  /** True when broadcast rejected as double spend and `is_key_image_spent` confirmed on-chain spend (status 1). */
  alreadySpentOnChain?: boolean;
}

interface LwsOut { amount: string; public_key: string; index: number; global_index: number; rct: string; tx_pub_key: string; height: number; view_tag?: string; subaddress_index?: number }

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
    ...(o.subaddress_index !== undefined && o.subaddress_index > 0 ? { subaddress_index: o.subaddress_index } : {}),
  };
}

export async function sendXmr(opts: {
  swapId: string; intent: Intent; sealedHex: string; pin: string; unspentRequest: string;
  io: MoneroIo; signer: SignerPort; feeMargin?: bigint; onStep?: (s: string) => void;
  /** Called after signing, BEFORE the broadcast (journal the tx hash / lock output here). */
  onSigned?: (signed: SignedTx) => void;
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

  opts.onSigned?.(signed);
  await broadcast(opts.io, signed, step);
  return signed;
}

/**
 * 1-hop local XMR self-transfer to a derived vault subaddress `(0, subaddressIndex >= 1)`
 * with `is_key_image_spent` crash recovery: if a re-signed churn broadcast is rejected as a
 * double spend after a reload, queries `is_key_image_spent` and returns `alreadySpentOnChain: true`
 * if already confirmed on-chain so Leg 2 proceeds safely after 10 confirmations.
 */
export async function sendChurnXmr(opts: {
  routeId: string;
  network: "mainnet" | "stagenet";
  subaddress: string;
  subaddressIndex: number;
  amountPiconeros: bigint;
  sealedHex: string;
  pin: string;
  unspentRequest: string;
  io: MoneroIo;
  signer: SignerPort;
  feeMargin?: bigint;
  onStep?: (s: string) => void;
  onSigned?: (signed: SignedTx) => void;
}): Promise<RefundSweepResult> {
  if (!Number.isInteger(opts.subaddressIndex) || opts.subaddressIndex < 1) {
    throw new Error("local churn requires subaddress_index >= 1");
  }
  const step = opts.onStep ?? (() => {});
  step("Fetching spendable outputs from your LWS for 1-hop local churn…");
  const unspent = JSON.parse(await opts.io.lws("/get_unspent_outs", opts.unspentRequest));
  const inputs = selectInputs(unspent.outputs ?? [], opts.amountPiconeros, opts.feeMargin ?? 100_000_000n).map(toSignerInput);

  const { distribution, fee } = await opts.signer.requests();
  step("Fetching output distribution from your node…");
  const distResp = await opts.io.node("/json_rpc", distribution);
  const id = `churn:${opts.routeId}:${opts.subaddressIndex}`;
  const { get_outs_body } = await opts.signer.plan(id, JSON.stringify({ inputs, distribution: JSON.parse(distResp) }));

  step("Fetching ring members (one sorted request)…");
  const getOuts = await opts.io.node("/get_outs", get_outs_body);
  const feeResp = await opts.io.node("/json_rpc", fee);

  step("Signing 1-hop local XMR subaddress churn inside zero-network worker…");
  const intent: Intent = {
    network: opts.network,
    kind: "local_churn",
    destination: opts.subaddress,
    amount: opts.amountPiconeros.toString(),
    subaddress_index: opts.subaddressIndex,
  };
  const signed: SignedTx = JSON.parse(
    await opts.signer.sign(id, {
      get_outs_response: getOuts,
      fee_estimate: feeResp,
      sealed_hex: opts.sealedHex,
      pin: opts.pin,
      intent_json: JSON.stringify(intent),
    }),
  );
  opts.onSigned?.(signed);

  const sent = await postRawTx(opts.io, signed, step);
  if (sent.status !== "OK" || sent.double_spend || sent.double_spend_seen || sent.not_relayed) {
    if (isDoubleSpendRejection(sent) && signed.key_images.length > 0 && /^[0-9a-f]{64}$/i.test(signed.key_images[0])) {
      step("Churn rejected as double spend; checking is_key_image_spent on your node…");
      if (await isKeyImageSpentOnChain(opts.io, signed.key_images[0])) {
        step("Key image already spent on-chain; 1-hop local churn already landed.");
        return { ...signed, alreadySpentOnChain: true };
      }
      throw new Error(`node rejected churn tx: ${sent.reason || sent.status} (key image not yet spent on-chain)`);
    }
    throw new Error(`node rejected churn tx: ${sent.reason || sent.status}`);
  }
  return signed;
}

interface SendRawResponse {
  status?: string;
  double_spend?: boolean;
  double_spend_seen?: boolean;
  not_relayed?: boolean;
  reason?: string;
}

function isDoubleSpendRejection(sent: SendRawResponse): boolean {
  return Boolean(sent.double_spend || sent.double_spend_seen || /double[\s_-]?spend/i.test(sent.reason ?? ""));
}

async function postRawTx(io: MoneroIo, signed: SignedTx, step: (s: string) => void): Promise<SendRawResponse> {
  step("Broadcasting to your Monero node…");
  return JSON.parse(await io.node("/send_raw_transaction", JSON.stringify({ tx_as_hex: signed.tx_hex, do_not_relay: false }))) as SendRawResponse;
}

async function broadcast(io: MoneroIo, signed: SignedTx, step: (s: string) => void): Promise<void> {
  const sent = await postRawTx(io, signed, step);
  if (sent.status !== "OK" || sent.double_spend || sent.double_spend_seen || sent.not_relayed) {
    throw new Error(`node rejected tx: ${sent.reason || sent.status}`);
  }
}

/**
 * Queries `/is_key_image_spent` on the user's monerod. Returns `true` ONLY when the key image is
 * confirmed spent on-chain (`spent_status[0] === 1`, i.e. `SPENT_IN_BLOCKCHAIN`; `0` = unspent,
 * `2` = mempool only). Fails closed on untrusted or malformed responses.
 */
export async function isKeyImageSpentOnChain(io: MoneroIo, keyImage: string): Promise<boolean> {
  if (!/^[0-9a-f]{64}$/i.test(keyImage)) throw new Error("sweep key image is malformed");
  const r = JSON.parse(await io.node("/is_key_image_spent", JSON.stringify({ key_images: [keyImage] })));
  if (r.status !== "OK" || r.untrusted === true) {
    throw new Error(`node: is_key_image_spent status ${r.status}${r.untrusted ? " (untrusted)" : ""}`);
  }
  if (!Array.isArray(r.spent_status) || r.spent_status.length !== 1 || typeof r.spent_status[0] !== "number") {
    throw new Error("node: is_key_image_spent returned malformed spent_status");
  }
  return r.spent_status[0] === 1;
}

/** The XMR lock output as journaled (`lock_output`), plus where it landed on chain. */
export interface LockOutputRecord { tx_pubkey: string; index_in_tx: string | number; one_time_key: string; amount_xor: string; commitment: string; view_tag?: number | null }

/**
 * Returns the number of Monero confirmations for `txHash` using `/get_transactions` + `/json_rpc` `get_info`.
 * Returns `0` when the tx is still in the mempool or unknown. Fails closed on untrusted/malformed node responses.
 */
export async function getTxConfirmations(io: Pick<MoneroIo, "node">, txHash: string): Promise<number> {
  if (!/^[0-9a-f]{64}$/i.test(txHash)) throw new Error("Monero tx hash is malformed");
  const [txRaw, infoRaw] = await Promise.all([
    io.node("/get_transactions", JSON.stringify({ txs_hashes: [txHash], decode_as_json: false })),
    io.node("/json_rpc", JSON.stringify({ jsonrpc: "2.0", id: "0", method: "get_info" })),
  ]);
  const txResp = JSON.parse(txRaw);
  const infoResp = JSON.parse(infoRaw);
  if (txResp.status !== "OK" || txResp.untrusted === true) {
    throw new Error(`node: get_transactions status ${txResp.status}${txResp.untrusted ? " (untrusted)" : ""}`);
  }
  const info = infoResp.result;
  if (!info || info.status !== "OK" || info.untrusted === true || !Number.isSafeInteger(info.height) || info.height <= 0) {
    throw new Error("node: get_info failed or untrusted");
  }
  const tx = (txResp.txs ?? []).find((t: { tx_hash?: string }) => (t.tx_hash ?? "").toLowerCase() === txHash.toLowerCase());
  if (!tx || tx.in_pool || !Number.isSafeInteger(tx.block_height) || tx.block_height <= 0) return 0;
  return Math.max(0, info.height - tx.block_height + 1);
}

/**
 * Checks confirmed spendable balance on LWS + `monerod` `get_info`: only outputs with
 * `height - out.height + 1 >= minConfirmations` (default 10) count as confirmed spendable.
 */
export async function getConfirmedVaultBalance(
  io: MoneroIo,
  unspentRequest: string,
  minConfirmations = 10,
): Promise<{
  chainHeight: number;
  totalPiconeros: bigint;
  confirmedPiconeros: bigint;
  maxConfirmations: number;
  minOutputConfirmations: number;
}> {
  const [unspentRaw, infoRaw] = await Promise.all([
    io.lws("/get_unspent_outs", unspentRequest),
    io.node("/json_rpc", JSON.stringify({ jsonrpc: "2.0", id: "0", method: "get_info" })),
  ]);
  const unspent = JSON.parse(unspentRaw);
  const info = JSON.parse(infoRaw).result;
  if (!info || info.status !== "OK" || info.untrusted === true || !Number.isSafeInteger(info.height) || info.height <= 0) {
    throw new Error("node: get_info failed or untrusted");
  }
  const chainHeight = info.height as number;
  const outs: LwsOut[] = unspent.outputs ?? [];
  let total = 0n;
  let confirmed = 0n;
  let maxConfs = 0;
  let minConfs = outs.length > 0 ? Number.MAX_SAFE_INTEGER : 0;
  for (const o of outs) {
    const amt = BigInt(o.amount);
    total += amt;
    const confs = Number.isSafeInteger(o.height) && o.height > 0 ? Math.max(0, chainHeight - o.height + 1) : 0;
    if (confs > maxConfs) maxConfs = confs;
    if (confs < minConfs) minConfs = confs;
    if (confs >= minConfirmations) confirmed += amt;
  }
  return {
    chainHeight,
    totalPiconeros: total,
    confirmedPiconeros: confirmed,
    maxConfirmations: maxConfs,
    minOutputConfirmations: outs.length > 0 ? minConfs : 0,
  };
}

/**
 * Locates the lock output on the user's monerod: `/get_transactions` must report the lock tx
 * mined (not in the pool) with an `output_indices` entry for our output. Fail-closed.
 */
export async function locateLockOutput(io: MoneroIo, txHash: string, out: LockOutputRecord): Promise<{ global_index: string; height: string }> {
  if (!/^[0-9a-f]{64}$/.test(txHash)) throw new Error("journaled XMR lock tx hash is malformed");
  const r = JSON.parse(await io.node("/get_transactions", JSON.stringify({ txs_hashes: [txHash], decode_as_json: false })));
  if (r.status !== "OK" || r.untrusted === true) throw new Error(`node: get_transactions status ${r.status}${r.untrusted ? " (untrusted)" : ""}`);
  const tx = (r.txs ?? []).find((t: { tx_hash?: string }) => t.tx_hash === txHash);
  if (!tx) throw new Error("the XMR lock transaction is unknown to your node");
  if (tx.in_pool || !Number.isSafeInteger(tx.block_height) || tx.block_height <= 0) throw new Error("the XMR lock transaction is not mined yet");
  const idx = Number(out.index_in_tx);
  const gi = tx.output_indices?.[idx];
  if (!Number.isSafeInteger(gi) || gi < 0) throw new Error("node did not report the lock output's global index");
  return { global_index: String(gi), height: String(tx.block_height) };
}

/**
 * Refund sweep of the XMR lock (escrow Refunded: Bob's execute_refund revealed s_b): locate the
 * lock output, ONE sorted get_outs, sign `ptlc_refund_sweep` in the zero-network worker (it
 * unseals the vault + journal and recovers x = s_a + s_b itself), broadcast once to the user's
 * own node. `onSigned` runs before the broadcast. Nothing is retried.
 */
export async function refundSweep(opts: {
  swapId: string; network: "mainnet" | "stagenet"; sealedHex: string; pin: string; journalHex: string;
  /** Counterparty share read from the escrow (hex), or "" to use the journaled one. */
  sB: string;
  lockTxHash: string; lockOutput: LockOutputRecord;
  io: MoneroIo; signer: SignerPort; feePriority?: number; onStep?: (s: string) => void; onSigned?: (signed: SignedTx) => void;
}): Promise<RefundSweepResult> {
  const step = opts.onStep ?? (() => {});
  if (!opts.signer.sweep) throw new Error("this signer build has no ptlc_refund_sweep");
  step("Locating the XMR lock output on your node…");
  const where = await locateLockOutput(opts.io, opts.lockTxHash, opts.lockOutput);
  const o = opts.lockOutput;
  const input = {
    tx_pubkey: o.tx_pubkey, index_in_tx: String(o.index_in_tx), one_time_key: o.one_time_key, amount_xor: o.amount_xor,
    commitment: o.commitment, view_tag: o.view_tag ?? null, global_index: where.global_index, height: where.height,
  };
  const { distribution, fee } = await opts.signer.requests();
  step("Fetching the output distribution from your node…");
  const distResp = await opts.io.node("/json_rpc", distribution);
  const id = `sweep:${opts.swapId}`;
  const { get_outs_body } = await opts.signer.plan(id, JSON.stringify({ inputs: [input], distribution: JSON.parse(distResp) }));
  step("Fetching ring members (one sorted request)…");
  const getOuts = await opts.io.node("/get_outs", get_outs_body); // exactly once, never retried
  const feeResp = await opts.io.node("/json_rpc", fee);
  step("Recovering the swap key and signing the sweep inside the zero-network worker…");
  const intent = { network: opts.network, kind: "ptlc_refund_sweep", swap_id: opts.swapId, s_b: opts.sB, fee_priority: opts.feePriority ?? 2 };
  const signed: SignedTx = JSON.parse(await opts.signer.sweep(id, {
    get_outs_response: getOuts, fee_estimate: feeResp, sealed_hex: opts.sealedHex, pin: opts.pin, journal_hex: opts.journalHex, intent_json: JSON.stringify(intent),
  }));
  opts.onSigned?.(signed);
  const sent = await postRawTx(opts.io, signed, step);
  if (sent.status !== "OK" || sent.double_spend || sent.double_spend_seen || sent.not_relayed) {
    if (isDoubleSpendRejection(sent) && signed.key_images.length === 1 && /^[0-9a-f]{64}$/i.test(signed.key_images[0])) {
      step("Sweep rejected as double spend; checking is_key_image_spent on your node…");
      if (await isKeyImageSpentOnChain(opts.io, signed.key_images[0])) {
        step("Key image is already spent on-chain; XMR refund sweep already landed.");
        return { ...signed, alreadySpentOnChain: true };
      }
      throw new Error(`node rejected tx: ${sent.reason || sent.status} (key image not yet spent on-chain)`);
    }
    throw new Error(`node rejected tx: ${sent.reason || sent.status}`);
  }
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
    sweep: async (id, a) => (await call<{ result: string }>({ type: "sweep", id, ...a }, "signed")).result,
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
