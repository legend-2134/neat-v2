// Zero-network signing worker. The main thread transfers the signer wasm bytes in;
// the worker instantiates them synchronously and then deletes every network API from
// its own global scope before handling any request. Spend keys exist only inside
// the wasm call (`buildAndSign` unseals the vault from the sealed blob + PIN;
// `buildRefundSweep` also unseals the journal and recovers the swap key there).
import { buildAndSign, buildRefundSweep, decoyRequest, distributionRequest, feeEstimateRequest, initSync, type DecoyPlan } from "./signer-wasm/xmr_signer_wasm.js";

const scope = self as unknown as Record<string, unknown> & { postMessage(m: unknown): void };
const plans = new Map<string, DecoyPlan>();

function disableNetwork(): boolean {
  for (const k of ["fetch", "XMLHttpRequest", "WebSocket", "EventSource", "importScripts", "WebTransport"]) {
    try { delete scope[k]; } catch { /* non-configurable */ }
    try { Object.defineProperty(scope, k, { value: undefined, configurable: false, writable: false }); } catch { /* already gone */ }
  }
  return typeof (scope as { fetch?: unknown }).fetch !== "function" && typeof scope["WebSocket"] !== "function";
}

self.onmessage = (ev: MessageEvent) => {
  const m = ev.data as { type: string; id?: string; [k: string]: unknown };
  try {
    switch (m.type) {
      case "init": {
        initSync({ module: m.wasm as ArrayBuffer });
        scope.postMessage({ type: "ready", network_disabled: disableNetwork() });
        return;
      }
      case "requests":
        scope.postMessage({ type: "requests", id: m.id, distribution: distributionRequest("0"), fee: feeEstimateRequest() });
        return;
      case "plan": {
        const plan = decoyRequest(m.request_json as string);
        plans.set(m.id as string, plan);
        scope.postMessage({ type: "plan", id: m.id, get_outs_body: plan.getOutsBody(), count: plan.requestedCount() });
        return;
      }
      case "sign": {
        const plan = plans.get(m.id as string);
        if (!plan) throw new Error("no decoy plan for this swap (plans are single-use)");
        plans.delete(m.id as string); // consumed by buildAndSign; never reusable
        const out = buildAndSign(plan, m.get_outs_response as string, m.fee_estimate as string, m.sealed_hex as string,
          m.pin as string, new Uint8Array(), m.intent_json as string);
        scope.postMessage({ type: "signed", id: m.id, result: out });
        return;
      }
      case "sweep": {
        const plan = plans.get(m.id as string);
        if (!plan) throw new Error("no decoy plan for this sweep (plans are single-use)");
        plans.delete(m.id as string);
        const out = buildRefundSweep(plan, m.get_outs_response as string, m.fee_estimate as string, m.sealed_hex as string,
          m.pin as string, new Uint8Array(), m.journal_hex as string, m.intent_json as string);
        scope.postMessage({ type: "signed", id: m.id, result: out });
        return;
      }
      default:
        throw new Error(`unknown message ${m.type}`);
    }
  } catch (e) {
    scope.postMessage({ type: "error", id: m.id, message: (e as Error).message ?? String(e) });
  }
};
