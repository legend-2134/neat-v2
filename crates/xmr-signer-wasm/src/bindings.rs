//! `wasm-bindgen` surface, meant for a dedicated WebWorker with no network access. The crate never
//! fetches: the worker's host page performs the three monerod calls and passes the bodies in.
//!
//! ```text
//! distributionRequest(fromHeight)      -> JSON-RPC body  (host POSTs /json_rpc)
//! decoyRequest({inputs, distribution}) -> DecoyPlan      (opaque; holds the secret pick order)
//! plan.getOutsBody()                   -> /get_outs body (host POSTs exactly once)
//! feeEstimateRequest()                 -> JSON-RPC body  (host POSTs /json_rpc)
//! buildAndSign(plan, getOuts, fee, sealedHex, pin, sigEntropy, intent)
//!                                      -> {tx_hex, tx_hash, key_images, fee, weight, change}
//! buildRefundSweep(plan, getOuts, fee, sealedHex, pin, sigEntropy, journalHex, intent)
//!                                      -> same shape (ptlc_refund_sweep: lock output -> vault)
//! ```
//!
//! `buildAndSign` takes the plan by value: wasm-bindgen invalidates the JS handle, so a second call
//! with the same plan throws and a failed selection can only be redone with a fresh plan (fresh
//! picks), never retried against another response. The vault is unsealed inside the call from
//! the same sealed blob + PIN + signature entropy the `Vault` export uses; the spend key exists
//! only in WASM memory for the duration of the call and is zeroized on drop.

use rand_core::OsRng;
use wasm_bindgen::prelude::*;

use crate::{api, decoys::OutputDistribution, fee, json::parse_u64};

fn js<T>(r: crate::Result<T>) -> Result<T, JsError> {
    r.map_err(|e| JsError::new(&e.to_string()))
}

#[wasm_bindgen]
pub struct DecoyPlan(api::DecoyPlan);

#[wasm_bindgen]
impl DecoyPlan {
    /// Body for `POST /get_outs` (send verbatim; do not re-serialize through JS numbers).
    #[wasm_bindgen(js_name = getOutsBody)]
    pub fn get_outs_body(&self) -> String {
        self.0.get_outs_body()
    }

    #[wasm_bindgen(js_name = requestedCount)]
    pub fn requested_count(&self) -> usize {
        self.0.indices().len()
    }
}

#[wasm_bindgen(js_name = distributionRequest)]
pub fn distribution_request(from_height: &str) -> Result<String, JsError> {
    js(parse_u64(from_height)).map(OutputDistribution::request_json)
}

#[wasm_bindgen(js_name = feeEstimateRequest)]
pub fn fee_estimate_request() -> String {
    fee::request_json()
}

#[wasm_bindgen(js_name = decoyRequest)]
pub fn decoy_request(request_json: &str) -> Result<DecoyPlan, JsError> {
    js(api::decoy_plan(&mut OsRng, request_json)).map(DecoyPlan)
}

#[wasm_bindgen(js_name = buildAndSign)]
pub fn build_and_sign(
    plan: DecoyPlan,
    get_outs_response: &str,
    fee_estimate: &str,
    sealed_hex: &str,
    pin: &str,
    sig_entropy: &[u8],
    intent_json: &str,
) -> Result<String, JsError> {
    let signed = js(api::build_and_sign_with_vault(
        &mut OsRng,
        plan.0,
        get_outs_response,
        fee_estimate,
        sealed_hex,
        pin,
        sig_entropy,
        intent_json,
    ))?;
    serde_json::to_string(&signed).map_err(|e| JsError::new(&e.to_string()))
}

/// `ptlc_refund_sweep`: the plan must hold exactly the XMR lock output. Unseals the vault and the
/// sealed journal (`journal_hex`) inside the call, recovers `x = s_a + s_b` / `v_swap` from the
/// journaled share and the intent's `s_b` (checked against `P_swap` and the shared address before
/// anything is signed), and sweeps the lock output minus fee to the vault's primary address.
/// Intent: `{"network", "kind": "ptlc_refund_sweep", "swap_id", "s_b"?, "fee_priority"?, "max_fee_per_weight"?}`.
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(js_name = buildRefundSweep)]
pub fn build_refund_sweep(
    plan: DecoyPlan,
    get_outs_response: &str,
    fee_estimate: &str,
    sealed_hex: &str,
    pin: &str,
    sig_entropy: &[u8],
    journal_hex: &str,
    intent_json: &str,
) -> Result<String, JsError> {
    let signed = js(api::refund_sweep_with_vault(
        &mut OsRng,
        plan.0,
        get_outs_response,
        fee_estimate,
        sealed_hex,
        pin,
        sig_entropy,
        journal_hex,
        intent_json,
    ))?;
    serde_json::to_string(&signed).map_err(|e| JsError::new(&e.to_string()))
}
