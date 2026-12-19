//! JSON-level pure functions behind the wasm exports (all u64 values are decimal strings on our
//! side of the API; monerod bodies keep monerod's own number encoding).

use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use xmr_core::l1::TxOutput;
use xmr_core::monero::{MoneroKeys, Network};
use xmr_core::vault::{HotVault, SealedVault, VaultCredentials};

use crate::decoys::{DecoyRequest, OutputDistribution};
use crate::fee::{parse_fee_estimate, DEFAULT_MAX_FEE_PER_WEIGHT};
use crate::json::{dec_u64, hex32, hex8, malformed};
use crate::tx::{build_and_sign, OwnedInput, PaymentKind, SignedTx, TxIntent};
use crate::{Error, Result};

/// An owned output exactly as the L1 scanner / node reports it (all public data).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InputJson {
    pub tx_pubkey: String,
    #[serde(with = "dec_u64")]
    pub index_in_tx: u64,
    pub one_time_key: String,
    /// The 8-byte compact `ecdhInfo.amount`.
    pub amount_xor: String,
    pub commitment: String,
    #[serde(default)]
    pub view_tag: Option<u8>,
    #[serde(with = "dec_u64")]
    pub global_index: u64,
    #[serde(with = "dec_u64")]
    pub height: u64,
}

impl InputJson {
    fn parse(&self) -> Result<OwnedInput> {
        Ok(OwnedInput {
            output: TxOutput {
                tx_pubkey: hex32(&self.tx_pubkey)?,
                index: self.index_in_tx,
                one_time_key: hex32(&self.one_time_key)?,
                amount_xor: hex8(&self.amount_xor)?,
                commitment: hex32(&self.commitment)?,
                height: self.height,
                view_tag: self.view_tag,
            },
            global_index: self.global_index,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecoyRequestJson {
    inputs: Vec<InputJson>,
    /// The raw `get_output_distribution` response (envelope or bare result).
    distribution: Value,
}

/// Inputs + their single planned `/get_outs` batch. Consumed by [`build_and_sign_with_keys`].
#[derive(Debug)]
pub struct DecoyPlan {
    inputs: Vec<OwnedInput>,
    request: DecoyRequest,
}

impl DecoyPlan {
    pub fn get_outs_body(&self) -> String {
        self.request.get_outs_body()
    }

    pub fn indices(&self) -> &[u64] {
        self.request.indices()
    }
}

/// `{"inputs":[InputJson...], "distribution": <get_output_distribution response>}`.
pub fn decoy_plan<R: RngCore + CryptoRng>(rng: &mut R, request_json: &str) -> Result<DecoyPlan> {
    let req: DecoyRequestJson = serde_json::from_str(request_json).map_err(|e| malformed(e.to_string()))?;
    let inputs = req.inputs.iter().map(InputJson::parse).collect::<Result<Vec<_>>>()?;
    let dist = OutputDistribution::from_rpc_json(&req.distribution.to_string())?;
    let request = DecoyRequest::new(rng, &dist, inputs.iter().map(OwnedInput::real).collect())?;
    Ok(DecoyPlan { inputs, request })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentJson {
    network: String,
    /// "thorchain" | "ptlc_lock"
    kind: String,
    destination: String,
    #[serde(with = "dec_u64")]
    amount: u64,
    /// wallet2 priority 1..=4, default 2 (normal).
    #[serde(default)]
    fee_priority: Option<u8>,
    #[serde(default)]
    max_fee_per_weight: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SignedJson {
    pub tx_hex: String,
    pub tx_hash: String,
    pub key_images: Vec<String>,
    #[serde(with = "dec_u64")]
    pub fee: u64,
    #[serde(with = "dec_u64")]
    pub weight: u64,
    #[serde(with = "dec_u64")]
    pub change: u64,
}

impl From<SignedTx> for SignedJson {
    fn from(s: SignedTx) -> Self {
        Self {
            tx_hex: hex::encode(&s.tx),
            tx_hash: hex::encode(s.tx_hash),
            key_images: s.key_images.iter().map(hex::encode).collect(),
            fee: s.fee,
            weight: s.weight,
            change: s.change,
        }
    }
}

fn network(s: &str) -> Result<Network> {
    match s {
        "mainnet" => Ok(Network::Mainnet),
        "stagenet" => Ok(Network::Stagenet),
        "testnet" => Ok(Network::Testnet),
        _ => Err(malformed(format!("unknown network {s:?}"))),
    }
}

/// Consumes the plan with the one `/get_outs` response, then builds, signs and self-verifies.
pub fn build_and_sign_with_keys<R: RngCore + CryptoRng>(
    rng: &mut R,
    plan: DecoyPlan,
    get_outs_response: &str,
    fee_estimate: &str,
    keys: &MoneroKeys,
    intent_json: &str,
) -> Result<SignedJson> {
    let DecoyPlan { inputs, request } = plan;
    let i: IntentJson = serde_json::from_str(intent_json).map_err(|e| malformed(e.to_string()))?;
    let intent = TxIntent {
        network: network(&i.network)?,
        kind: match i.kind.as_str() {
            "thorchain" => PaymentKind::Thorchain,
            "ptlc_lock" => PaymentKind::PtlcLock,
            other => return Err(malformed(format!("unknown kind {other:?}"))),
        },
        destination: i.destination,
        amount: i.amount,
    };
    let cap = match &i.max_fee_per_weight {
        Some(s) => crate::json::parse_u64(s)?,
        None => DEFAULT_MAX_FEE_PER_WEIGHT,
    };
    let fee_rate = parse_fee_estimate(fee_estimate, i.fee_priority.unwrap_or(2), cap)?;
    let rings = request.select(get_outs_response)?;
    build_and_sign(rng, keys, &inputs, &rings, &intent, fee_rate).map(SignedJson::from)
}

/// Same, unsealing the vault inside the call so the spend key never exists outside WASM memory.
#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_with_vault<R: RngCore + CryptoRng>(
    rng: &mut R,
    plan: DecoyPlan,
    get_outs_response: &str,
    fee_estimate: &str,
    sealed_hex: &str,
    pin: &str,
    sig_entropy: &[u8],
    intent_json: &str,
) -> Result<SignedJson> {
    let sealed = SealedVault::from_hex(sealed_hex).map_err(|e| Error::Vault(e.to_string()))?;
    let creds = VaultCredentials { pin: pin.as_bytes(), wallet_sig_entropy: sig_entropy, prf_secret: None };
    let vault = HotVault::unseal(&sealed, &creds).map_err(|e| Error::Vault(e.to_string()))?;
    let keys = vault.keys();
    drop(vault);
    build_and_sign_with_keys(rng, plan, get_outs_response, fee_estimate, &keys, intent_json)
}
