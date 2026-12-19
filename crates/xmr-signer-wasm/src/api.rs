//! JSON-level pure functions behind the wasm exports (all u64 values are decimal strings on our
//! side of the API; monerod bodies keep monerod's own number encoding).

use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use curve25519_dalek::scalar::Scalar;
use zeroize::Zeroizing;
use xmr_core::journal::{Entry, Journal};
use xmr_core::l1::{self, TxOutput};
use xmr_core::monero::{MoneroKeys, Network};
use xmr_core::vault::{HotVault, SealedVault, VaultCredentials};

use crate::decoys::{DecoyRequest, OutputDistribution};
use crate::fee::{parse_fee_estimate, DEFAULT_MAX_FEE_PER_WEIGHT};
use crate::json::{dec_u64, hex32, hex8, malformed};
use crate::tx::{build_and_sign, build_and_sign_sweep, OwnedInput, PaymentKind, SignedTx, TxIntent};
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
    #[serde(default)]
    pub subaddress_index: Option<u32>,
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
            subaddress_index: self.subaddress_index,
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
    /// "thorchain" | "ptlc_lock" | "local_churn"
    kind: String,
    destination: String,
    #[serde(with = "dec_u64")]
    amount: u64,
    /// Required when kind == "local_churn" (account 0, minor >= 1).
    #[serde(default)]
    subaddress_index: Option<u32>,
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
    /// Public data of the destination output (PTLC lock: journal it before broadcasting).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_output: Option<OutputJson>,
}

/// A transaction output's public data, in the journal's `lock_output` shape.
#[derive(Debug, Clone, Serialize)]
pub struct OutputJson {
    pub tx_pubkey: String,
    #[serde(with = "dec_u64")]
    pub index_in_tx: u64,
    pub one_time_key: String,
    pub amount_xor: String,
    pub commitment: String,
    pub view_tag: Option<u8>,
}

impl From<TxOutput> for OutputJson {
    fn from(o: TxOutput) -> Self {
        Self {
            tx_pubkey: hex::encode(o.tx_pubkey),
            index_in_tx: o.index,
            one_time_key: hex::encode(o.one_time_key),
            amount_xor: hex::encode(o.amount_xor),
            commitment: hex::encode(o.commitment),
            view_tag: o.view_tag,
        }
    }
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
            payment_output: s.payment_output.map(OutputJson::from),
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
            "local_churn" => {
                let idx = i.subaddress_index.ok_or_else(|| malformed("local_churn requires subaddress_index"))?;
                PaymentKind::LocalChurn { subaddress_index: idx }
            }
            other => return Err(malformed(format!("unknown kind {other:?}"))),
        },
        destination: i.destination,
        amount: i.amount,
    };
    let fee_rate = fee_rate_for(fee_estimate, i.fee_priority, &i.max_fee_per_weight)?;
    let rings = request.select(get_outs_response)?;
    build_and_sign(rng, keys, &inputs, &rings, &intent, fee_rate).map(SignedJson::from)
}

fn fee_rate_for(fee_estimate: &str, priority: Option<u8>, max_fee_per_weight: &Option<String>) -> Result<monero_wallet::interface::FeeRate> {
    let cap = match max_fee_per_weight {
        Some(s) => crate::json::parse_u64(s)?,
        None => DEFAULT_MAX_FEE_PER_WEIGHT,
    };
    parse_fee_estimate(fee_estimate, priority.unwrap_or(2), cap)
}

fn unseal(sealed_hex: &str, pin: &str, sig_entropy: &[u8]) -> Result<HotVault> {
    let sealed = SealedVault::from_hex(sealed_hex).map_err(|e| Error::Vault(e.to_string()))?;
    let creds = VaultCredentials { pin: pin.as_bytes(), wallet_sig_entropy: sig_entropy, prf_secret: None };
    HotVault::unseal(&sealed, &creds).map_err(|e| Error::Vault(e.to_string()))
}

// ---------------------------------------------------------------- ptlc refund sweep

/// `{"network", "kind": "ptlc_refund_sweep", "swap_id", "s_b"?, "fee_priority"?, "max_fee_per_weight"?}`.
/// `s_b` is the counterparty's share read from the Refunded escrow (`revealed_secret`); empty
/// or absent means "use the share already journaled by `journalUpdate`".
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefundSweepIntentJson {
    network: String,
    kind: String,
    swap_id: String,
    #[serde(default)]
    s_b: String,
    #[serde(default)]
    fee_priority: Option<u8>,
    #[serde(default)]
    max_fee_per_weight: Option<String>,
}

/// The shared-wallet keys recovered for a refund sweep, and the lock output they open.
pub struct RecoveredLock {
    /// `(x = s_a + s_b, v_swap = v_a + v_b)`, checked against `P_swap` and the shared address.
    pub keys: MoneroKeys,
    pub network: Network,
    /// The lock output's amount (decrypted and commitment-checked with `v_swap`).
    pub amount: u64,
    /// One-time spend key of the lock output: `H_s(8·v_swap·R || i) + x`, verified against its key.
    pub one_time_secret: Zeroizing<Scalar>,
}

/// Opens the sealed journal with the vault's journal key, finds the swap, recovers the shared
/// wallet from our journaled share and `s_b_hex` (or the journaled revealed share), and scans
/// `lock` with `v_swap`. Refuses (before any signing) a share that does not open the
/// counterparty's spend point, a journal inconsistent with `P_swap` / the shared address, a
/// lock output other than the journaled one, and an amount other than the journaled one.
pub fn recover_refund_lock(vault: &HotVault, journal_blob_hex: &str, swap_id_hex: &str, s_b_hex: &str, lock: &TxOutput) -> Result<RecoveredLock> {
    let rec = |m: String| Error::Recovery(m);
    let blob = hex::decode(journal_blob_hex.trim()).map_err(|_| malformed("journal blob is not hex"))?;
    let journal = Journal::open(&blob, &vault.journal_key()).map_err(|e| rec(e.to_string()))?;
    let swap_id = hex32(swap_id_hex)?;
    let entry = match journal.get(&format!("ptlc:{}", hex::encode(swap_id))) {
        Some(Entry::Ptlc(p)) => p,
        _ => return Err(rec(format!("no xmr-ptlc journal entry for swap {swap_id_hex}"))),
    };
    let s_b = Zeroizing::new(if s_b_hex.is_empty() {
        entry.resume.revealed_secret.ok_or_else(|| rec("no s_b given and none journaled".into()))?
    } else {
        hex32(s_b_hex)?
    });
    let (keys, network) = entry.refund_keys(&s_b).map_err(|e| rec(format!("refund key recovery refused: {e}")))?;
    if let Some(j) = &entry.resume.lock_output {
        if j.one_time_key != hex::encode(lock.one_time_key) || j.tx_pubkey != hex::encode(lock.tx_pubkey) || j.index_in_tx != lock.index {
            return Err(rec("lock output differs from the journaled XMR lock".into()));
        }
    }
    let scanned = l1::scan_output(&keys.view, &keys.spend_pub(), lock).map_err(|e| rec(format!("lock output does not open with v_swap: {e}")))?;
    if entry.resume.amount_piconeros != 0 && scanned.amount != entry.resume.amount_piconeros {
        return Err(rec("lock output amount differs from the journaled amount".into()));
    }
    let one_time_secret = scanned.one_time_spend_key(&keys.spend).map_err(|e| rec(e.to_string()))?;
    Ok(RecoveredLock { keys, network, amount: scanned.amount, one_time_secret })
}

/// `ptlc_refund_sweep`: unseals the vault and the journal inside the call, recovers the shared
/// wallet (`x = s_a + s_b`, `v_swap = v_a + v_b`, both checked), then consumes the plan with the
/// one `/get_outs` response and sweeps the whole lock output (minus fee) to the vault's primary
/// address, self-verified exactly like every other intent. The plan must hold exactly the lock
/// output; a wrong `s_b` is refused before the `/get_outs` response is even read.
#[allow(clippy::too_many_arguments)]
pub fn refund_sweep_with_vault<R: RngCore + CryptoRng>(
    rng: &mut R,
    plan: DecoyPlan,
    get_outs_response: &str,
    fee_estimate: &str,
    sealed_hex: &str,
    pin: &str,
    sig_entropy: &[u8],
    journal_blob_hex: &str,
    intent_json: &str,
) -> Result<SignedJson> {
    let DecoyPlan { inputs, request } = plan;
    let i: RefundSweepIntentJson = serde_json::from_str(intent_json).map_err(|e| malformed(e.to_string()))?;
    if i.kind != "ptlc_refund_sweep" {
        return Err(malformed(format!("kind must be \"ptlc_refund_sweep\", got {:?}", i.kind)));
    }
    let net = network(&i.network)?;
    let [lock] = inputs.as_slice() else {
        return Err(malformed("a refund sweep spends exactly the one lock output"));
    };
    let vault = unseal(sealed_hex, pin, sig_entropy)?;
    let recovered = recover_refund_lock(&vault, journal_blob_hex, &i.swap_id, &i.s_b, &lock.output)?;
    if recovered.network != net {
        return Err(Error::Address("intent network differs from the shared address network".into()));
    }
    let vault_keys = vault.keys();
    drop(vault);
    let fee_rate = fee_rate_for(fee_estimate, i.fee_priority, &i.max_fee_per_weight)?;
    let rings = request.select(get_outs_response)?;
    build_and_sign_sweep(rng, &recovered.keys, &inputs, &rings, &vault_keys, net, fee_rate).map(SignedJson::from)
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
    let vault = unseal(sealed_hex, pin, sig_entropy)?;
    let keys = vault.keys();
    drop(vault);
    build_and_sign_with_keys(rng, plan, get_outs_response, fee_estimate, &keys, intent_json)
}
