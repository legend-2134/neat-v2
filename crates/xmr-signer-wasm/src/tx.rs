//! Transaction construction + signing through monero-wallet's `SignableTransaction`
//! (RingCT type 6: CLSAG + Bulletproofs+, ring size 16).
//!
//! Inputs are the on-chain outputs as xmr-core's L1 scanner sees them. They are re-scanned here
//! with the vault keys (ownership, amount, exact commitment) and the key offset is derived inside
//! the signer, so the caller never handles masks or one-time keys' secrets.

use monero_wallet::address::{AddressType, MoneroAddress as OxAddress, Network as OxNetwork};
use monero_wallet::ed25519::{Commitment, Point, Scalar as OxScalar};
use monero_wallet::interface::FeeRate;
use monero_wallet::ringct::clsag::Decoys;
use monero_wallet::ringct::RctType;
use monero_wallet::send::{Change, SignableTransaction};
use monero_wallet::{OutputWithDecoys, ViewPair};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use xmr_core::l1::{self, TxOutput};
use xmr_core::monero::{parse_thorchain_destination, MoneroAddress, MoneroKeys, Network};

use crate::decoys::{RealOutput, Ring};
use crate::verify::verify_tx;
use crate::{Error, Result};

/// An output the vault owns, as found on chain, plus its global rct index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnedInput {
    pub output: TxOutput,
    pub global_index: u64,
}

impl OwnedInput {
    /// The public facts the decoy step checks the node's answer against.
    pub fn real(&self) -> RealOutput {
        RealOutput {
            global_index: self.global_index,
            key: self.output.one_time_key,
            commitment: self.output.commitment,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentKind {
    /// Memoless THORChain inbound: exact amount to a fresh standard MAINNET address.
    Thorchain,
    /// xmr-ptlc lock: exact amount to the shared (P_swap, V_swap) standard address.
    PtlcLock,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIntent {
    pub network: Network,
    pub kind: PaymentKind,
    pub destination: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTx {
    pub tx: Vec<u8>,
    pub tx_hash: [u8; 32],
    pub key_images: Vec<[u8; 32]>,
    pub fee: u64,
    pub weight: u64,
    pub change: u64,
}

/// Validated destination for the intent.
pub fn destination(intent: &TxIntent) -> Result<MoneroAddress> {
    let addr = match intent.kind {
        PaymentKind::Thorchain => {
            let a = parse_thorchain_destination(&intent.destination).map_err(|e| Error::Address(e.to_string()))?;
            if a.network != Network::Mainnet || intent.network != Network::Mainnet {
                return Err(Error::Address("THORChain inbound must be a mainnet standard address".into()));
            }
            a
        }
        PaymentKind::PtlcLock => {
            let a = MoneroAddress::from_base58(&intent.destination).map_err(|e| Error::Address(e.to_string()))?;
            if a.network != intent.network {
                return Err(Error::Address("shared address is on a different network".into()));
            }
            a
        }
    };
    if intent.amount == 0 {
        return Err(Error::Send("zero amount".into()));
    }
    Ok(addr)
}

fn ox_network(n: Network) -> OxNetwork {
    match n {
        Network::Mainnet => OxNetwork::Mainnet,
        Network::Stagenet => OxNetwork::Stagenet,
        Network::Testnet => OxNetwork::Testnet,
    }
}

fn ox_address(a: &MoneroAddress) -> Result<OxAddress> {
    let spend = a.spend_point().map_err(|e| Error::Address(e.to_string()))?;
    let view = a.view_point().map_err(|e| Error::Address(e.to_string()))?;
    Ok(OxAddress::new(ox_network(a.network), AddressType::Legacy, Point::from(spend), Point::from(view)))
}

/// Secret per-input material, wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct Spendable {
    amount: u64,
    serialized: Vec<u8>,
}

/// Re-scans `input` with the vault keys and serializes it with its ring into monero-wallet's
/// `OutputWithDecoys` encoding (`key || key_offset || mask || amount || decoys`).
fn spendable(keys: &MoneroKeys, input: &OwnedInput, ring: &Ring) -> Result<Spendable> {
    let scanned = l1::scan_output(&keys.view, &keys.spend_pub(), &input.output)
        .map_err(|e| Error::Ownership(format!("output {}: {e}", input.global_index)))?;
    let x = scanned
        .one_time_spend_key(&keys.spend)
        .map_err(|e| Error::Ownership(format!("output {}: {e}", input.global_index)))?;
    let key_offset = Zeroizing::new(*x - *keys.spend);

    let real = ring.members.get(usize::from(ring.real_index)).ok_or(Error::Send("bad ring".into()))?;
    if ring.positions.get(usize::from(ring.real_index)) != Some(&input.global_index)
        || real[0] != input.output.one_time_key
        || real[1] != input.output.commitment
    {
        return Err(Error::Send("ring does not contain this input at its signer index".into()));
    }
    let decode = |b: &[u8; 32]| xmr_core::crypto::decode_point(b).map(Point::from).ok_or(Error::Send("ring point".into()));
    let mut offsets = Vec::with_capacity(ring.positions.len());
    let mut prev = 0;
    for (i, &p) in ring.positions.iter().enumerate() {
        offsets.push(if i == 0 { p } else { p - prev });
        prev = p;
    }
    let members = ring.members.iter().map(|[k, c]| Ok([decode(k)?, decode(c)?])).collect::<Result<Vec<_>>>()?;
    let decoys = Decoys::new(offsets, ring.real_index, members).ok_or(Error::Send("invalid ring".into()))?;

    let mut serialized = Vec::with_capacity(32 + 32 + 40 + 1100);
    serialized.extend_from_slice(&input.output.one_time_key);
    Zeroizing::new(OxScalar::from(*key_offset)).write(&mut serialized).expect("vec write");
    Commitment::new(OxScalar::from(*scanned.mask), scanned.amount).write(&mut serialized).expect("vec write");
    decoys.write(&mut serialized).expect("vec write");
    Ok(Spendable { amount: scanned.amount, serialized })
}

/// Builds, signs and self-verifies the transaction. Inputs and rings are index-aligned.
pub fn build_and_sign<R: RngCore + CryptoRng>(
    rng: &mut R,
    keys: &MoneroKeys,
    inputs: &[OwnedInput],
    rings: &[Ring],
    intent: &TxIntent,
    fee_rate: FeeRate,
) -> Result<SignedTx> {
    if inputs.is_empty() || inputs.len() != rings.len() {
        return Err(Error::Send("inputs and rings must be non-empty and aligned".into()));
    }
    let dest = destination(intent)?;
    let own = keys.address(intent.network);
    if dest.spend_pub == own.spend_pub {
        return Err(Error::Address("destination is this vault".into()));
    }

    let mut total_in: u64 = 0;
    let mut owd = Vec::with_capacity(inputs.len());
    for (input, ring) in inputs.iter().zip(rings) {
        let s = spendable(keys, input, ring)?;
        total_in = total_in.checked_add(s.amount).ok_or(Error::Send("input sum overflows".into()))?;
        owd.push(
            OutputWithDecoys::read(&mut s.serialized.as_slice())
                .map_err(|e| Error::Send(format!("output encoding: {e}")))?,
        );
    }

    // Seeds the library's tx keys; fresh per signing so a rebuilt tx over the same inputs never
    // reuses ephemeral secrets (see `SignableTransaction::new` docs).
    let mut ovk = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(ovk.as_mut());
    let view_pair = ViewPair::new(Point::from(keys.spend_pub()), Zeroizing::new(OxScalar::from(*keys.view)))
        .map_err(|e| Error::Send(e.to_string()))?;
    let signable = SignableTransaction::new(
        RctType::ClsagBulletproofPlus,
        ovk,
        owd,
        vec![(ox_address(&dest)?, intent.amount)],
        Change::new(view_pair, None),
        vec![],
        fee_rate,
    )
    .map_err(|e| Error::Send(e.to_string()))?;
    let spend = Zeroizing::new(OxScalar::from(*keys.spend));
    let tx = signable.sign(rng, &spend).map_err(|e| Error::Send(e.to_string()))?;
    let raw = tx.serialize();

    // Fail closed: nothing leaves unless the library's own verifiers accept it.
    let v = verify_tx(rng, &raw, rings)?;
    if v.outputs.len() != 2 {
        return Err(Error::Verify("expected payment + change"));
    }
    let mut change = None;
    for out in &v.outputs {
        if let Ok(s) = l1::scan_output(&keys.view, &keys.spend_pub(), out) {
            if change.replace(s.amount).is_some() {
                return Err(Error::Verify("more than one change output"));
            }
        }
    }
    let change = change.ok_or(Error::Verify("change output not scannable by the vault"))?;
    let expected = total_in
        .checked_sub(intent.amount)
        .and_then(|r| r.checked_sub(v.fee))
        .ok_or(Error::Verify("amounts underflow"))?;
    if change != expected {
        return Err(Error::Verify("change amount != inputs - payment - fee"));
    }
    if fee_rate.calculate_fee_from_weight(v.weight as u64) != u128::from(v.fee) {
        return Err(Error::Verify("fee does not match weight * rate"));
    }
    // key images must match xmr-core's independent derivation (x_out * H_p(P_out)); the library
    // orders inputs by key image, so compare as sets
    let mut expected_kis = Vec::with_capacity(inputs.len());
    for input in inputs {
        let scanned = l1::scan_output(&keys.view, &keys.spend_pub(), &input.output)
            .map_err(|e| Error::Ownership(e.to_string()))?;
        let x = scanned.one_time_spend_key(&keys.spend).map_err(|e| Error::Ownership(e.to_string()))?;
        let p = xmr_core::crypto::decode_point(&input.output.one_time_key).ok_or(Error::Verify("input key"))?;
        expected_kis.push(xmr_core::crypto::key_image(&x, &p).compress().to_bytes());
    }
    let mut got = v.key_images.clone();
    got.sort_unstable();
    expected_kis.sort_unstable();
    if got != expected_kis {
        return Err(Error::Verify("key images differ from xmr-core derivation"));
    }

    Ok(SignedTx {
        tx: raw,
        tx_hash: v.tx_hash,
        key_images: v.key_images,
        fee: v.fee,
        weight: v.weight as u64,
        change,
    })
}
