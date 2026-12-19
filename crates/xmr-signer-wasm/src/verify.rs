//! Independent re-verification of a serialized transaction with the library's parsers and
//! verifiers: canonical round-trip, CLSAG per input against the known rings, Bulletproofs+ over
//! the output commitments, and the RingCT balance `sum(pseudo_outs) == sum(outPk) + fee*H`.
//! `build_and_sign` runs this before returning anything, so a tx that fails never leaves WASM.

use std::collections::HashSet;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use monero_wallet::ed25519::CompressedPoint;
use monero_wallet::extra::Extra;
use monero_wallet::ringct::bulletproofs::Bulletproof;
use monero_wallet::ringct::{EncryptedAmount, RctPrunable, RctType};
use monero_wallet::transaction::{Input, NotPruned, Transaction};
use rand_core::{CryptoRng, RngCore};
use xmr_core::l1::{self, TxOutput};

use crate::decoys::Ring;
use crate::{Error, Result};

/// What a verified transaction commits to.
#[derive(Debug, Clone)]
pub struct VerifiedTx {
    pub tx_hash: [u8; 32],
    pub key_images: Vec<[u8; 32]>,
    pub fee: u64,
    pub weight: usize,
    /// Outputs in the xmr-core scanning shape (height unknown = 0).
    pub outputs: Vec<TxOutput>,
}

fn point(c: &CompressedPoint, what: &'static str) -> Result<EdwardsPoint> {
    c.decompress().map(|p| p.into()).ok_or(Error::Verify(what))
}

/// Parses `raw` and verifies every proof. Each tx input must use one of `rings` (matched by its
/// ring positions, since the library orders inputs by key image); key images are in tx order.
pub fn verify_tx<R: RngCore + CryptoRng>(rng: &mut R, raw: &[u8], rings: &[Ring]) -> Result<VerifiedTx> {
    let mut reader = raw;
    let tx = Transaction::<NotPruned>::read(&mut reader).map_err(|_| Error::Verify("unparseable transaction"))?;
    if !reader.is_empty() || tx.serialize() != raw {
        return Err(Error::Verify("non-canonical serialization"));
    }
    let msg = tx.signature_hash().ok_or(Error::Verify("no signature hash"))?;
    let Transaction::V2 { prefix, proofs: Some(proofs) } = &tx else {
        return Err(Error::Verify("not a RingCT v2 transaction"));
    };
    if proofs.rct_type() != RctType::ClsagBulletproofPlus {
        return Err(Error::Verify("not CLSAG + Bulletproofs+"));
    }
    let RctPrunable::Clsag { clsags, pseudo_outs, bulletproof } = &proofs.prunable else {
        return Err(Error::Verify("not CLSAG"));
    };
    if prefix.inputs.len() != rings.len() || clsags.len() != rings.len() || pseudo_outs.len() != rings.len() {
        return Err(Error::Verify("input count mismatch"));
    }

    let mut key_images = Vec::with_capacity(rings.len());
    let mut seen = HashSet::new();
    let mut used = vec![false; rings.len()];
    for (i, input) in prefix.inputs.iter().enumerate() {
        let Input::ToKey { amount, key_offsets, key_image } = input else {
            return Err(Error::Verify("coinbase input"));
        };
        if amount.unwrap_or(0) != 0 {
            return Err(Error::Verify("non-rct input"));
        }
        let mut pos = 0u64;
        let positions: Vec<u64> = key_offsets
            .iter()
            .map(|o| {
                pos += o;
                pos
            })
            .collect();
        let r = (0..rings.len())
            .find(|&r| !used[r] && rings[r].positions == positions)
            .ok_or(Error::Verify("input ring is not one of the selected rings"))?;
        used[r] = true;
        let ring = &rings[r];
        let ki = point(key_image, "key image encoding")?;
        if ki.is_identity() || !ki.is_torsion_free() || !seen.insert(key_image.to_bytes()) {
            return Err(Error::Verify("invalid or duplicate key image"));
        }
        let members = ring.members.iter().map(|[k, c]| [CompressedPoint::from(*k), CompressedPoint::from(*c)]).collect();
        clsags[i].verify(members, key_image, &pseudo_outs[i], &msg).map_err(|_| Error::Verify("CLSAG"))?;
        key_images.push(key_image.to_bytes());
    }

    if !matches!(bulletproof, Bulletproof::Plus(_)) || !bulletproof.verify(rng, &proofs.base.commitments) {
        return Err(Error::Verify("Bulletproofs+"));
    }

    let mut lhs = EdwardsPoint::default();
    for p in pseudo_outs {
        lhs += point(p, "pseudo-out encoding")?;
    }
    let mut rhs = l1::h_point() * Scalar::from(proofs.base.fee);
    for c in &proofs.base.commitments {
        rhs += point(c, "commitment encoding")?;
    }
    if lhs != rhs {
        return Err(Error::Verify("commitment balance"));
    }

    let extra = Extra::read(&mut prefix.extra.as_slice()).map_err(|_| Error::Verify("extra"))?;
    let (keys, additional) = extra.keys().ok_or(Error::Verify("no tx public key"))?;
    if additional.is_some() || keys.is_empty() {
        return Err(Error::Verify("unexpected additional tx keys"));
    }
    let tx_pubkey = keys[0].compress().to_bytes();
    if prefix.outputs.len() != proofs.base.commitments.len() || prefix.outputs.len() != proofs.base.encrypted_amounts.len() {
        return Err(Error::Verify("output count mismatch"));
    }
    let mut outputs = Vec::with_capacity(prefix.outputs.len());
    for (i, out) in prefix.outputs.iter().enumerate() {
        let EncryptedAmount::Compact { amount } = proofs.base.encrypted_amounts[i] else {
            return Err(Error::Verify("non-compact amount"));
        };
        outputs.push(TxOutput {
            tx_pubkey,
            index: i as u64,
            one_time_key: out.key.to_bytes(),
            amount_xor: amount,
            commitment: proofs.base.commitments[i].to_bytes(),
            height: 0,
            view_tag: out.view_tag,
        });
    }

    Ok(VerifiedTx { tx_hash: tx.hash(), key_images, fee: proofs.base.fee, weight: tx.weight(), outputs })
}
