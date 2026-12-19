//! Build + sign over synthetic rings, then parse the serialized tx back with monero-oxide and
//! verify everything independently of the signer's own self-check.

mod common;

use common::*;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use monero_wallet::ed25519::CompressedPoint;
use monero_wallet::ringct::bulletproofs::Bulletproof;
use monero_wallet::ringct::{RctPrunable, RctType};
use monero_wallet::transaction::{Input, NotPruned, Transaction};
use rand_core::OsRng;
use serde_json::{json, Value};
use xmr_core::l1;
use xmr_core::monero::{MoneroAddress, MoneroKeys, Network};
use xmr_core::vault::{HotVault, KdfParams, VaultCredentials};
use xmr_signer_wasm::api;
use xmr_signer_wasm::decoys::{DecoyRequest, Ring};
use xmr_signer_wasm::fee::{parse_fee_estimate, DEFAULT_MAX_FEE_PER_WEIGHT};
use xmr_signer_wasm::tx::{build_and_sign, OwnedInput, PaymentKind, SignedTx, TxIntent};
use xmr_signer_wasm::verify::verify_tx;
use xmr_signer_wasm::Error;

struct Built {
    vault: MoneroKeys,
    recipient: MoneroKeys,
    inputs: Vec<OwnedInput>,
    rings: Vec<Ring>,
    signed: SignedTx,
    amount: u64,
}

fn rings_for(seed: u64, inputs: &[OwnedInput]) -> Vec<Ring> {
    let node = MockNode::new(inputs);
    let req = DecoyRequest::new(&mut rng(seed), &distribution(), inputs.iter().map(OwnedInput::real).collect()).unwrap();
    let resp = node.get_outs(&req.get_outs_body(), |_, _| {});
    let rings = req.select(&resp).unwrap();
    assert_eq!(node.requests.get(), 1);
    rings
}

fn build(seed: u64, amounts: &[u64], kind: PaymentKind, network: Network, amount: u64) -> Built {
    let mut r = rng(seed);
    let vault = random_keys(&mut r);
    let recipient = random_keys(&mut r);
    let inputs: Vec<OwnedInput> = amounts
        .iter()
        .enumerate()
        .map(|(i, &a)| owned_output(&mut r, &vault, a, 25_000_000 + 1_234_567 * i as u64))
        .collect();
    let rings = rings_for(seed + 1, &inputs);
    let intent = TxIntent { network, kind, destination: recipient.address(network).to_base58(), amount };
    let fee = parse_fee_estimate(&fee_response(), 2, DEFAULT_MAX_FEE_PER_WEIGHT).unwrap();
    let signed = build_and_sign(&mut r, &vault, &inputs, &rings, &intent, fee).unwrap();
    Built { vault, recipient, inputs, rings, signed, amount }
}

/// Everything checked straight against monero-oxide types, not through `verify_tx`.
fn verify_independently(b: &Built) {
    let tx = Transaction::<NotPruned>::read(&mut b.signed.tx.as_slice()).unwrap();
    assert_eq!(tx.serialize(), b.signed.tx, "canonical round trip");
    assert_eq!(tx.hash(), b.signed.tx_hash);
    assert_eq!(tx.weight() as u64, b.signed.weight);
    let msg = tx.signature_hash().unwrap();
    let Transaction::V2 { prefix, proofs: Some(proofs) } = &tx else { panic!("not v2") };
    assert_eq!(proofs.rct_type(), RctType::ClsagBulletproofPlus);
    assert_eq!(proofs.base.fee, b.signed.fee);
    let RctPrunable::Clsag { clsags, pseudo_outs, bulletproof } = &proofs.prunable else { panic!("not clsag") };
    assert_eq!(prefix.inputs.len(), b.inputs.len());

    // CLSAG per input, against the ring whose offsets the input carries
    for (i, input) in prefix.inputs.iter().enumerate() {
        let Input::ToKey { key_offsets, key_image, .. } = input else { panic!() };
        assert_eq!(key_offsets.len(), 16);
        let mut acc = 0;
        let positions: Vec<u64> = key_offsets.iter().map(|o| { acc += o; acc }).collect();
        let ring = b.rings.iter().find(|r| r.positions == positions).expect("ring in tx is a selected ring");
        let members = ring.members.iter().map(|[k, c]| [CompressedPoint::from(*k), CompressedPoint::from(*c)]).collect();
        clsags[i].verify(members, key_image, &pseudo_outs[i], &msg).expect("CLSAG verifies");
    }

    // Bulletproofs+
    assert!(matches!(bulletproof, Bulletproof::Plus(_)));
    assert!(bulletproof.verify(&mut OsRng, &proofs.base.commitments), "BP+ verifies");

    // balance: sum(pseudo_outs) == sum(outPk) + fee*H
    let dec = |c: &CompressedPoint| -> EdwardsPoint { c.decompress().unwrap().into() };
    let lhs: EdwardsPoint = pseudo_outs.iter().map(dec).sum();
    let rhs: EdwardsPoint = proofs.base.commitments.iter().map(dec).sum::<EdwardsPoint>() + l1::h_point() * Scalar::from(proofs.base.fee);
    assert_eq!(lhs, rhs, "commitment balance");

    // key images == xmr-core key_image(x_out, P_out) for every real input
    let mut expected: Vec<[u8; 32]> = b
        .inputs
        .iter()
        .map(|inp| {
            let s = l1::scan_output(&b.vault.view, &b.vault.spend_pub(), &inp.output).unwrap();
            let x = s.one_time_spend_key(&b.vault.spend).unwrap();
            let p = xmr_core::crypto::decode_point(&inp.output.one_time_key).unwrap();
            xmr_core::crypto::key_image(&x, &p).compress().to_bytes()
        })
        .collect();
    let mut got: Vec<[u8; 32]> = prefix
        .inputs
        .iter()
        .map(|i| match i { Input::ToKey { key_image, .. } => key_image.to_bytes(), _ => panic!() })
        .collect();
    assert_eq!(got, b.signed.key_images);
    expected.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, expected);

    // recipient scans exactly one output with xmr-core L1 (view tag + amount + commitment);
    // the vault scans exactly one (change) with the remainder
    let v = verify_tx(&mut OsRng, &b.signed.tx, &b.rings).unwrap();
    assert_eq!(v.outputs.len(), 2);
    let mine: Vec<_> = v.outputs.iter().filter_map(|o| l1::scan_output(&b.recipient.view, &b.recipient.spend_pub(), o).ok()).collect();
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].amount, b.amount, "exact piconeros to the recipient");
    assert!(mine[0].output.view_tag.is_some());
    let change: Vec<_> = v.outputs.iter().filter_map(|o| l1::scan_output(&b.vault.view, &b.vault.spend_pub(), o).ok()).collect();
    assert_eq!(change.len(), 1);
    let total_in: u64 = b.inputs.iter().map(|i| l1::scan_output(&b.vault.view, &b.vault.spend_pub(), &i.output).unwrap().amount).sum();
    assert_eq!(change[0].amount, total_in - b.amount - b.signed.fee);
    assert_eq!(change[0].amount, b.signed.change);
}

#[test]
fn thorchain_payment_single_input_verifies() {
    let b = build(1, &[2_000_000_000_000], PaymentKind::Thorchain, Network::Mainnet, 1_234_567_890_123);
    verify_independently(&b);
    // fee sanity: 80_000 pico/weight tier, ring-16 1-in/2-out is ~1.5k weight
    assert!(b.signed.fee > 50_000_000 && b.signed.fee < 500_000_000, "fee {}", b.signed.fee);
}

#[test]
fn ptlc_lock_two_inputs_verifies() {
    let b = build(2, &[700_000_000_000, 900_000_000_000], PaymentKind::PtlcLock, Network::Mainnet, 1_500_000_000_000);
    verify_independently(&b);
}

#[test]
fn ptlc_lock_on_stagenet_verifies() {
    let b = build(3, &[50_000_000_000], PaymentKind::PtlcLock, Network::Stagenet, 10_000_000_000);
    verify_independently(&b);
}

#[test]
fn tampered_signature_or_proof_is_rejected() {
    let b = build(4, &[2_000_000_000_000], PaymentKind::Thorchain, Network::Mainnet, 1_000_000_000_000);
    // flip one bit in the CLSAG c1 / BP+ region: the last 32 bytes are the pseudo-out, the bytes
    // before them are CLSAG D, c1, s[15]
    let mut bad = b.signed.tx.clone();
    let n = bad.len();
    bad[n - 32 - 32 - 32 - 5] ^= 1;
    assert!(verify_tx(&mut OsRng, &bad, &b.rings).is_err());
    // wrong ring member
    let mut rings = b.rings.clone();
    let (k, c) = decoy_member(1);
    let pos = (usize::from(rings[0].real_index) + 1) % 16;
    rings[0].members[pos] = [k, c];
    assert_eq!(verify_tx(&mut OsRng, &b.signed.tx, &rings).unwrap_err(), Error::Verify("CLSAG"));
}

#[test]
fn rejects_bad_destinations_and_foreign_inputs() {
    let mut r = rng(5);
    let vault = random_keys(&mut r);
    let other = random_keys(&mut r);
    let inputs = vec![owned_output(&mut r, &vault, 2_000_000_000_000, 25_000_000)];
    let fee = parse_fee_estimate(&fee_response(), 2, DEFAULT_MAX_FEE_PER_WEIGHT).unwrap();

    // THORChain inbound must be mainnet
    let rings = rings_for(6, &inputs);
    let stagenet = TxIntent {
        network: Network::Stagenet,
        kind: PaymentKind::Thorchain,
        destination: other.address(Network::Stagenet).to_base58(),
        amount: 1,
    };
    assert!(matches!(build_and_sign(&mut r, &vault, &inputs, &rings, &stagenet, fee), Err(Error::Address(_))));
    // subaddress / integrated destinations are refused by xmr-core's THORChain parser
    let sub = xmr_core::monero::ParsedAddress {
        network: Network::Mainnet,
        kind: xmr_core::monero::AddressType::Subaddress,
        spend_pub: other.spend_pub().compress().to_bytes(),
        view_pub: other.view_pub().compress().to_bytes(),
        payment_id: None,
    };
    let subaddr = TxIntent { network: Network::Mainnet, kind: PaymentKind::Thorchain, destination: sub.to_base58(), amount: 1 };
    assert!(matches!(build_and_sign(&mut r, &vault, &inputs, &rings, &subaddr, fee), Err(Error::Address(_))));

    // an input the vault doesn't own is refused before signing
    let foreign = vec![owned_output(&mut r, &other, 2_000_000_000_000, 25_000_000)];
    let foreign_rings = rings_for(7, &foreign);
    let intent = TxIntent {
        network: Network::Mainnet,
        kind: PaymentKind::Thorchain,
        destination: MoneroAddress::from_points(Network::Mainnet, &other.spend_pub(), &other.view_pub()).to_base58(),
        amount: 1,
    };
    assert!(matches!(build_and_sign(&mut r, &vault, &foreign, &foreign_rings, &intent, fee), Err(Error::Ownership(_))));

    // not enough funds
    let too_much = TxIntent { amount: 2_000_000_000_000, ..intent.clone() };
    assert!(matches!(build_and_sign(&mut r, &vault, &inputs, &rings, &too_much, fee), Err(Error::Send(_))));
}

fn input_json(i: &OwnedInput) -> Value {
    json!({
        "tx_pubkey": hex::encode(i.output.tx_pubkey),
        "index_in_tx": i.output.index.to_string(),
        "one_time_key": hex::encode(i.output.one_time_key),
        "amount_xor": hex::encode(i.output.amount_xor),
        "commitment": hex::encode(i.output.commitment),
        "view_tag": i.output.view_tag,
        "global_index": i.global_index.to_string(),
        "height": i.output.height.to_string(),
    })
}

#[test]
fn json_api_with_sealed_vault_end_to_end() {
    let mut r = rng(8);
    let vault = HotVault::generate(&mut r);
    let pin = "4831";
    let sig = b"wallet-signature-entropy";
    let creds = VaultCredentials { pin: pin.as_bytes(), wallet_sig_entropy: sig, prf_secret: None };
    let sealed = vault.seal(&creds, KdfParams::insecure_low_cost_for_tests(), &mut r).unwrap().to_hex();
    let keys = vault.keys();
    let input = owned_output(&mut r, &keys, 3_000_000_000_000, 24_000_000);
    let recipient = random_keys(&mut r);

    let req = json!({"inputs": [input_json(&input)], "distribution": distribution_response()}).to_string();
    let plan = api::decoy_plan(&mut r, &req).unwrap();
    assert_eq!(plan.indices().len(), 75);
    let node = MockNode::new(&[input]);
    let resp = node.get_outs(&plan.get_outs_body(), |_, _| {});
    let intent = json!({
        "network": "mainnet", "kind": "thorchain",
        "destination": recipient.address(Network::Mainnet).to_base58(),
        "amount": "1000000000000", "fee_priority": 1
    })
    .to_string();
    let out = api::build_and_sign_with_vault(&mut r, plan, &resp, &fee_response(), &sealed, pin, sig, &intent).unwrap();
    assert_eq!(node.requests.get(), 1);
    let v: Value = serde_json::to_value(&out).unwrap();
    assert!(v["fee"].is_string() && v["weight"].is_string() && v["change"].is_string());
    assert_eq!(v["key_images"].as_array().unwrap().len(), 1);
    let raw = hex::decode(&out.tx_hex).unwrap();
    let tx = Transaction::<NotPruned>::read(&mut raw.as_slice()).unwrap();
    assert_eq!(hex::encode(tx.hash()), out.tx_hash);

    // wrong PIN never reaches signing
    let plan = api::decoy_plan(&mut r, &req).unwrap();
    let resp = node.get_outs(&plan.get_outs_body(), |_, _| {});
    let err = api::build_and_sign_with_vault(&mut r, plan, &resp, &fee_response(), &sealed, "0000", sig, &intent).unwrap_err();
    assert!(matches!(err, Error::Vault(_)));
}
