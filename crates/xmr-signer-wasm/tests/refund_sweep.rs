//! `ptlc_refund_sweep`: a lock output paid to a real `P_swap` (two PoK-handshake parties) is swept
//! back to Alice's vault with the key recovered from the sealed journal + Bob's revealed `s_b`,
//! then verified independently with monero-oxide (CLSAG, BP+, balance, key image).

mod common;

use common::*;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use monero_wallet::ed25519::CompressedPoint;
use monero_wallet::ringct::bulletproofs::Bulletproof;
use monero_wallet::ringct::{RctPrunable, RctType};
use monero_wallet::transaction::{Input, NotPruned, Transaction};
use rand_chacha::ChaCha20Rng;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use xmr_core::journal::{Entry, Journal, LockOutput, PtlcEntry, PtlcResume, SwapStatus};
use xmr_core::l1;
use xmr_core::monero::{MoneroAddress, Network};
use xmr_core::pok::Role;
use xmr_core::swap::PartyKeys;
use xmr_core::vault::{HotVault, KdfParams, VaultCredentials};
use xmr_signer_wasm::api;
use xmr_signer_wasm::decoys::DecoyRequest;
use xmr_signer_wasm::fee::{parse_fee_estimate, DEFAULT_MAX_FEE_PER_WEIGHT};
use xmr_signer_wasm::tx::{build_and_sign_sweep, OwnedInput};
use xmr_signer_wasm::verify::verify_tx;
use xmr_signer_wasm::Error;

const PIN: &str = "583920";
const SWAP_ID: [u8; 32] = [0x5a; 32];
const AMOUNT: u64 = 1_250_000_000_000;

struct World {
    vault: HotVault,
    sealed: String,
    entry: PtlcEntry,
    s_b: [u8; 32],
    lock: OwnedInput,
    journal_hex: String,
}

fn world(seed: u64, journal_lock: bool) -> World {
    let mut r: ChaCha20Rng = rng(seed);
    let vault = HotVault::generate(&mut r);
    let creds = VaultCredentials { pin: PIN.as_bytes(), wallet_sig_entropy: b"", prf_secret: None };
    let sealed = vault.seal(&creds, KdfParams::insecure_low_cost_for_tests(), &mut r).unwrap().to_hex();
    let alice = PartyKeys::generate(Role::Alice, &mut OsRng);
    let bob = PartyKeys::generate(Role::Bob, &mut OsRng);
    let p_swap = EdwardsPoint::mul_base(&alice.spend_share()) + EdwardsPoint::mul_base(&bob.spend_share());
    let v_swap = *alice.view_share() + *bob.view_share();
    let v_pub = EdwardsPoint::mul_base(&v_swap);
    let shared = MoneroAddress::from_points(Network::Mainnet, &p_swap, &v_pub);

    // Alice's XMR lock: one output to (P_swap, V_swap), created with xmr-core's sender code.
    let mut wide = [0u8; 64];
    r.fill_bytes(&mut wide);
    let tx_secret = Scalar::from_bytes_mod_order_wide(&wide);
    let global_index = 26_000_042;
    let height = distribution().height_of(global_index).unwrap();
    let output = l1::create_output(&tx_secret, &p_swap, &v_pub, 0, AMOUNT, height);
    let lock = OwnedInput { output, global_index, subaddress_index: None };

    let mut resume = PtlcResume::default();
    resume.local_sol = "Alice1111111111111111111111111111111111111".into();
    resume.v_counterparty = bob.view_share().to_bytes();
    resume.counterparty_spend_pub = bob.spend_pub();
    resume.p_swap = p_swap.compress().to_bytes();
    resume.shared_address = shared.to_base58();
    resume.amount_piconeros = AMOUNT;
    resume.step = "xmr_locked".into();
    resume.xmr_lock_tx_hash = "ee".repeat(32);
    if journal_lock {
        resume.lock_output = Some(LockOutput {
            tx_pubkey: hex::encode(output.tx_pubkey),
            index_in_tx: output.index,
            one_time_key: hex::encode(output.one_time_key),
            amount_xor: hex::encode(output.amount_xor),
            commitment: hex::encode(output.commitment),
            view_tag: output.view_tag,
        });
    }
    let entry = PtlcEntry {
        swap_id: SWAP_ID,
        role: "alice".into(),
        s_local: alice.spend_share().to_bytes(),
        v_local: alice.view_share().to_bytes(),
        pda: "Pda".into(),
        counterparty_sol: "Bob".into(),
        t1_cancel_start: 1,
        t1_claim_reveal_end: 2,
        t2_slash_start: 3,
        status: SwapStatus::Broadcast,
        resume,
    };
    let mut j = Journal::new();
    let blob = j.record_before_broadcast(Entry::Ptlc(entry.clone()), &vault.journal_key(), &mut r).unwrap();
    World { vault, sealed, entry, s_b: bob.spend_share().to_bytes(), lock, journal_hex: hex::encode(blob) }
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

fn intent(s_b: &str) -> String {
    json!({"network": "mainnet", "kind": "ptlc_refund_sweep", "swap_id": hex::encode(SWAP_ID), "s_b": s_b}).to_string()
}

fn plan_for(r: &mut ChaCha20Rng, inputs: &[OwnedInput]) -> api::DecoyPlan {
    let req = json!({"inputs": inputs.iter().map(input_json).collect::<Vec<_>>(), "distribution": distribution_response()}).to_string();
    api::decoy_plan(r, &req).unwrap()
}

#[test]
fn recovered_key_opens_the_lock_output() {
    let w = world(31, true);
    let rec = api::recover_refund_lock(&w.vault, &w.journal_hex, &hex::encode(SWAP_ID), &hex::encode(w.s_b), &w.lock.output).unwrap();
    assert_eq!(rec.amount, AMOUNT);
    assert_eq!(rec.network, Network::Mainnet);
    assert_eq!(EdwardsPoint::mul_base(&rec.one_time_secret).compress().to_bytes(), w.lock.output.one_time_key);
    assert_eq!(rec.keys.spend_pub().compress().to_bytes(), w.entry.resume.p_swap);
    assert_eq!(rec.keys.address(Network::Mainnet).to_base58(), w.entry.resume.shared_address);
}

#[test]
fn json_sweep_end_to_end_pays_the_vault_and_verifies_with_monero_oxide() {
    let w = world(32, true);
    let mut r = rng(33);
    let plan = plan_for(&mut r, &[w.lock]);
    assert_eq!(plan.indices().len(), 75);
    let node = MockNode::new(&[w.lock]);
    let resp = node.get_outs(&plan.get_outs_body(), |_, _| {});
    let out = api::refund_sweep_with_vault(&mut r, plan, &resp, &fee_response(), &w.sealed, PIN, b"", &w.journal_hex, &intent(&hex::encode(w.s_b))).unwrap();
    assert_eq!(node.requests.get(), 1, "exactly one get_outs");
    assert!(out.payment_output.is_none());
    let fee: u64 = out.fee;
    assert!(fee > 10_000_000 && fee < 500_000_000, "fee {fee}");
    assert_eq!(out.change, AMOUNT - fee, "whole lock output minus fee");

    let raw = hex::decode(&out.tx_hex).unwrap();
    let tx = Transaction::<NotPruned>::read(&mut raw.as_slice()).unwrap();
    assert_eq!(tx.serialize(), raw);
    assert_eq!(hex::encode(tx.hash()), out.tx_hash);
    let Transaction::V2 { prefix, proofs: Some(proofs) } = &tx else { panic!("not v2") };
    assert_eq!(proofs.rct_type(), RctType::ClsagBulletproofPlus);
    assert_eq!(prefix.inputs.len(), 1);
    assert_eq!(prefix.outputs.len(), 2);
    // Key image = x_out · H_p(P_out) with the recovered one-time key.
    let rec = api::recover_refund_lock(&w.vault, &w.journal_hex, &hex::encode(SWAP_ID), &hex::encode(w.s_b), &w.lock.output).unwrap();
    let p = xmr_core::crypto::decode_point(&w.lock.output.one_time_key).unwrap();
    let ki = xmr_core::crypto::key_image(&rec.one_time_secret, &p).compress().to_bytes();
    let Input::ToKey { key_image, .. } = &prefix.inputs[0] else { panic!() };
    assert_eq!(key_image.to_bytes(), ki);
    assert_eq!(out.key_images, vec![hex::encode(ki)]);
    // Both outputs belong to the vault's primary address and sum to lock - fee.
    let keys = w.vault.keys();
    let tx_pub = {
        let extra = monero_wallet::extra::Extra::read(&mut prefix.extra.as_slice()).unwrap();
        extra.keys().unwrap().0[0].compress().to_bytes()
    };
    let mut got = 0u64;
    for (i, o) in prefix.outputs.iter().enumerate() {
        let monero_wallet::ringct::EncryptedAmount::Compact { amount } = proofs.base.encrypted_amounts[i] else { panic!() };
        let txo = l1::TxOutput { tx_pubkey: tx_pub, index: i as u64, one_time_key: o.key.to_bytes(), amount_xor: amount, commitment: proofs.base.commitments[i].to_bytes(), height: 0, view_tag: o.view_tag };
        got += l1::scan_output(&keys.view, &keys.spend_pub(), &txo).unwrap().amount;
    }
    assert_eq!(got, AMOUNT - fee);

    // s_b already journaled (journalUpdate after reading the escrow) works with an empty s_b.
    let mut e2 = w.entry.clone();
    e2.resume.revealed_secret = Some(w.s_b);
    let mut j = Journal::new();
    let blob = hex::encode(j.record_before_broadcast(Entry::Ptlc(e2), &w.vault.journal_key(), &mut r).unwrap());
    let plan = plan_for(&mut r, &[w.lock]);
    let resp = node.get_outs(&plan.get_outs_body(), |_, _| {});
    assert!(api::refund_sweep_with_vault(&mut r, plan, &resp, &fee_response(), &w.sealed, PIN, b"", &blob, &intent("")).is_ok());
}

#[test]
fn ring_level_sweep_passes_independent_clsag_bp_and_balance_checks() {
    let w = world(34, false);
    let mut r = rng(35);
    let rec = api::recover_refund_lock(&w.vault, &w.journal_hex, &hex::encode(SWAP_ID), &hex::encode(w.s_b), &w.lock.output).unwrap();
    let node = MockNode::new(&[w.lock]);
    let req = DecoyRequest::new(&mut r, &distribution(), vec![w.lock.real()]).unwrap();
    let resp = node.get_outs(&req.get_outs_body(), |_, _| {});
    let rings = req.select(&resp).unwrap();
    let fee = parse_fee_estimate(&fee_response(), 2, DEFAULT_MAX_FEE_PER_WEIGHT).unwrap();
    let signed = build_and_sign_sweep(&mut r, &rec.keys, &[w.lock], &rings, &w.vault.keys(), Network::Mainnet, fee).unwrap();

    let tx = Transaction::<NotPruned>::read(&mut signed.tx.as_slice()).unwrap();
    let msg = tx.signature_hash().unwrap();
    let Transaction::V2 { prefix, proofs: Some(proofs) } = &tx else { panic!() };
    let RctPrunable::Clsag { clsags, pseudo_outs, bulletproof } = &proofs.prunable else { panic!() };
    let Input::ToKey { key_offsets, key_image, .. } = &prefix.inputs[0] else { panic!() };
    assert_eq!(key_offsets.len(), 16);
    let members = rings[0].members.iter().map(|[k, c]| [CompressedPoint::from(*k), CompressedPoint::from(*c)]).collect();
    clsags[0].verify(members, key_image, &pseudo_outs[0], &msg).expect("CLSAG verifies");
    assert!(matches!(bulletproof, Bulletproof::Plus(_)));
    assert!(bulletproof.verify(&mut OsRng, &proofs.base.commitments), "BP+ verifies");
    let dec = |c: &CompressedPoint| -> EdwardsPoint { c.decompress().unwrap().into() };
    let lhs: EdwardsPoint = pseudo_outs.iter().map(dec).sum();
    let rhs: EdwardsPoint = proofs.base.commitments.iter().map(dec).sum::<EdwardsPoint>() + l1::h_point() * Scalar::from(proofs.base.fee);
    assert_eq!(lhs, rhs, "commitment balance");
    let v = verify_tx(&mut OsRng, &signed.tx, &rings).unwrap();
    assert_eq!(v.outputs.len(), 2);
    let keys = w.vault.keys();
    let total: u64 = v.outputs.iter().map(|o| l1::scan_output(&keys.view, &keys.spend_pub(), o).unwrap().amount).sum();
    assert_eq!(total, AMOUNT - signed.fee);
    assert_eq!(signed.change, total);
    // Without the recovered key (Alice's share alone) nothing can be signed.
    let mut alone = xmr_core::monero::MoneroKeys { spend: rec.keys.spend.clone(), view: rec.keys.view.clone() };
    alone.spend = zeroize::Zeroizing::new(Scalar::from_canonical_bytes(w.entry.s_local).unwrap());
    assert!(matches!(build_and_sign_sweep(&mut r, &alone, &[w.lock], &rings, &keys, Network::Mainnet, fee), Err(Error::Ownership(_))));
}

#[test]
fn wrong_share_tampered_journal_and_bad_plans_are_refused_before_signing() {
    let w = world(36, true);
    let mut r = rng(37);
    let node = MockNode::new(&[w.lock]);
    let attempt = |r: &mut ChaCha20Rng, journal: &str, intent_json: &str, pin: &str| {
        let plan = plan_for(r, &[w.lock]);
        let resp = node.get_outs(&plan.get_outs_body(), |_, _| {});
        api::refund_sweep_with_vault(r, plan, &resp, &fee_response(), &w.sealed, pin, b"", journal, intent_json)
    };
    // wrong s_b (valid scalar, wrong discrete log) -> refused by key recovery
    let wrong = hex::encode(Scalar::from(12_345u64).to_bytes());
    let e = attempt(&mut r, &w.journal_hex, &intent(&wrong), PIN).unwrap_err();
    assert!(matches!(&e, Error::Recovery(m) if m.contains("refused")), "{e}");
    // non-canonical s_b
    assert!(matches!(attempt(&mut r, &w.journal_hex, &intent(&"ff".repeat(32)), PIN), Err(Error::Recovery(_))));
    // no s_b at all and none journaled
    assert!(matches!(attempt(&mut r, &w.journal_hex, &intent(""), PIN), Err(Error::Recovery(_))));
    // wrong PIN / wrong kind / wrong network / foreign journal
    assert!(matches!(attempt(&mut r, &w.journal_hex, &intent(&hex::encode(w.s_b)), "000000"), Err(Error::Vault(_))));
    let bad_kind = intent(&hex::encode(w.s_b)).replace("ptlc_refund_sweep", "ptlc_lock");
    assert!(matches!(attempt(&mut r, &w.journal_hex, &bad_kind, PIN), Err(Error::Malformed(_))));
    let stagenet = intent(&hex::encode(w.s_b)).replace("mainnet", "stagenet");
    assert!(matches!(attempt(&mut r, &w.journal_hex, &stagenet, PIN), Err(Error::Address(_))));
    let other = world(38, true);
    assert!(matches!(attempt(&mut r, &other.journal_hex, &intent(&hex::encode(w.s_b)), PIN), Err(Error::Recovery(_))));
    // a lock output other than the journaled one
    let mut r2 = rng(39);
    let decoy_lock = owned_output(&mut r2, &w.vault.keys(), AMOUNT, 26_000_043);
    let plan = plan_for(&mut r2, &[decoy_lock]);
    let node2 = MockNode::new(&[decoy_lock]);
    let resp = node2.get_outs(&plan.get_outs_body(), |_, _| {});
    let e = api::refund_sweep_with_vault(&mut r2, plan, &resp, &fee_response(), &w.sealed, PIN, b"", &w.journal_hex, &intent(&hex::encode(w.s_b))).unwrap_err();
    assert!(matches!(&e, Error::Recovery(m) if m.contains("journaled XMR lock")), "{e}");
    // two inputs in the plan
    let plan = plan_for(&mut r2, &[w.lock, decoy_lock]);
    let e = api::refund_sweep_with_vault(&mut r2, plan, "{}", &fee_response(), &w.sealed, PIN, b"", &w.journal_hex, &intent(&hex::encode(w.s_b))).unwrap_err();
    assert!(matches!(e, Error::Malformed(_)));
    // nothing above produced a signature, and the honest attempt still works
    assert!(attempt(&mut r, &w.journal_hex, &intent(&hex::encode(w.s_b)), PIN).is_ok());
}

#[test]
fn ptlc_lock_reports_the_payment_output_for_the_journal() {
    let mut r = rng(40);
    let vault = random_keys(&mut r);
    let shared = random_keys(&mut r);
    let input = owned_output(&mut r, &vault, 2_000_000_000_000, 25_000_000);
    let node = MockNode::new(&[input]);
    let req = DecoyRequest::new(&mut r, &distribution(), vec![input.real()]).unwrap();
    let resp = node.get_outs(&req.get_outs_body(), |_, _| {});
    let rings = req.select(&resp).unwrap();
    let fee = parse_fee_estimate(&fee_response(), 2, DEFAULT_MAX_FEE_PER_WEIGHT).unwrap();
    let intent = xmr_signer_wasm::tx::TxIntent {
        network: Network::Mainnet,
        kind: xmr_signer_wasm::tx::PaymentKind::PtlcLock,
        destination: shared.address(Network::Mainnet).to_base58(),
        amount: 700_000_000_000,
    };
    let signed = xmr_signer_wasm::tx::build_and_sign(&mut r, &vault, &[input], &rings, &intent, fee).unwrap();
    let pay = signed.payment_output.expect("payment output reported");
    assert_eq!(l1::scan_output(&shared.view, &shared.spend_pub(), &pay).unwrap().amount, 700_000_000_000);
    let j = serde_json::to_value(api::SignedJson::from(signed)).unwrap();
    assert_eq!(j["payment_output"]["one_time_key"], hex::encode(pay.one_time_key));
    assert_eq!(j["payment_output"]["index_in_tx"], pay.index.to_string());
}
