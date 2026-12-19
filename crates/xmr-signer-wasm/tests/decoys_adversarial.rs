//! Hostile `/get_outs` replies: every one must abort the whole transaction, after exactly one
//! request, with a typed error (locked *spares* are the one tolerated case: they are discarded). `DecoyRequest::select` consumes the request, so there is no API to
//! try again with another response (see the `compile_fail` doctest on `DecoyRequest`).

mod common;

use common::*;
use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use serde_json::{json, Value};
use xmr_signer_wasm::decoys::{DecoyRequest, OutputDistribution, RealOutput, Ring, REQUESTED_PER_INPUT};
use xmr_signer_wasm::tx::OwnedInput;
use xmr_signer_wasm::{Error, Result};

fn setup(seed: u64) -> (Vec<OwnedInput>, DecoyRequest) {
    let mut r = rng(seed);
    let keys = random_keys(&mut r);
    let inputs = vec![owned_output(&mut r, &keys, 5_000_000_000, 27_500_000)];
    let req = DecoyRequest::new(&mut r, &distribution(), inputs.iter().map(OwnedInput::real).collect()).unwrap();
    (inputs, req)
}

/// Runs one selection against a tampered node and returns the result + request count.
fn run(seed: u64, tamper: impl FnOnce(&mut Vec<Value>, &mut Value, &[u64], u64)) -> (Result<Vec<Ring>>, usize) {
    let (inputs, req) = setup(seed);
    let node = MockNode::new(&inputs);
    let real = inputs[0].global_index;
    let indices = req.indices().to_vec();
    let resp = node.get_outs(&req.get_outs_body(), |outs, env| tamper(outs, env, &indices, real));
    let res = req.select(&resp);
    (res, node.requests.get())
}

fn assert_aborts(seed: u64, tamper: impl FnOnce(&mut Vec<Value>, &mut Value, &[u64], u64), check: impl Fn(&Error) -> bool) {
    let (res, requests) = run(seed, tamper);
    let err = res.expect_err("hostile response must abort");
    assert!(check(&err), "unexpected error {err:?}");
    assert_eq!(requests, 1, "exactly one request, no retry");
}

fn decoy_pos(indices: &[u64], real: u64) -> usize {
    indices.iter().position(|&i| i != real).unwrap()
}

#[test]
fn honest_node_yields_16_member_rings_from_one_request() {
    let (res, requests) = run(10, |_, _, _, _| {});
    let rings = res.unwrap();
    assert_eq!(requests, 1);
    assert_eq!(rings.len(), 1);
    let ring = &rings[0];
    assert_eq!(ring.positions.len(), 16);
    assert!(ring.positions.windows(2).all(|w| w[0] < w[1]), "sorted, unique");
    assert_eq!(ring.positions[usize::from(ring.real_index)], 27_500_000);
}

#[test]
fn request_is_75_sorted_unique_including_real() {
    let (inputs, req) = setup(11);
    let idx = req.indices();
    assert_eq!(idx.len(), REQUESTED_PER_INPUT);
    assert!(idx.windows(2).all(|w| w[0] < w[1]));
    assert!(idx.contains(&inputs[0].global_index));
    let spendable = distribution().num_spendable();
    assert!(idx.iter().all(|&i| i < spendable), "10-block spendable age respected");
    let body: Value = serde_json::from_str(&req.get_outs_body()).unwrap();
    assert_eq!(body["outputs"].as_array().unwrap().len(), 75);
    assert_eq!(body["get_txid"], false);
}

#[test]
fn deterministic_with_injected_rng() {
    let (_, a) = setup(12);
    let (_, b) = setup(12);
    let (_, c) = setup(13);
    assert_eq!(a.indices(), b.indices());
    assert_ne!(a.indices(), c.indices());
}

#[test]
fn two_inputs_share_one_deduplicated_batch() {
    let mut r = rng(14);
    let keys = random_keys(&mut r);
    let inputs = vec![
        owned_output(&mut r, &keys, 1, 27_000_000),
        owned_output(&mut r, &keys, 1, 27_000_001),
    ];
    let req = DecoyRequest::new(&mut r, &distribution(), inputs.iter().map(OwnedInput::real).collect()).unwrap();
    assert!(req.indices().len() <= 150 && req.indices().len() > 75);
    let node = MockNode::new(&inputs);
    let resp = node.get_outs(&req.get_outs_body(), |_, _| {});
    let rings = req.select(&resp).unwrap();
    assert_eq!(node.requests.get(), 1);
    assert_eq!(rings.len(), 2);
    for (ring, input) in rings.iter().zip(&inputs) {
        assert_eq!(ring.positions[usize::from(ring.real_index)], input.global_index);
    }
}

#[test]
fn empty_response_aborts() {
    assert_aborts(20, |outs, _, _, _| outs.clear(), |e| *e == Error::EmptyResponse);
}

#[test]
fn missing_outs_field_aborts() {
    let (inputs, req) = setup(21);
    let node = MockNode::new(&inputs);
    let _ = node.get_outs(&req.get_outs_body(), |_, _| {});
    let res = req.select(r#"{"status":"OK","untrusted":false}"#);
    assert_eq!(res.unwrap_err(), Error::EmptyResponse);
    assert_eq!(node.requests.get(), 1);
}

#[test]
fn short_response_aborts() {
    assert_aborts(22, |outs, _, _, _| { outs.pop(); }, |e| matches!(e, Error::ResponseLength { expected: 75, got: 74 }));
}

#[test]
fn long_response_aborts() {
    assert_aborts(23, |outs, _, _, _| { let x = outs[0].clone(); outs.push(x); }, |e| matches!(e, Error::ResponseLength { expected: 75, got: 76 }));
}

#[test]
fn dropped_and_padded_entry_aborts() {
    // same length, but one entry removed from the middle and a copy appended: heights shift
    assert_aborts(24, |outs, _, _, _| { outs.remove(30); let x = outs[73].clone(); outs.push(x); }, |e| matches!(e, Error::HeightMismatch { .. }));
}

#[test]
fn reordered_entries_abort() {
    assert_aborts(25, |outs, _, _, _| outs.swap(3, 60), |e| matches!(e, Error::HeightMismatch { .. }));
}

#[test]
fn reversed_entries_abort() {
    assert_aborts(26, |outs, _, _, _| outs.reverse(), |e| matches!(e, Error::HeightMismatch { .. }));
}

#[test]
fn explicit_wrong_index_aborts() {
    assert_aborts(27, |outs, _, idx, _| {
        for (o, i) in outs.iter_mut().zip(idx) {
            o["index"] = json!(i);
        }
        outs[10]["index"] = json!(idx[10] + 1);
    }, |e| matches!(e, Error::IndexMismatch { position: 10, .. }));
}

#[test]
fn locked_spares_are_discarded_not_fatal() {
    // Lock every 3rd non-real entry: rings must still form from ONE request and contain no
    // locked member (wallet2 behaviour; previously this aborted the whole send).
    let mut locked: Vec<u64> = Vec::new();
    let (res, requests) = run(28, |outs, _, idx, real| {
        for (p, &i) in idx.iter().enumerate() {
            if i != real && p % 3 == 0 {
                outs[p]["unlocked"] = json!(false);
                locked.push(i);
            }
        }
    });
    let rings = res.expect("locked spares are skipped");
    assert_eq!(requests, 1, "exactly one request, no refetch");
    let ring = &rings[0];
    assert_eq!(ring.positions.len(), 16);
    assert!(ring.positions.windows(2).all(|w| w[0] < w[1]));
    assert!(!locked.is_empty());
    assert!(ring.positions.iter().all(|i| !locked.contains(i)), "no locked output may enter a ring");
}

#[test]
fn too_few_unlocked_decoys_abort() {
    // 74 spares, 60 locked -> 14 unlocked decoys remain: abort, no retry.
    assert_aborts(
        29,
        |outs, _, idx, real| {
            let mut n = 0;
            for (p, &i) in idx.iter().enumerate() {
                if i != real && n < 60 {
                    outs[p]["unlocked"] = json!(false);
                    n += 1;
                }
            }
        },
        |e| matches!(e, Error::InsufficientDecoys { unlocked: 14, .. }),
    );
}

#[test]
fn locked_spare_with_invalid_point_still_aborts() {
    // Discarding locked spares never skips point validation.
    assert_aborts(
        30,
        |outs, _, idx, real| {
            let p = decoy_pos(idx, real);
            outs[p]["unlocked"] = json!(false);
            outs[p]["key"] = json!("00".repeat(32));
        },
        |e| matches!(e, Error::InvalidPoint { .. }),
    );
}

#[test]
fn locked_real_output_aborts() {
    assert_aborts(29, |outs, _, idx, real| {
        let p = idx.iter().position(|&i| i == real).unwrap();
        outs[p]["unlocked"] = json!(false);
    }, |e| matches!(e, Error::LockedOutput { .. }));
}

fn torsioned(i: u64) -> String {
    let (k, _) = decoy_member(i);
    let p = CompressedEdwardsY(k).decompress().unwrap() + EIGHT_TORSION[1];
    hex::encode(p.compress().to_bytes())
}

#[test]
fn invalid_points_abort() {
    let identity = hex::encode(EdwardsPoint::default().compress().to_bytes());
    // y = p (unreduced encoding of y = 0) is non-canonical
    let non_canonical = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f".to_owned();
    // first small y with no curve point
    let off_curve = (2u8..)
        .map(|y| { let mut b = [0u8; 32]; b[0] = y; b })
        .find(|b| CompressedEdwardsY(*b).decompress().is_none())
        .map(hex::encode)
        .unwrap();
    let small_order = hex::encode(EIGHT_TORSION[1].compress().to_bytes());
    let cases: Vec<(&str, String)> = vec![
        ("key", identity.clone()),
        ("key", non_canonical.clone()),
        ("key", off_curve.clone()),
        ("key", small_order.clone()),
        ("key", torsioned(5)),
        ("key", "zz".repeat(32)),
        ("key", "00".repeat(31)),
        ("mask", identity),
        ("mask", non_canonical),
        ("mask", off_curve),
        ("mask", small_order),
        ("mask", torsioned(6)),
    ];
    for (n, (field, value)) in cases.into_iter().enumerate() {
        let expected_field = if field == "key" { "key" } else { "commitment" };
        assert_aborts(40 + n as u64, |outs, _, idx, real| {
            let p = decoy_pos(idx, real);
            outs[p][field] = json!(value);
        }, |e| matches!(e, Error::InvalidPoint { field: f, .. } if *f == expected_field));
    }
}

#[test]
fn real_output_key_or_commitment_mismatch_aborts() {
    assert_aborts(60, |outs, _, idx, real| {
        let p = idx.iter().position(|&i| i == real).unwrap();
        outs[p]["key"] = json!(hex::encode(decoy_member(real).0));
    }, |e| matches!(e, Error::RealOutputMismatch { .. }));
    assert_aborts(61, |outs, _, idx, real| {
        let p = idx.iter().position(|&i| i == real).unwrap();
        outs[p]["mask"] = json!(hex::encode(decoy_member(real).1));
    }, |e| matches!(e, Error::RealOutputMismatch { .. }));
}

#[test]
fn bad_status_and_untrusted_abort() {
    assert_aborts(62, |_, env, _, _| env["status"] = json!("BUSY"), |e| matches!(e, Error::NodeStatus(s) if s == "BUSY"));
    assert_aborts(63, |_, env, _, _| { env.as_object_mut().unwrap().remove("status"); }, |e| matches!(e, Error::NodeStatus(_)));
    assert_aborts(64, |_, env, _, _| env["untrusted"] = json!(true), |e| *e == Error::Untrusted);
    assert_aborts(65, |_, env, _, _| env["error"] = json!({"code": -1, "message": "x"}), |e| matches!(e, Error::NodeStatus(_)));
}

#[test]
fn malformed_json_aborts() {
    let (inputs, req) = setup(66);
    let node = MockNode::new(&inputs);
    let _ = node.get_outs(&req.get_outs_body(), |_, _| {});
    assert!(matches!(req.select("not json"), Err(Error::Malformed(_))));
    assert_eq!(node.requests.get(), 1);
}

#[test]
fn unspendable_or_unknown_real_output_is_refused_before_any_request() {
    let dist = distribution();
    let too_new = dist.num_spendable();
    let real = RealOutput { global_index: too_new, key: [0; 32], commitment: [0; 32] };
    let err = DecoyRequest::new(&mut rng(70), &dist, vec![real.clone()]).unwrap_err();
    assert_eq!(err, Error::RealOutputNotSpendable { global_index: too_new });
    let dup = DecoyRequest::new(&mut rng(71), &dist, vec![
        RealOutput { global_index: 5, ..real.clone() },
        RealOutput { global_index: 5, ..real.clone() },
    ]);
    assert_eq!(dup.unwrap_err(), Error::DuplicateInput(5));
    let tiny = OutputDistribution::new(0, 0, (1..=20).collect()).unwrap();
    assert!(matches!(
        DecoyRequest::new(&mut rng(72), &tiny, vec![RealOutput { global_index: 1, ..real }]),
        Err(Error::InsufficientOutputs { .. })
    ));
}
