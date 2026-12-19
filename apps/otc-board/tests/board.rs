//! Board logic: signatures, ranges, anti-spam, pruning, rate limits, delete auth,
//! round ordering, secret-scalar rejection, lock_claim checks, room expiry.

mod common;

use common::*;
use curve25519_dalek::scalar::Scalar;
use otc_board::board::BoardError;
use otc_board::wire::*;
use rand_core::OsRng;
use serde_json::json;
use xmr_core::pok::Role;
use xmr_core::swap::PartyKeys;

type Tamper<T> = Box<dyn Fn(&mut T)>;

fn is_bad_sig<T: std::fmt::Debug>(r: Result<T, BoardError>) -> bool {
    matches!(r, Err(BoardError::BadSignature(_)))
}
fn is_bad_req<T: std::fmt::Debug>(r: Result<T, BoardError>) -> bool {
    matches!(r, Err(BoardError::BadRequest(_)))
}
fn is_secret<T: std::fmt::Debug>(r: Result<T, BoardError>) -> bool {
    matches!(r, Err(BoardError::SecretRejected(_)))
}
fn msg_count(board: &otc_board::board::Board) -> i64 {
    board.with_conn(|c| c.query_row("SELECT COUNT(*) FROM messages", [], |r| r.get(0)).unwrap())
}

// ------------------------------------------------------------------ offers

#[test]
fn offer_signature_verifies_and_every_tamper_is_rejected() {
    let (board, rpc) = setup();
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    let t = terms(&maker, Side::XmrToSol);
    let good = t.sign(&maker);
    assert_eq!(good.verify().unwrap(), t);
    assert_eq!(t.signing_bytes().len(), 126);

    let tampers: Vec<Tamper<Offer>> = vec![
        Box::new(|o| o.min_sol_lamports += 1),
        Box::new(|o| o.max_sol_lamports -= 1),
        Box::new(|o| o.rate_piconeros_per_sol += 1),
        Box::new(|o| o.required_xmr_confs -= 1),
        Box::new(|o| o.t1_window_slots += 1),
        Box::new(|o| o.t2_window_slots += 1),
        Box::new(|o| o.expires_at_unix -= 1),
        Box::new(|o| o.side = Side::SolToXmr),
        Box::new(|o| o.offer_id = hex::encode(rand16())),
        Box::new(|o| o.maker_sol_pubkey = Party::new().b58()),
        Box::new(|o| {
            let mut s = parse_sig(&o.signature).unwrap();
            s[10] ^= 1;
            o.signature = b58(&s);
        }),
    ];
    for (i, f) in tampers.iter().enumerate() {
        let mut o = good.clone();
        f(&mut o);
        assert!(is_bad_sig(board.post_offer(&o, NOW)), "tamper {i} accepted");
    }
    // Signed by someone other than maker_sol_pubkey.
    let mut forged = t.sign(&Party::new());
    forged.maker_sol_pubkey = maker.b58();
    assert!(is_bad_sig(board.post_offer(&forged, NOW)));
    // Malformed encodings.
    let mut o = good.clone();
    o.offer_id = "zz".into();
    assert!(is_bad_req(board.post_offer(&o, NOW)));

    board.post_offer(&good, NOW).unwrap();
    assert!(matches!(board.post_offer(&good, NOW), Err(BoardError::Conflict(_))));
    let listed = board.list_offers(None, NOW).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].offer, good);
    listed[0].offer.verify().unwrap();
}

#[test]
fn offer_ranges_are_enforced() {
    let (board, rpc) = setup();
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 1_000 * SOL);
    let cases: Vec<(&str, Tamper<OfferTerms>)> = vec![
        ("min > max", Box::new(|t| t.min_sol_lamports = t.max_sol_lamports + 1)),
        ("min = 0", Box::new(|t| t.min_sol_lamports = 0)),
        ("confs 0", Box::new(|t| t.required_xmr_confs = 0)),
        ("confs 11", Box::new(|t| t.required_xmr_confs = 11)),
        ("t1 < 1500", Box::new(|t| t.t1_window_slots = 1_499)),
        ("t2 < 18000", Box::new(|t| t.t2_window_slots = 17_999)),
        ("expired", Box::new(|t| t.expires_at_unix = NOW)),
        ("> 7 days", Box::new(|t| t.expires_at_unix = NOW + 7 * 86_400 + 1)),
        ("rate 0", Box::new(|t| t.rate_piconeros_per_sol = 0)),
        ("huge max", Box::new(|t| t.max_sol_lamports = u64::MAX)),
    ];
    for (name, f) in cases {
        let mut t = terms(&maker, Side::XmrToSol);
        f(&mut t);
        assert!(is_bad_req(board.post_offer(&t.sign(&maker), NOW)), "{name} accepted");
    }
    // Boundaries are accepted.
    let mut t = terms(&maker, Side::XmrToSol);
    t.required_xmr_confs = 1;
    t.min_sol_lamports = t.max_sol_lamports;
    t.expires_at_unix = NOW + 7 * 86_400;
    board.post_offer(&t.sign(&maker), NOW).unwrap();
}

#[test]
fn anti_spam_balance_requirements() {
    let (board, rpc) = setup();
    // XMR_TO_SOL: maker must hold max_sol_lamports.
    let m1 = Party::new();
    let t = terms(&m1, Side::XmrToSol);
    rpc.set_balance(&m1.pk(), t.max_sol_lamports - 1);
    assert!(matches!(board.post_offer(&t.sign(&m1), NOW), Err(BoardError::Underfunded(_))));
    rpc.set_balance(&m1.pk(), t.max_sol_lamports);
    board.post_offer(&t.sign(&m1), NOW).unwrap();
    // SOL_TO_XMR: maker must hold 0.25 SOL.
    let m2 = Party::new();
    let t = terms(&m2, Side::SolToXmr);
    rpc.set_balance(&m2.pk(), 249_999_999);
    assert!(matches!(board.post_offer(&t.sign(&m2), NOW), Err(BoardError::Underfunded(_))));
    rpc.set_balance(&m2.pk(), 250_000_000);
    board.post_offer(&t.sign(&m2), NOW).unwrap();
    // RPC down: refuse (cannot prove funds).
    rpc.set_failing(true);
    let m3 = Party::new();
    assert!(matches!(board.post_offer(&terms(&m3, Side::SolToXmr).sign(&m3), NOW), Err(BoardError::Upstream(_))));
}

#[test]
fn underfunded_and_expired_offers_are_pruned() {
    let (board, rpc) = setup();
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 10 * SOL);
    let t = terms(&maker, Side::XmrToSol);
    board.post_offer(&t.sign(&maker), NOW).unwrap();
    let mut t2 = terms(&maker, Side::XmrToSol);
    t2.expires_at_unix = NOW + 100;
    board.post_offer(&t2.sign(&maker), NOW).unwrap();
    assert_eq!(board.list_offers(None, NOW).unwrap().len(), 2);

    // Funds leave the maker's wallet; within the recheck interval the offer is still listed.
    rpc.set_balance(&maker.pk(), 10 * SOL - 1);
    assert_eq!(board.list_offers(None, NOW + 30).unwrap().len(), 2);
    // An RPC outage never deletes offers.
    rpc.set_failing(true);
    assert_eq!(board.list_offers(None, NOW + 61).unwrap().len(), 2);
    rpc.set_failing(false);
    // On-read recheck after the interval prunes both underfunded offers.
    assert_eq!(board.list_offers(None, NOW + 61).unwrap().len(), 0);

    // Background prune: expiry + underfunding.
    rpc.set_balance(&maker.pk(), 10 * SOL);
    let mut a = terms(&maker, Side::XmrToSol);
    a.expires_at_unix = NOW + 200;
    board.post_offer(&a.sign(&maker), NOW + 100).unwrap();
    let b = terms(&maker, Side::XmrToSol);
    board.post_offer(&b.sign(&maker), NOW + 100).unwrap();
    let st = board.prune(NOW + 200).unwrap();
    assert_eq!(st.expired_offers, 1);
    rpc.set_balance(&maker.pk(), 0);
    let st = board.prune(NOW + 400).unwrap();
    assert_eq!(st.underfunded_offers, 1);
    assert!(board.list_offers(None, NOW + 400).unwrap().is_empty());
    // An expired offer is also gone from direct lookups.
    assert!(matches!(board.get_offer(&hex::encode(a.offer_id), NOW + 400), Err(BoardError::NotFound)));
}

#[test]
fn rate_limits_per_maker_ip_and_taker() {
    let (board, rpc) = setup_with(|c| {
        c.limits.maker_offers_per_min = 3;
        c.limits.ip_writes_per_min = 2;
        c.limits.taker_takes_per_min = 1;
        c.max_offers_per_maker = 4;
    });
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    for _ in 0..3 {
        board.post_offer(&terms(&maker, Side::XmrToSol).sign(&maker), NOW).unwrap();
    }
    assert!(matches!(
        board.post_offer(&terms(&maker, Side::XmrToSol).sign(&maker), NOW + 1),
        Err(BoardError::RateLimited(_))
    ));
    // Next window: allowed again until the per-maker active-offer cap.
    board.post_offer(&terms(&maker, Side::XmrToSol).sign(&maker), NOW + 61).unwrap();
    assert!(matches!(
        board.post_offer(&terms(&maker, Side::XmrToSol).sign(&maker), NOW + 62),
        Err(BoardError::RateLimited(_))
    ));
    // Per-IP.
    board.limit_ip("10.0.0.1", true, NOW).unwrap();
    board.limit_ip("10.0.0.1", true, NOW).unwrap();
    assert!(matches!(board.limit_ip("10.0.0.1", true, NOW), Err(BoardError::RateLimited(_))));
    board.limit_ip("10.0.0.2", true, NOW).unwrap();
    board.limit_ip("10.0.0.1", true, NOW + 60).unwrap();
    // Per-taker.
    let m2 = Party::new();
    rpc.set_balance(&m2.pk(), 100 * SOL);
    let t = terms(&m2, Side::XmrToSol);
    board.post_offer(&t.sign(&m2), NOW).unwrap();
    let taker = Party::new();
    board.take_offer(&TakeRequest::sign(&rand32(), &t.offer_id, SOL, NOW, &taker), NOW).unwrap();
    assert!(matches!(
        board.take_offer(&TakeRequest::sign(&rand32(), &t.offer_id, SOL, NOW, &taker), NOW),
        Err(BoardError::RateLimited(_))
    ));
}

#[test]
fn delete_requires_fresh_maker_signature() {
    let (board, rpc) = setup();
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    let t = terms(&maker, Side::XmrToSol);
    board.post_offer(&t.sign(&maker), NOW).unwrap();
    let id = hex::encode(t.offer_id);

    let other = Party::new();
    assert!(is_bad_sig(board.cancel_offer(&id, &CancelRequest::sign(&t.offer_id, NOW, &other), NOW)));
    // Stale and future timestamps.
    assert!(is_bad_sig(board.cancel_offer(&id, &CancelRequest::sign(&t.offer_id, NOW - 121, &maker), NOW)));
    assert!(is_bad_sig(board.cancel_offer(&id, &CancelRequest::sign(&t.offer_id, NOW + 121, &maker), NOW)));
    // A signature for a different offer id does not transfer.
    let req_other = CancelRequest::sign(&rand16(), NOW, &maker);
    assert!(is_bad_sig(board.cancel_offer(&id, &req_other, NOW)));
    // Signed timestamp altered.
    let mut r = CancelRequest::sign(&t.offer_id, NOW, &maker);
    r.timestamp += 1;
    assert!(is_bad_sig(board.cancel_offer(&id, &r, NOW)));

    let ok = CancelRequest::sign(&t.offer_id, NOW - 60, &maker);
    board.cancel_offer(&id, &ok, NOW).unwrap();
    assert!(board.list_offers(None, NOW).unwrap().is_empty());
    assert!(matches!(board.cancel_offer(&id, &ok, NOW), Err(BoardError::NotFound)));
}

#[test]
fn take_validation() {
    let (board, rpc) = setup();
    let maker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    let t = terms(&maker, Side::XmrToSol);
    board.post_offer(&t.sign(&maker), NOW).unwrap();
    let taker = Party::new();
    let below = TakeRequest::sign(&rand32(), &t.offer_id, SOL - 1, NOW, &taker);
    assert!(is_bad_req(board.take_offer(&below, NOW)));
    let above = TakeRequest::sign(&rand32(), &t.offer_id, 10 * SOL + 1, NOW, &taker);
    assert!(is_bad_req(board.take_offer(&above, NOW)));
    let own = TakeRequest::sign(&rand32(), &t.offer_id, SOL, NOW, &maker);
    assert!(is_bad_req(board.take_offer(&own, NOW)));
    let mut tampered = TakeRequest::sign(&rand32(), &t.offer_id, SOL, NOW, &taker);
    tampered.sol_lamports = 2 * SOL;
    assert!(is_bad_sig(board.take_offer(&tampered, NOW)));
    let sid = rand32();
    let r = board.take_offer(&TakeRequest::sign(&sid, &t.offer_id, 4 * SOL, NOW, &taker), NOW).unwrap();
    assert_eq!(r.xmr_piconeros, 2_000_000_000_000);
    assert_eq!((r.alice_sol_pubkey.as_str(), r.bob_sol_pubkey.as_str()), (taker.b58().as_str(), maker.b58().as_str()));
    // swap ids are single-use, even by another taker.
    let again = TakeRequest::sign(&sid, &t.offer_id, SOL, NOW, &Party::new());
    assert!(matches!(board.take_offer(&again, NOW), Err(BoardError::Conflict(_))));
    // SOL_TO_XMR: the taker is Bob and must hold the SOL.
    let alice_maker = Party::new();
    rpc.set_balance(&alice_maker.pk(), SOL);
    let t2 = terms(&alice_maker, Side::SolToXmr);
    board.post_offer(&t2.sign(&alice_maker), NOW).unwrap();
    let poor_bob = Party::new();
    rpc.set_balance(&poor_bob.pk(), SOL - 1);
    let req = TakeRequest::sign(&rand32(), &t2.offer_id, SOL, NOW, &poor_bob);
    assert!(matches!(board.take_offer(&req, NOW), Err(BoardError::Underfunded(_))));
    rpc.set_balance(&poor_bob.pk(), SOL);
    let r = board.take_offer(&TakeRequest::sign(&rand32(), &t2.offer_id, SOL, NOW, &poor_bob), NOW).unwrap();
    assert_eq!(r.bob_sol_pubkey, poor_bob.b58());
    assert_eq!(board.list_rooms(&poor_bob.b58(), NOW).unwrap().len(), 1);
}

// ------------------------------------------------------------------ handshake relay

#[test]
fn wrong_round_and_wrong_party_rejections() {
    let (board, rpc) = setup();
    let f = room(&board, &rpc);
    // Round 2 before round 1.
    let r2 = msg(&f, f.alice(), ROUND_HANDSHAKE, kind::HANDSHAKE, handshake_body(&f, &f.alice_keys, &f.bob_keys));
    assert!(matches!(board.post_message(&f.sid, &r2, NOW), Err(BoardError::WrongRound(_))));
    // Round 3 before round 2.
    board.post_message(&f.sid, &msg(&f, f.alice(), 1, kind::ANNOUNCE, announce_body(&f.alice_keys)), NOW).unwrap();
    let r3 = msg(&f, f.bob(), ROUND_COORDINATION, kind::ESCROW_INIT, escrow_init_body(&f, 1_000));
    assert!(matches!(board.post_message(&f.sid, &r3, NOW), Err(BoardError::WrongRound(_))));
    // Round 2 needs the counterparty's round 1 as well.
    assert!(matches!(board.post_message(&f.sid, &r2, NOW), Err(BoardError::WrongRound(_))));
    // Duplicate announce.
    let dup = msg(&f, f.alice(), 1, kind::ANNOUNCE, announce_body(&PartyKeys::generate(Role::Alice, &mut OsRng)));
    assert!(matches!(board.post_message(&f.sid, &dup, NOW), Err(BoardError::WrongRound(_))));
    // Kind not valid in the stated round.
    let mismatched = msg(&f, f.bob(), ROUND_HANDSHAKE, kind::ANNOUNCE, announce_body(&f.bob_keys));
    assert!(matches!(board.post_message(&f.sid, &mismatched, NOW), Err(BoardError::WrongRound(_))));
    // Outsider.
    let eve = Party::new();
    let e = msg(&f, &eve, 1, kind::ANNOUNCE, announce_body(&f.bob_keys));
    assert!(matches!(board.post_message(&f.sid, &e, NOW), Err(BoardError::Forbidden(_))));
    // Signature over a different body.
    let mut forged = msg(&f, f.bob(), 1, kind::ANNOUNCE, announce_body(&f.bob_keys));
    forged.body = announce_body(&PartyKeys::generate(Role::Bob, &mut OsRng)).to_string();
    assert!(is_bad_sig(board.post_message(&f.sid, &forged, NOW)));
    // Unknown fields are refused (nothing unvetted is stored).
    let mut extra = announce_body(&f.bob_keys);
    extra["note"] = json!("hi");
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.bob(), 1, kind::ANNOUNCE, extra), NOW)));

    board.post_message(&f.sid, &msg(&f, f.bob(), 1, kind::ANNOUNCE, announce_body(&f.bob_keys)), NOW).unwrap();
    board.post_message(&f.sid, &r2, NOW).unwrap();
    let b2 = msg(&f, f.bob(), ROUND_HANDSHAKE, kind::HANDSHAKE, handshake_body(&f, &f.bob_keys, &f.alice_keys));
    board.post_message(&f.sid, &b2, NOW).unwrap();
    // Round-3 role checks.
    let wrong_role = msg(&f, f.alice(), 3, kind::ESCROW_INIT, escrow_init_body(&f, 1_000));
    assert!(matches!(board.post_message(&f.sid, &wrong_role, NOW), Err(BoardError::Forbidden(_))));
    let early_lock = msg(&f, f.alice(), 3, kind::XMR_LOCK, json!({"tx_hash": hex::encode([1u8; 32]), "amount_piconero": 1_000_000_000_000u64}));
    assert!(matches!(board.post_message(&f.sid, &early_lock, NOW), Err(BoardError::WrongRound(_))));
    let early_fin = msg(&f, f.alice(), 3, kind::FINALIZE_NOTICE, json!({"tx_sig": b58(&[1u8; 64])}));
    assert!(matches!(board.post_message(&f.sid, &early_fin, NOW), Err(BoardError::WrongRound(_))));
}

#[test]
fn round2_is_verified_against_round1() {
    let (board, rpc) = setup();
    let f = room(&board, &rpc);
    board.post_message(&f.sid, &msg(&f, f.alice(), 1, kind::ANNOUNCE, announce_body(&f.alice_keys)), NOW).unwrap();
    board.post_message(&f.sid, &msg(&f, f.bob(), 1, kind::ANNOUNCE, announce_body(&f.bob_keys)), NOW).unwrap();

    // View share that does not open V.
    let mut b = handshake_body(&f, &f.alice_keys, &f.bob_keys);
    b["view_share"] = json!(hex::encode(Scalar::from(3u64).to_bytes()));
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, b), NOW)));
    // Keys other than those announced in round 1.
    let other = PartyKeys::generate(Role::Alice, &mut OsRng);
    let b = handshake_body(&f, &other, &f.bob_keys);
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, b), NOW)));
    // PoK bound to another swap.
    let mut ctx = f.ctx();
    ctx.swap_id[0] ^= 1;
    let m = f.alice_keys.handshake_msg(&ctx, &f.bob_keys.spend_pub(), &mut OsRng).unwrap();
    let b = serde_json::to_value(HandshakeBody::from_msg(&m)).unwrap();
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, b), NOW)));
    // Corrupted PoK.
    let mut b = handshake_body(&f, &f.alice_keys, &f.bob_keys);
    let mut pok = hex::decode(b["pok"].as_str().unwrap()).unwrap();
    pok[40] ^= 1;
    b["pok"] = json!(hex::encode(pok));
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, b), NOW)));

    assert_eq!(msg_count(&board), 2);
    let ok = handshake_body(&f, &f.alice_keys, &f.bob_keys);
    board.post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, ok), NOW).unwrap();
}

#[test]
fn secret_spend_scalars_are_hard_rejected() {
    let (board, rpc) = setup();
    let f = room(&board, &rpc);
    let s_a = *f.alice_keys.spend_share();
    let s_b = *f.bob_keys.spend_share();

    // Before any announcement: secret field names are refused.
    for k in ["s_a", "spend_key", "seed", "mnemonic", "private_key"] {
        let mut b = announce_body(&f.alice_keys);
        b[k] = json!("anything");
        let r = board.post_message(&f.sid, &msg(&f, f.alice(), 1, kind::ANNOUNCE, b), NOW);
        assert!(is_secret(r), "{k}");
    }
    // Alice leaks s_a inside her own announcement (protected: the point she announces).
    let mut b = announce_body(&f.alice_keys);
    b["commitment"] = json!(hex::encode(s_a.to_bytes()));
    let err = board.post_message(&f.sid, &msg(&f, f.alice(), 1, kind::ANNOUNCE, b), NOW).unwrap_err();
    assert!(matches!(err, BoardError::SecretRejected(_)));
    assert!(err.to_string().contains("secret spend scalar"), "{err}");

    board.post_message(&f.sid, &msg(&f, f.alice(), 1, kind::ANNOUNCE, announce_body(&f.alice_keys)), NOW).unwrap();
    board.post_message(&f.sid, &msg(&f, f.bob(), 1, kind::ANNOUNCE, announce_body(&f.bob_keys)), NOW).unwrap();

    // Real s_a leak attempt in round 2: s_a sent as the "view share".
    let mut b = handshake_body(&f, &f.alice_keys, &f.bob_keys);
    b["view_share"] = json!(hex::encode(s_a.to_bytes()));
    assert!(is_secret(board.post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, b), NOW)));
    // s_b smuggled as base58 / base64 / byte array / big-endian hex into any field.
    let b64 = {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(s_b.to_bytes())
    };
    let mut be = s_b.to_bytes();
    be.reverse();
    let enc = [
        json!(bs58::encode(s_b.to_bytes()).into_string()),
        json!(b64),
        json!(s_b.to_bytes().to_vec()),
        json!(hex::encode(be)),
    ];
    for e in enc {
        let b = json!({"tx_hash": e, "amount_piconero": 1});
        assert!(is_secret(board.post_message(&f.sid, &msg(&f, f.bob(), 3, kind::XMR_LOCK, b), NOW)));
    }
    // The full swap key x = s_a + s_b (P_swap) is refused too.
    let x = s_a + s_b;
    let b = json!({"tx_sig": hex::encode(x.to_bytes())});
    assert!(is_secret(board.post_message(&f.sid, &msg(&f, f.alice(), 3, kind::FINALIZE_NOTICE, b), NOW)));
    // Even in the kind string.
    let m = PostMessage::sign(&f.swap_id, 3, &hex::encode(s_a.to_bytes()), "{}".into(), NOW, f.alice());
    assert!(is_secret(board.post_message(&f.sid, &m, NOW)));

    // None of the attempts reached the database.
    let dump = board.with_conn(otc_board::db::dump_all_text).unwrap().join("\n");
    for s in [s_a, s_b, x] {
        assert!(!dump.contains(&hex::encode(s.to_bytes())));
        assert!(!dump.contains(&bs58::encode(s.to_bytes()).into_string()));
    }
    assert_eq!(msg_count(&board), 2);
    // A legitimate view share still passes.
    board
        .post_message(&f.sid, &msg(&f, f.alice(), 2, kind::HANDSHAKE, handshake_body(&f, &f.alice_keys, &f.bob_keys)), NOW)
        .unwrap();
}

#[test]
fn coordination_round_validates_escrow_and_lock_claim() {
    let (board, rpc) = setup();
    let f = room(&board, &rpc);
    handshake(&board, &f);
    // Wrong PDA / amount / windows.
    let mut b = escrow_init_body(&f, 5_000);
    b["escrow_pda"] = json!(Party::new().b58());
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.bob(), 3, kind::ESCROW_INIT, b), NOW)));
    let mut b = escrow_init_body(&f, 5_000);
    b["amount_lamports"] = json!(f.sol_lamports - 1);
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.bob(), 3, kind::ESCROW_INIT, b), NOW)));
    let mut b = escrow_init_body(&f, 5_000);
    b["t2_slash_start"] = json!(5_000 + 1_500 + 17_999);
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.bob(), 3, kind::ESCROW_INIT, b), NOW)));
    board.post_message(&f.sid, &msg(&f, f.bob(), 3, kind::ESCROW_INIT, escrow_init_body(&f, 5_000)), NOW).unwrap();
    let room = board.get_room(&f.sid, NOW).unwrap();
    assert_eq!((room.status.as_str(), room.t2_slash_start), ("escrow_funded", Some(5_000 + 1_500 + 18_000)));

    // lock_claim cannot precede the XMR lock report.
    let tx = lock_claim_tx(&f, &[&f.maker.0]);
    let lc = |tx: &solana_transaction::Transaction| msg(&f, f.bob(), 3, kind::LOCK_CLAIM_PARTIAL, json!({"tx_base64": tx_b64(tx)}));
    assert!(matches!(board.post_message(&f.sid, &lc(&tx), NOW), Err(BoardError::WrongRound(_))));
    let short = json!({"tx_hash": hex::encode([9u8; 32]), "amount_piconero": 999_999_999_999u64});
    assert!(is_bad_req(board.post_message(&f.sid, &msg(&f, f.alice(), 3, kind::XMR_LOCK, short), NOW)));
    let lock = json!({"tx_hash": hex::encode([9u8; 32]), "amount_piconero": 1_000_000_000_000u64});
    board.post_message(&f.sid, &msg(&f, f.alice(), 3, kind::XMR_LOCK, lock), NOW).unwrap();

    // Both signed: rejected (only the maker's slot may be filled).
    let both = lock_claim_tx(&f, &[&f.taker.0, &f.maker.0]);
    assert!(is_bad_req(board.post_message(&f.sid, &lc(&both), NOW)));
    // Unsigned.
    let none = lock_claim_tx(&f, &[]);
    assert!(is_bad_req(board.post_message(&f.sid, &lc(&none), NOW)));
    // Tampered after signing.
    let mut t = lock_claim_tx(&f, &[&f.maker.0]);
    t.message.recent_blockhash = solana_hash::Hash::new_from_array([4; 32]);
    assert!(is_bad_req(board.post_message(&f.sid, &lc(&t), NOW)));
    // Wrong instruction data (finalize tag) / extra instruction / wrong program.
    let mut t = lock_claim_tx(&f, &[]);
    t.message.instructions[0].data = vec![2];
    let bh = t.message.recent_blockhash;
    t.partial_sign(&[&f.maker.0], bh);
    assert!(is_bad_req(board.post_message(&f.sid, &lc(&t), NOW)));
    let mut t = lock_claim_tx(&f, &[]);
    let dup = t.message.instructions[0].clone();
    t.message.instructions.push(dup);
    t.partial_sign(&[&f.maker.0], bh);
    assert!(is_bad_req(board.post_message(&f.sid, &lc(&t), NOW)));
    let mut t = lock_claim_tx(&f, &[]);
    t.message.account_keys[3] = Party::new().addr();
    t.partial_sign(&[&f.maker.0], bh);
    assert!(is_bad_req(board.post_message(&f.sid, &lc(&t), NOW)));
    // Garbage.
    let g = msg(&f, f.bob(), 3, kind::LOCK_CLAIM_PARTIAL, json!({"tx_base64": "AAAA"}));
    assert!(is_bad_req(board.post_message(&f.sid, &g, NOW)));

    board.post_message(&f.sid, &lc(&tx), NOW).unwrap();
    board.post_message(&f.sid, &msg(&f, f.alice(), 3, kind::FINALIZE_NOTICE, json!({"tx_sig": b58(&[1u8; 64])})), NOW).unwrap();
    board.post_message(&f.sid, &msg(&f, f.bob(), 3, kind::CLOSE_NOTICE, json!({"tx_sig": b58(&[2u8; 64])})), NOW).unwrap();
    assert_eq!(board.get_room(&f.sid, NOW).unwrap().status, "closed");
}

#[test]
fn messages_are_readable_only_by_parties() {
    let (board, rpc) = setup();
    let f = room(&board, &rpc);
    handshake(&board, &f);
    let r = board.get_messages(&f.sid, &ReadAuth::sign(&f.swap_id, NOW, f.alice()), 0, NOW).unwrap();
    assert_eq!(r.messages.len(), 4);
    for m in &r.messages {
        let sender = parse_pubkey(&m.sender_sol_pubkey).unwrap();
        let sig = parse_sig(&m.signature).unwrap();
        assert!(verify_sig(&sender, &msg_signing_bytes(&f.swap_id, &sender, m.round, &m.kind, &m.body, m.timestamp), &sig));
    }
    let r2 = board.get_messages(&f.sid, &ReadAuth::sign(&f.swap_id, NOW, f.bob()), r.messages[1].seq, NOW).unwrap();
    assert_eq!(r2.messages.len(), 2);
    assert_eq!(r2.next_since, r.next_since);
    let eve = Party::new();
    assert!(matches!(
        board.get_messages(&f.sid, &ReadAuth::sign(&f.swap_id, NOW, &eve), 0, NOW),
        Err(BoardError::Forbidden(_))
    ));
    let mut a = ReadAuth::sign(&f.swap_id, NOW, f.alice());
    a.timestamp += 1;
    assert!(is_bad_sig(board.get_messages(&f.sid, &a, 0, NOW)));
    assert!(is_bad_sig(board.get_messages(&f.sid, &ReadAuth::sign(&f.swap_id, NOW - 500, f.alice()), 0, NOW)));
}

#[test]
fn rooms_expire_and_are_deleted() {
    let (board, rpc) = setup();
    // Pre-escrow: wall-clock TTL.
    let f = room(&board, &rpc);
    handshake(&board, &f);
    assert!(board.get_room(&f.sid, NOW + 3_599).is_ok());
    assert!(matches!(board.get_room(&f.sid, NOW + 3_600), Err(BoardError::NotFound)));
    assert_eq!(msg_count(&board), 0);

    // Post-escrow: lives until t2_slash_start (slot), then pruned with its messages.
    let g = room(&board, &rpc);
    handshake(&board, &g);
    rpc.set_slot(4_000);
    board.post_message(&g.sid, &msg(&g, g.bob(), 3, kind::ESCROW_INIT, escrow_init_body(&g, 5_000)), NOW).unwrap();
    let t2 = 5_000 + 1_500 + 18_000;
    // Wall-clock TTL no longer applies once the escrow exists.
    assert_eq!(board.prune(NOW + 10_000).unwrap().expired_rooms, 0);
    assert!(board.get_room(&g.sid, NOW + 10_000).is_ok());
    rpc.set_slot(t2 - 1);
    assert_eq!(board.prune(NOW + 10_010).unwrap().expired_rooms, 0);
    rpc.set_slot(t2);
    assert_eq!(board.prune(NOW + 10_020).unwrap().expired_rooms, 1);
    assert!(matches!(board.get_room(&g.sid, NOW + 10_020), Err(BoardError::NotFound)));
    assert_eq!(msg_count(&board), 0);
    let rooms: i64 = board.with_conn(|c| c.query_row("SELECT COUNT(*) FROM rooms", [], |r| r.get(0)).unwrap());
    assert_eq!(rooms, 0);
    // ... and the swap id stays burnt.
    let used: i64 = board.with_conn(|c| c.query_row("SELECT COUNT(*) FROM used_swap_ids", [], |r| r.get(0)).unwrap());
    assert_eq!(used, 2);
}
