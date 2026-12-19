//! The browser bindings' Solana helpers agree with the real SDK and program.

use rand_core::{OsRng, RngCore};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use swap_sim::{chain::Chain, sim::*};

#[test]
fn wasm_pda_matches_solana_sdk() {
    for _ in 0..64 {
        let (mut pid, mut id, mut bob) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        OsRng.fill_bytes(&mut pid);
        OsRng.fill_bytes(&mut id);
        OsRng.fill_bytes(&mut bob);
        let ours = xmr_wasm::core::find_program_address(&[b"ptlc", &id, &bob], &pid).unwrap();
        let sdk = Address::find_program_address(&[b"ptlc", &id, &bob], &Address::new_from_array(pid));
        assert_eq!((ours.0, ours.1), (sdk.0.to_bytes(), sdk.1));
    }
}

#[test]
fn wasm_lock_claim_instruction_is_accepted_on_chain() {
    let mut chain = Chain::new();
    let (alice, bob) = (Keypair::new(), Keypair::new());
    chain.fund(&alice.pubkey(), 5_000_000_000);
    chain.fund(&bob.pubkey(), 50_000_000_000);
    chain.warp(1_000);
    let n = negotiate(&chain, &mut OsRng, &alice.pubkey(), &bob.pubkey());
    let tl = Timelocks::after(1_000);
    assert!(bob_init(&mut chain, &n, &bob, &alice.pubkey(), 1_000_000_000, &tl).is_ok());
    let b58 = |a: &Address| a.to_string();
    let pda: serde_json::Value = serde_json::from_str(
        &xmr_wasm::core::escrow_pda_json(&b58(&chain.program_id), &hex::encode(n.swap_id), &b58(&bob.pubkey())).unwrap(),
    )
    .unwrap();
    assert_eq!(pda["address"].as_str().unwrap(), b58(&n.escrow));
    let j: serde_json::Value = serde_json::from_str(
        &xmr_wasm::core::lock_claim_ix_json(&b58(&chain.program_id), &b58(&alice.pubkey()), &b58(&n.escrow), &b58(&bob.pubkey())).unwrap(),
    )
    .unwrap();
    let ix = solana_instruction::Instruction {
        program_id: chain.program_id,
        accounts: j["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                let k: Address = a["pubkey"].as_str().unwrap().parse().unwrap();
                if a["is_writable"].as_bool().unwrap() {
                    solana_instruction::AccountMeta::new(k, a["is_signer"].as_bool().unwrap())
                } else {
                    solana_instruction::AccountMeta::new_readonly(k, a["is_signer"].as_bool().unwrap())
                }
            })
            .collect(),
        data: hex::decode(j["data_hex"].as_str().unwrap()).unwrap(),
    };
    assert!(chain.send(ix, &[&alice, &bob]).is_ok());
    assert_eq!(chain.escrow(&n.escrow).unwrap().state, 1);
}

// ---------------------------------------------------------------- OTC taker (Alice) path

fn b58(a: &Address) -> String {
    a.to_string()
}

fn b64(b: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

/// Two wasm sessions (taker = Alice, maker = Bob) complete the board-shaped handshake.
fn wasm_handshake(swap_id: &[u8; 32], alice: &Address, bob: &Address) -> (xmr_wasm::core::Session, [u8; 32], [u8; 32]) {
    use xmr_wasm::core::Session;
    let id = hex::encode(swap_id);
    let mut sa = Session::new("alice", &id, &b58(alice), &b58(bob)).unwrap();
    let mut sb = Session::new("bob", &id, &b58(alice), &b58(bob)).unwrap();
    let (aa, ab) = (sa.announce_json(), sb.announce_json());
    let (ma, mb) = (sa.handshake_json(&ab).unwrap(), sb.handshake_json(&aa).unwrap());
    let va: serde_json::Value = serde_json::from_str(&sa.verify_json(&ab, &mb, "mainnet").unwrap()).unwrap();
    let vb: serde_json::Value = serde_json::from_str(&sb.verify_json(&aa, &ma, "mainnet").unwrap()).unwrap();
    assert_eq!(va, vb);
    let h = |k: &str| -> [u8; 32] { hex::decode(va[k].as_str().unwrap()).unwrap().try_into().unwrap() };
    (sa, h("s_a_point"), h("s_b_point"))
}

/// Bob's partially signed `lock_claim`, built exactly like the maker daemon does
/// (`Message::new(&[lock_claim_ix], Some(&alice))` + `partial_sign`).
fn maker_partial_lock_claim(chain: &Chain, alice: &Address, escrow: &Address, bob: &Keypair) -> solana_transaction::Transaction {
    let ix = chain.lock_claim_ix(alice, escrow, &bob.pubkey());
    let bh = chain.svm.latest_blockhash();
    let mut msg = solana_message::Message::new(&[ix], Some(alice));
    msg.recent_blockhash = bh;
    let mut tx = solana_transaction::Transaction::new_unsigned(msg);
    tx.partial_sign(&[bob], bh);
    tx
}

#[test]
fn wasm_decode_escrow_matches_chain_view() {
    let mut chain = Chain::new();
    let (alice, bob) = (Keypair::new(), Keypair::new());
    chain.fund(&alice.pubkey(), 5_000_000_000);
    chain.fund(&bob.pubkey(), 50_000_000_000);
    chain.warp(2_000);
    let mut swap_id = [0u8; 32];
    OsRng.fill_bytes(&mut swap_id);
    let (_sa, s_a, s_b) = wasm_handshake(&swap_id, &alice.pubkey(), &bob.pubkey());
    let tl = Timelocks::after(2_000);
    let args = swap_sim::chain::InitArgs { swap_id, alice: alice.pubkey(), s_a, s_b, amount: 1_234_567_890, t1c: tl.t1c, t1r: tl.t1r, t2: tl.t2 };
    let ix = chain.init_ix(&bob.pubkey(), &bob.pubkey(), &args);
    assert!(chain.send(ix, &[&bob]).is_ok());
    let (pda, _) = chain.escrow_pda(&swap_id, &bob.pubkey());
    let view = chain.escrow(&pda).unwrap();
    let acc = chain.svm.get_account(&pda).unwrap();
    let j: serde_json::Value = serde_json::from_str(&xmr_wasm::otc::decode_escrow_json(&b64(&acc.data)).unwrap()).unwrap();
    assert_eq!(j["version"], view.version);
    assert_eq!(j["state"], view.state);
    assert_eq!(j["state_name"], "Open");
    assert_eq!(j["bump"], view.bump);
    assert_eq!(j["swap_id"], hex::encode(view.swap_id));
    assert_eq!(j["alice"], bs58_of(&view.alice));
    assert_eq!(j["bob"], bs58_of(&view.bob));
    assert_eq!(j["s_a_point"], hex::encode(view.s_a_point));
    assert_eq!(j["s_b_point"], hex::encode(view.s_b_point));
    assert_eq!(j["revealed_secret"], hex::encode(view.revealed_secret));
    assert_eq!(j["amount"], view.amount.to_string());
    assert_eq!(j["t1_cancel_start"], view.t1c.to_string());
    assert_eq!(j["t1_claim_reveal_end"], view.t1r.to_string());
    assert_eq!(j["t2_slash_start"], view.t2.to_string());
    // The points in the account are exactly the wasm handshake's.
    assert_eq!((view.s_a_point, view.s_b_point), (s_a, s_b));
}

fn bs58_of(b: &[u8; 32]) -> String {
    Address::new_from_array(*b).to_string()
}

#[test]
fn wasm_taker_cosigned_lock_claim_then_finalize_accepted_on_chain() {
    let mut chain = Chain::new();
    let (alice, bob) = (Keypair::new(), Keypair::new());
    chain.fund(&alice.pubkey(), 5_000_000_000);
    chain.fund(&bob.pubkey(), 50_000_000_000);
    chain.warp(1_000);
    let mut swap_id = [0u8; 32];
    OsRng.fill_bytes(&mut swap_id);
    let (session, s_a, s_b) = wasm_handshake(&swap_id, &alice.pubkey(), &bob.pubkey());
    let tl = Timelocks::after(1_000);
    let amount = 1_000_000_000;
    let args = swap_sim::chain::InitArgs { swap_id, alice: alice.pubkey(), s_a, s_b, amount, t1c: tl.t1c, t1r: tl.t1r, t2: tl.t2 };
    let ix = chain.init_ix(&bob.pubkey(), &bob.pubkey(), &args);
    assert!(chain.send(ix, &[&bob]).is_ok());
    let (escrow, _) = chain.escrow_pda(&swap_id, &bob.pubkey());
    let (pid, a, b, e) = (b58(&chain.program_id), b58(&alice.pubkey()), b58(&bob.pubkey()), b58(&escrow));

    // Maker relays a Bob-only lock_claim; the wasm verifier accepts it and returns the message.
    let mut tx = maker_partial_lock_claim(&chain, &alice.pubkey(), &escrow, &bob);
    let partial_b64 = b64(&bincode::serialize(&tx).unwrap());
    let v: serde_json::Value = serde_json::from_str(&xmr_wasm::otc::verify_lock_claim(&partial_b64, &pid, &a, &b, &e, false).unwrap()).unwrap();
    let msg = unb64(v["message_base64"].as_str().unwrap());
    assert_eq!(msg, tx.message_data());
    // A partial for a different escrow / signed by someone else is refused.
    let eve = Keypair::new();
    let forged = maker_partial_lock_claim(&chain, &alice.pubkey(), &escrow, &eve);
    assert!(xmr_wasm::otc::verify_lock_claim(&b64(&bincode::serialize(&forged).unwrap()), &pid, &a, &b, &e, false).is_err());

    // Alice signs the returned message (what wallet signTransaction does) and submits.
    tx.signatures[0] = alice.sign_message(&msg);
    let signed_b64 = b64(&bincode::serialize(&tx).unwrap());
    assert!(xmr_wasm::otc::verify_lock_claim(&signed_b64, &pid, &a, &b, &e, true).is_ok());
    chain.svm.send_transaction(tx).expect("co-signed lock_claim accepted");
    assert_eq!(chain.escrow(&escrow).unwrap().state, 1, "ClaimLocked");

    // wasm-built finalize_claim, signed by Alice only, is accepted and reveals s_a.
    chain.svm.expire_blockhash();
    let bh = chain.svm.latest_blockhash();
    let raw = unb64(&session.finalize_claim_tx(&pid, &a, &e, &bh.to_string()).unwrap());
    let mut ftx: solana_transaction::Transaction = bincode::deserialize(&raw).unwrap();
    assert_eq!(bincode::serialize(&ftx).unwrap(), raw, "canonical encoding");
    assert_eq!(ftx.signatures.len(), 1);
    ftx.signatures[0] = alice.sign_message(&ftx.message_data());
    let before = chain.lamports(&alice.pubkey());
    chain.svm.send_transaction(ftx).expect("finalize_claim accepted");
    let after = chain.escrow(&escrow).unwrap();
    assert_eq!(after.state, 3, "Claimed");
    assert_eq!(after.revealed_secret.to_vec(), raw[raw.len() - 32..].to_vec());
    assert!(chain.lamports(&alice.pubkey()) > before, "Alice received the SOL");
}
