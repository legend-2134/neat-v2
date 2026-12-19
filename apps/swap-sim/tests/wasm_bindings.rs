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

// ---------------------------------------------------------------- crash recovery (resume) paths

const PIN: &str = "741852";

/// Sends a wasm-built single-signer transaction (base64 of the unsigned wire bytes) signed by `who`.
fn send_wasm_tx(chain: &mut Chain, raw: &[u8], who: &Keypair) -> Result<(), solana_transaction_error::TransactionError> {
    let mut tx: solana_transaction::Transaction = bincode::deserialize(raw).unwrap();
    assert_eq!(bincode::serialize(&tx).unwrap(), raw, "canonical encoding");
    assert_eq!(tx.signatures.len(), 1);
    tx.signatures[0] = who.sign_message(&tx.message_data());
    chain.svm.send_transaction(tx).map(|_| ()).map_err(|f| f.err)
}

fn custom_code(e: &solana_transaction_error::TransactionError) -> Option<u32> {
    match e {
        solana_transaction_error::TransactionError::InstructionError(_, solana_instruction::error::InstructionError::Custom(c)) => Some(*c),
        _ => None,
    }
}

struct Journaled {
    id: String,
    vault: xmr_wasm::core::VaultState,
    blob: String,
    s_a: [u8; 32],
    s_b: [u8; 32],
    shared: serde_json::Value,
    escrow: Address,
    tl: Timelocks,
    lock: xmr_core::l1::TxOutput,
}

/// Board-shaped handshake (Alice + Bob wasm sessions), Bob funds the escrow, Alice locks XMR to the
/// real shared address and journals everything a resume needs into a real (sealed) vault journal.
fn journaled_swap(chain: &mut Chain, slot: u64, alice: &Keypair, bob: &Keypair, amount: u64) -> Journaled {
    use xmr_wasm::core::Session;
    let mut swap_id = [0u8; 32];
    OsRng.fill_bytes(&mut swap_id);
    let id = hex::encode(swap_id);
    let (a, b) = (b58(&alice.pubkey()), b58(&bob.pubkey()));
    let mut sa = Session::new("alice", &id, &a, &b).unwrap();
    let mut sb = Session::new("bob", &id, &a, &b).unwrap();
    let (aa, ab) = (sa.announce_json(), sb.announce_json());
    let (ma, mb) = (sa.handshake_json(&ab).unwrap(), sb.handshake_json(&aa).unwrap());
    let shared: serde_json::Value = serde_json::from_str(&sa.verify_json(&ab, &mb, "mainnet").unwrap()).unwrap();
    sb.verify_json(&aa, &ma, "mainnet").unwrap();
    let h = |v: &serde_json::Value, k: &str| -> [u8; 32] { hex::decode(v[k].as_str().unwrap()).unwrap().try_into().unwrap() };
    // Bob's s_b (he reveals it in execute_refund) comes from his own journal entry.
    let bob_entry: serde_json::Value = serde_json::from_str(&sb.journal_entry_json("x", &a, 0, 0, 0)).unwrap();
    let alice_entry: serde_json::Value = serde_json::from_str(&sa.journal_entry_json("x", &b, 0, 0, 0)).unwrap();
    let (s_a, s_b) = (h(&alice_entry, "s_local"), h(&bob_entry, "s_local"));

    let tl = Timelocks::after(slot);
    let args = swap_sim::chain::InitArgs { swap_id, alice: alice.pubkey(), s_a: h(&shared, "s_a_point"), s_b: h(&shared, "s_b_point"), amount: 1_000_000_000, t1c: tl.t1c, t1r: tl.t1r, t2: tl.t2 };
    let ix = chain.init_ix(&bob.pubkey(), &bob.pubkey(), &args);
    assert!(chain.send(ix, &[bob]).is_ok());
    let (escrow, _) = chain.escrow_pda(&swap_id, &bob.pubkey());

    // XMR lock: one output to (P_swap, V_swap) with xmr-core's sender code.
    let p_swap = xmr_core::scalar::decode_prime_order_point(&h(&shared, "p_swap")).unwrap();
    let v_pub = xmr_core::scalar::decode_prime_order_point(&h(&shared, "view_pub")).unwrap();
    let r = xmr_core::scalar::random_nonzero_scalar(&mut OsRng);
    let lock = xmr_core::l1::create_output(&r, &p_swap, &v_pub, 0, amount, 3_000_000);

    let mut vault = xmr_wasm::core::VaultState::create(PIN, b"").unwrap();
    let progress = serde_json::json!({
        "pda": b58(&escrow), "counterparty_sol": b, "t1_cancel_start": tl.t1c, "t1_claim_reveal_end": tl.t1r, "t2_slash_start": tl.t2,
        "program_id": b58(&chain.program_id), "amount_piconeros": amount.to_string(), "amount_lamports": 1_000_000_000u64,
        "required_xmr_confs": 10, "step": "xmr_locked", "xmr_lock_tx_hash": "cd".repeat(32),
        "lock_output": {"tx_pubkey": hex::encode(lock.tx_pubkey), "index_in_tx": lock.index, "one_time_key": hex::encode(lock.one_time_key),
                        "amount_xor": hex::encode(lock.amount_xor), "commitment": hex::encode(lock.commitment), "view_tag": lock.view_tag},
    });
    let blob = vault.journal_record(&sa.journal_entry_progress(&progress.to_string(), "Broadcast").unwrap()).unwrap();
    Journaled { id, vault, blob, s_a, s_b, shared, escrow, tl, lock }
}

/// "Browser reload": nothing survives but the sealed vault + sealed journal.
fn reload(j: &Journaled, blob: &str) -> xmr_wasm::core::VaultState {
    let mut v = xmr_wasm::core::VaultState::unlock(&j.vault.sealed_hex, PIN, b"").unwrap();
    v.journal_load(blob).unwrap();
    v
}

#[test]
fn refund_resume_recovers_swap_key_from_journal_and_wasm_close_is_accepted() {
    use curve25519_dalek::{EdwardsPoint, Scalar};
    let mut chain = Chain::new();
    let (alice, bob) = (Keypair::new(), Keypair::new());
    chain.fund(&alice.pubkey(), 5_000_000_000);
    chain.fund(&bob.pubkey(), 50_000_000_000);
    chain.warp(1_000);
    let amount = 400_000_000_000;
    let j = journaled_swap(&mut chain, 1_000, &alice, &bob, amount);
    let (pid, a, e) = (b58(&chain.program_id), b58(&alice.pubkey()), b58(&j.escrow));
    let id = j.id.clone();

    // Maker never co-signs: lock_cancel at t1c, execute_refund reveals s_b.
    chain.warp(j.tl.t1c);
    assert!(chain.send(chain.op_ix(swap_sim::chain::tag::LOCK_CANCEL, &bob.pubkey(), &j.escrow, None), &[&bob]).is_ok());
    assert!(chain.send(chain.op_ix(swap_sim::chain::tag::EXECUTE_REFUND, &bob.pubkey(), &j.escrow, Some(j.s_b)), &[&bob]).is_ok());

    // Reload, then resume reads the PDA with the wasm decoder.
    let mut v = reload(&j, &j.blob);
    let session = xmr_wasm::core::Session::from_journal(&v, &id).unwrap();
    assert_eq!(session.shared_address(), j.shared["address"].as_str());
    let acc = chain.svm.get_account(&j.escrow).unwrap();
    let pda: serde_json::Value = serde_json::from_str(&xmr_wasm::otc::decode_escrow_json(&b64(&acc.data)).unwrap()).unwrap();
    assert_eq!(pda["state_name"], "Refunded");
    let revealed = pda["revealed_secret"].as_str().unwrap().to_string();
    assert_eq!(revealed, hex::encode(j.s_b));
    // s_b is journaled before close_escrow wipes it.
    let blob2 = v.journal_update(&id, &serde_json::json!({"revealed_secret": revealed, "step": "refund_secret_read"}).to_string()).unwrap();

    // The refund-sweep path's key recovery (sealed vault + sealed journal, inside the signer).
    let hv = xmr_core::vault::HotVault::unseal_bytes(
        &hex::decode(&j.vault.sealed_hex).unwrap(),
        &xmr_core::vault::VaultCredentials { pin: PIN.as_bytes(), wallet_sig_entropy: b"", prf_secret: None },
    )
    .unwrap();
    for (blob, s_b) in [(&j.blob, revealed.as_str()), (&blob2, "")] {
        let rec = xmr_signer_wasm::api::recover_refund_lock(&hv, blob, &id, s_b, &j.lock).unwrap();
        let x = Scalar::from_canonical_bytes(j.s_a).unwrap() + Scalar::from_canonical_bytes(j.s_b).unwrap();
        assert_eq!(*rec.keys.spend, x, "x = s_a + s_b");
        assert_eq!(hex::encode(rec.keys.spend_pub().compress().to_bytes()), j.shared["p_swap"].as_str().unwrap(), "x·G == P_swap");
        assert_eq!(EdwardsPoint::mul_base(&rec.one_time_secret).compress().to_bytes(), j.lock.one_time_key, "one-time key·G == lock output key");
        assert_eq!(rec.amount, amount);
    }
    // A wrong share (Alice's own) is refused.
    assert!(xmr_signer_wasm::api::recover_refund_lock(&hv, &j.blob, &id, &hex::encode(j.s_a), &j.lock).is_err());

    // close_escrow: Bob may not close a Refunded escrow; the wasm-built close by Alice is accepted.
    let rent = chain.lamports(&j.escrow);
    chain.svm.expire_blockhash();
    let bh = chain.svm.latest_blockhash().to_string();
    let by_bob = xmr_wasm::otc::close_escrow_tx_bytes(&pid, &b58(&bob.pubkey()), &e, &bh).unwrap();
    assert_eq!(custom_code(&send_wasm_tx(&mut chain, &by_bob, &bob).unwrap_err()), Some(1), "WrongSigner");
    let before = chain.lamports(&alice.pubkey());
    chain.svm.expire_blockhash();
    let bh = chain.svm.latest_blockhash().to_string();
    let raw = xmr_wasm::otc::close_escrow_tx_bytes(&pid, &a, &e, &bh).unwrap();
    send_wasm_tx(&mut chain, &raw, &alice).expect("Alice's close_escrow accepted");
    assert!(chain.escrow(&j.escrow).is_none(), "escrow closed");
    assert_eq!(chain.lamports(&alice.pubkey()), before + rent - 5_000, "rent recovered (minus the tx fee)");
}

#[test]
fn wasm_slash_grief_accepted_at_t2_then_close() {
    let mut chain = Chain::new();
    let (alice, bob) = (Keypair::new(), Keypair::new());
    chain.fund(&alice.pubkey(), 5_000_000_000);
    chain.fund(&bob.pubkey(), 50_000_000_000);
    chain.warp(1_000);
    let j = journaled_swap(&mut chain, 1_000, &alice, &bob, 400_000_000_000);
    let (pid, a, e) = (b58(&chain.program_id), b58(&alice.pubkey()), b58(&j.escrow));
    // Co-signed lock_claim: the griefing case is a ClaimLocked escrow Alice never finalized.
    let ix = chain.lock_claim_ix(&alice.pubkey(), &j.escrow, &bob.pubkey());
    assert!(chain.send(ix, &[&alice, &bob]).is_ok());
    assert_eq!(chain.escrow(&j.escrow).unwrap().state, 1);
    let id = j.id.clone();
    let v = reload(&j, &j.blob);
    xmr_wasm::core::Session::from_journal(&v, &id).unwrap();

    let slash = |chain: &mut Chain| {
        chain.svm.expire_blockhash();
        let bh = chain.svm.latest_blockhash().to_string();
        let raw = thorchain_b64_decode(&xmr_wasm::otc::slash_grief_tx_b64(&pid, &a, &e, &bh).unwrap());
        send_wasm_tx(chain, &raw, &alice)
    };
    chain.warp(j.tl.t2 - 1);
    assert_eq!(custom_code(&slash(&mut chain).unwrap_err()), Some(3), "TooEarly before t2");
    chain.warp(j.tl.t2);
    let before = chain.lamports(&alice.pubkey());
    slash(&mut chain).expect("slash_grief accepted at t2");
    let after = chain.escrow(&j.escrow).unwrap();
    assert_eq!(after.state, 5, "Slashed");
    assert_eq!(chain.lamports(&alice.pubkey()), before + 1_000_000_000 - 5_000, "Alice paid the escrowed SOL");
    // Second slash refused (terminal), close by Alice accepted.
    assert_eq!(custom_code(&slash(&mut chain).unwrap_err()), Some(2), "BadState");
    chain.svm.expire_blockhash();
    let bh = chain.svm.latest_blockhash().to_string();
    send_wasm_tx(&mut chain, &xmr_wasm::otc::close_escrow_tx_bytes(&pid, &a, &e, &bh).unwrap(), &alice).expect("close after Slashed");
    assert!(chain.escrow(&j.escrow).is_none());
}

fn thorchain_b64_decode(s: &str) -> Vec<u8> {
    unb64(s)
}
