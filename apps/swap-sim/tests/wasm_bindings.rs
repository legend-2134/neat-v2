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
