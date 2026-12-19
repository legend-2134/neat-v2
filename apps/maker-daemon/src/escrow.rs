//! Self-contained `xmr-ptlc` escrow client: account layout and instruction builders
//! (mirrors `programs/xmr-ptlc/src/{lib,state,processor}.rs`).

use solana_address::Address;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

pub const ESCROW_LEN: usize = 232;
pub const SYSTEM_PROGRAM: Address = Address::new_from_array([0u8; 32]);
pub const SEED_PREFIX: &[u8] = b"ptlc";

pub mod tag {
    pub const INIT_ESCROW: u8 = 0;
    pub const LOCK_CLAIM: u8 = 1;
    pub const FINALIZE_CLAIM: u8 = 2;
    pub const EXPIRE_CLAIM_LOCK: u8 = 3;
    pub const LOCK_CANCEL: u8 = 4;
    pub const EXECUTE_REFUND: u8 = 5;
    pub const SLASH_GRIEF: u8 = 6;
    pub const CLOSE_ESCROW: u8 = 7;
}

pub mod state {
    pub const OPEN: u8 = 0;
    pub const CLAIM_LOCKED: u8 = 1;
    pub const CANCEL_LOCKED: u8 = 2;
    pub const CLAIMED: u8 = 3;
    pub const REFUNDED: u8 = 4;
    pub const SLASHED: u8 = 5;
}

pub fn escrow_pda(program_id: &Address, swap_id: &[u8; 32], bob: &Address) -> Address {
    Address::find_program_address(&[SEED_PREFIX, swap_id, bob.as_ref()], program_id).0
}

/// Decoded escrow account (232 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Escrow {
    pub version: u8,
    pub state: u8,
    pub swap_id: [u8; 32],
    pub alice: [u8; 32],
    pub bob: [u8; 32],
    pub s_a_point: [u8; 32],
    pub s_b_point: [u8; 32],
    pub revealed_secret: [u8; 32],
    pub amount: u64,
    pub t1c: u64,
    pub t1r: u64,
    pub t2: u64,
}

fn a32(d: &[u8], at: usize) -> [u8; 32] {
    d[at..at + 32].try_into().expect("32 bytes")
}
fn u64le(d: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

impl Escrow {
    pub fn decode(d: &[u8]) -> Option<Self> {
        if d.len() != ESCROW_LEN || d[0] != 1 {
            return None;
        }
        Some(Escrow {
            version: d[0],
            state: d[1],
            swap_id: a32(d, 8),
            alice: a32(d, 40),
            bob: a32(d, 72),
            s_a_point: a32(d, 104),
            s_b_point: a32(d, 136),
            revealed_secret: a32(d, 168),
            amount: u64le(d, 200),
            t1c: u64le(d, 208),
            t1r: u64le(d, 216),
            t2: u64le(d, 224),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitArgs {
    pub swap_id: [u8; 32],
    pub alice: Address,
    pub s_a: [u8; 32],
    pub s_b: [u8; 32],
    pub amount: u64,
    pub t1c: u64,
    pub t1r: u64,
    pub t2: u64,
}

pub fn init_ix(program_id: &Address, bob: &Address, a: &InitArgs) -> Instruction {
    let pda = escrow_pda(program_id, &a.swap_id, bob);
    let mut data = vec![tag::INIT_ESCROW];
    data.extend_from_slice(&a.swap_id);
    data.extend_from_slice(a.alice.as_ref());
    data.extend_from_slice(&a.s_a);
    data.extend_from_slice(&a.s_b);
    for v in [a.amount, a.t1c, a.t1r, a.t2] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*bob, true), AccountMeta::new(pda, false), AccountMeta::new_readonly(SYSTEM_PROGRAM, false)],
        data,
    }
}

/// `lock_claim`: `[alice (signer, writable), escrow (writable), bob (co-signer)]`.
pub fn lock_claim_ix(program_id: &Address, alice: &Address, escrow: &Address, bob: &Address) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*alice, true), AccountMeta::new(*escrow, false), AccountMeta::new_readonly(*bob, true)],
        data: vec![tag::LOCK_CLAIM],
    }
}

/// Any other instruction: `[signer (writable, signer), escrow (writable)]` + optional secret.
pub fn op_ix(program_id: &Address, tag: u8, signer: &Address, escrow: &Address, secret: Option<&[u8; 32]>) -> Instruction {
    let mut data = vec![tag];
    if let Some(s) = secret {
        data.extend_from_slice(s);
    }
    Instruction {
        program_id: *program_id,
        accounts: vec![AccountMeta::new(*signer, true), AccountMeta::new(*escrow, false)],
        data,
    }
}

/// Fully signed single-instruction transaction paid by `payer`.
pub fn signed_tx(ix: Instruction, payer: &Keypair, blockhash: Hash) -> Transaction {
    let msg = Message::new(&[ix], Some(&payer.pubkey()));
    let mut tx = Transaction::new_unsigned(msg);
    tx.sign(&[payer], blockhash);
    tx
}

/// The `lock_claim` transaction with only Bob's signature: Alice is fee payer and
/// adds her signature before submitting.
pub fn partial_lock_claim_tx(program_id: &Address, alice: &Address, escrow: &Address, bob: &Keypair, blockhash: Hash) -> Transaction {
    let ix = lock_claim_ix(program_id, alice, escrow, &bob.pubkey());
    let mut msg = Message::new(&[ix], Some(alice));
    msg.recent_blockhash = blockhash;
    let mut tx = Transaction::new_unsigned(msg);
    tx.partial_sign(&[bob], blockhash);
    tx
}

pub fn tx_sig_b58(tx: &Transaction) -> String {
    bs58::encode(tx.signatures.first().map(|s| *s.as_array()).unwrap_or([0; 64])).into_string()
}
