//! Structural check of a partially signed `lock_claim` transaction relayed by Bob.
//!
//! Accepted shape (exactly what `Message::new(&[lock_claim_ix], Some(&alice))` compiles to,
//! and what web3.js produces for the same instruction):
//!
//! * legacy message, header `(2 signers, 1 readonly signer, 1 readonly unsigned)`;
//! * account keys `[alice (fee payer), bob, escrow, program_id]`;
//! * exactly one instruction: program `program_id`, accounts `[alice, escrow, bob]`,
//!   data `[1]` (`LOCK_CLAIM`);
//! * signature slot 0 (Alice) empty, slot 1 (Bob) a valid Ed25519 signature of the message.

use base64::Engine as _;
use solana_address::Address;
use solana_transaction::Transaction;

use crate::wire::verify_sig;

pub const LOCK_CLAIM_TAG: u8 = 1;
/// Solana's maximum serialized transaction size.
pub const MAX_TX_BYTES: usize = 1232;

/// Escrow PDA `[b"ptlc", swap_id, bob]`.
pub fn escrow_pda(program_id: &Address, swap_id: &[u8; 32], bob: &[u8; 32]) -> Address {
    Address::find_program_address(&[b"ptlc", swap_id, bob], program_id).0
}

pub fn check_partial_lock_claim(
    tx_base64: &str,
    program_id: &Address,
    alice: &Address,
    bob: &Address,
    escrow: &Address,
) -> Result<Transaction, String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(tx_base64.trim())
        .map_err(|_| "lock_claim tx is not valid base64".to_string())?;
    if raw.len() > MAX_TX_BYTES {
        return Err("lock_claim tx exceeds the Solana packet size".into());
    }
    let tx: Transaction = bincode::deserialize(&raw).map_err(|e| format!("lock_claim tx does not decode: {e}"))?;
    // Canonical encoding only (no trailing bytes or alternative encodings).
    if bincode::serialize(&tx).ok().as_deref() != Some(raw.as_slice()) {
        return Err("lock_claim tx is not canonically encoded".into());
    }
    let m = &tx.message;
    let h = &m.header;
    if (h.num_required_signatures, h.num_readonly_signed_accounts, h.num_readonly_unsigned_accounts) != (2, 1, 1) {
        return Err("lock_claim tx: unexpected message header (must have exactly Alice and Bob as signers)".into());
    }
    let want_keys = [*alice, *bob, *escrow, *program_id];
    if m.account_keys.as_slice() != want_keys {
        return Err("lock_claim tx: account keys must be [alice (fee payer), bob, escrow, program]".into());
    }
    if m.instructions.len() != 1 {
        return Err("lock_claim tx must contain exactly one instruction".into());
    }
    let ix = &m.instructions[0];
    if ix.program_id_index != 3 {
        return Err("lock_claim tx: instruction is not for the escrow program".into());
    }
    if ix.data.as_slice() != [LOCK_CLAIM_TAG] {
        return Err("lock_claim tx: instruction is not lock_claim".into());
    }
    if ix.accounts.as_slice() != [0, 2, 1] {
        return Err("lock_claim tx: accounts must be [alice, escrow, bob]".into());
    }
    if tx.signatures.len() != 2 {
        return Err("lock_claim tx: expected exactly 2 signature slots".into());
    }
    if tx.signatures[0].as_array() != &[0u8; 64] {
        return Err("lock_claim tx: Alice's signature slot must be empty (only the maker signs)".into());
    }
    let msg = tx.message_data();
    if !verify_sig(&bob.to_bytes(), &msg, tx.signatures[1].as_array()) {
        return Err("lock_claim tx: Bob's signature is missing or invalid".into());
    }
    Ok(tx)
}
