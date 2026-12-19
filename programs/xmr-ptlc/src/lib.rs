//! XMR ↔ SOL Ed25519 PTLC escrow.
//!
//! Byte-for-byte implementation of `formal/XmrPtlc/Spec.lean` (`step`): same
//! checks, same check order, same error codes. Curve arithmetic uses only the
//! native `CURVE25519_EDWARDS` syscalls; no curve library is linked on-chain.
#![no_std]

pub mod curve;
pub mod error;
#[cfg(target_os = "solana")]
pub mod processor;
pub mod state;

#[cfg(target_os = "solana")]
mod entry {
    use pinocchio::{no_allocator, program_entrypoint};

    program_entrypoint!(crate::processor::process_instruction, 4);
    no_allocator!();
}

// SBF: abort via `sol_panic_` with the location only (no `core::fmt`).
// Host (unit tests / constant checks): links `std`'s handler.
pinocchio::nostd_panic_handler!();

/// Instruction tags (first byte of instruction data).
pub mod ix {
    pub const INIT_ESCROW: u8 = 0;
    /// Accounts: `[alice (signer), escrow (writable), bob (signer)]`.
    pub const LOCK_CLAIM: u8 = 1;
    pub const FINALIZE_CLAIM: u8 = 2;
    pub const EXPIRE_CLAIM_LOCK: u8 = 3;
    pub const LOCK_CANCEL: u8 = 4;
    pub const EXECUTE_REFUND: u8 = 5;
    pub const SLASH_GRIEF: u8 = 6;
    pub const CLOSE_ESCROW: u8 = 7;

    /// `init_escrow` data after the tag: swap_id, alice, S_a, S_b (4×32),
    /// amount, t1_cancel_start, t1_claim_reveal_end, t2_slash_start (4×u64 LE).
    pub const INIT_DATA_LEN: usize = 4 * 32 + 4 * 8;
}

/// PDA seed prefix: `[b"ptlc", swap_id, bob]`.
pub const SEED_PREFIX: &[u8] = b"ptlc";
/// Minimum `t1_claim_reveal_end - t1_cancel_start` (slots).
pub const CLAIM_WINDOW_MIN: u64 = 1_500;
/// Minimum `t2_slash_start - t1_claim_reveal_end` (slots).
pub const SLASH_GAP_MIN: u64 = 18_000;
