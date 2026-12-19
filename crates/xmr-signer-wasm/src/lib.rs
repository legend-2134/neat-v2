//! Zero-network Monero RingCT transaction builder + signer (CLSAG + Bulletproofs+) for the
//! embedded vault, built on monero-oxide's `monero-wallet`.
//!
//! The crate performs no I/O. Every node interaction is a request body this crate *builds* and
//! a response body the caller *fetches* and hands back:
//!
//! 1. `get_output_distribution` (caller) -> [`decoys::OutputDistribution`]
//! 2. [`decoys::DecoyRequest::new`] -> one `/get_outs` body (caller POSTs it exactly once)
//! 3. [`decoys::DecoyRequest::select`] consumes the request with the single response
//!    (fail-closed, no retry path) -> rings
//! 4. `get_fee_estimate` (caller) -> [`fee::parse_fee_estimate`]
//! 5. [`tx::build_and_sign`] -> raw tx, hash, key images, fee, weight (self-verified)
//!
//! The `ptlc_refund_sweep` intent ([`api::refund_sweep_with_vault`]) reuses steps 1-4 for the
//! XMR lock output and, after recovering the shared wallet from the sealed journal and the
//! counterparty's revealed share, sweeps it to the vault with [`tx::build_and_sign_sweep`].
//!
//! [`api`] holds the JSON-level pure functions; [`bindings`] the thin `wasm-bindgen` wrappers.

pub mod api;
pub mod bindings;
pub mod decoys;
pub mod fee;
mod json;
pub mod tx;
pub mod verify;

pub use monero_wallet;

/// Crate-wide error type. Decoy failures are distinct variants so the caller can surface
/// exactly why a transaction was aborted; none of them are retryable from inside the crate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("malformed input: {0}")]
    Malformed(String),
    #[error("node status is not OK: {0}")]
    NodeStatus(String),
    #[error("node response is flagged untrusted")]
    Untrusted,
    #[error("output distribution: {0}")]
    Distribution(&'static str),
    #[error("not enough unlocked rct outputs to build rings ({available} available)")]
    InsufficientOutputs { available: u64 },
    #[error("real output {global_index} is not spendable yet (10-block rule) or beyond the distribution")]
    RealOutputNotSpendable { global_index: u64 },
    #[error("duplicate real input {0}")]
    DuplicateInput(u64),
    #[error("decoy selection hit its draw limit")]
    PickLimit,
    #[error("get_outs response is empty")]
    EmptyResponse,
    #[error("get_outs response has {got} entries, requested {expected}")]
    ResponseLength { expected: usize, got: usize },
    #[error("get_outs entry {position} reports index {got}, requested {expected}")]
    IndexMismatch { position: usize, expected: u64, got: u64 },
    #[error("get_outs entry for index {index} has height {got}, distribution places it at {expected}")]
    HeightMismatch { index: u64, expected: u64, got: u64 },
    #[error("our real input {index} is reported locked")]
    LockedOutput { index: u64 },
    #[error("only {unlocked} unlocked decoys remain for input {index} after discarding locked spares (need 15)")]
    InsufficientDecoys { index: u64, unlocked: usize },
    #[error("get_outs entry for index {index} has an invalid {field}")]
    InvalidPoint { index: u64, field: &'static str },
    #[error("node returned a different key/commitment for our real output {index}")]
    RealOutputMismatch { index: u64 },
    #[error("fee estimate: {0}")]
    Fee(String),
    #[error("address: {0}")]
    Address(String),
    #[error("input is not owned by this vault: {0}")]
    Ownership(String),
    #[error("vault: {0}")]
    Vault(String),
    #[error("refund recovery: {0}")]
    Recovery(String),
    #[error("transaction construction: {0}")]
    Send(String),
    #[error("self-verification failed: {0}")]
    Verify(&'static str),
}

pub type Result<T> = core::result::Result<T, Error>;
