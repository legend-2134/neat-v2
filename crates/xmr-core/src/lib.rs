//! Monero-side cryptography for the XMR <-> SOL point-time-locked-contract swap.
//!
//! All arithmetic is real ed25519 / CryptoNote crypto (curve25519-dalek, original
//! Keccak-256, Argon2id, AES-256-GCM). The crate is `wasm32-unknown-unknown` clean:
//! no threads, no filesystem, and networking only behind traits.
//!
//! | module | purpose |
//! |---|---|
//! | [`scalar`] | group order constants, canonical scalar parsing, strict point decoding |
//! | [`monero`] | Keccak-256, `H_s`, seed -> keys, Monero Base58, standard / integrated / subaddresses |
//! | [`crypto`] | key derivation, stealth keys, view tags, `hash_to_ec`, key images (Monero byte-exact) |
//! | [`pok`] | domain-separated, swap-bound Schnorr proof of knowledge |
//! | [`swap`] | key-share handshake, shared swap address, spend key reconstruction |
//! | [`l1`] | RingCT output creation / view-key scanning / Pedersen amount check |
//! | [`vault`] | Argon2id + AES-256-GCM encrypted hot vault blob, recovery export |
//! | [`lws`] | Light Wallet Server client trait, HTTP body builders, local stub |
//! | [`node_rpc`] | monerod JSON-RPC client and independent lock-inclusion check |
//! | [`split`] | two-leg split & sweep planner with a checkable disclosure audit |

pub mod crypto;
mod field;
pub mod journal;
pub mod l1;
pub mod lws;
pub mod mnemonic;
pub mod monero;
pub mod node_rpc;
pub mod pok;
pub mod scalar;
pub mod split;
pub mod swap;
pub mod vault;

/// Crate-wide error type.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid point encoding")]
    InvalidPoint,
    #[error("point is the identity")]
    IdentityPoint,
    #[error("point has a torsion component")]
    TorsionPoint,
    #[error("invalid or non-canonical scalar")]
    InvalidScalar,
    #[error("invalid base58")]
    InvalidBase58,
    #[error("address checksum mismatch")]
    BadChecksum,
    #[error("unsupported address type or network byte {0}")]
    UnsupportedAddress(u64),
    #[error("invalid address length")]
    InvalidAddressLength,
    #[error("integrated addresses are not accepted as a destination")]
    IntegratedAddressNotAllowed,
    #[error("subaddresses are not accepted as a destination")]
    SubaddressNotAllowed,
    #[error("testnet addresses are not accepted as a destination")]
    TestnetAddressNotAllowed,
    #[error("handshake message does not match the round-1 announcement")]
    AnnouncementMismatch,
    #[error("journal: {0}")]
    Journal(&'static str),
    #[error("missing proof of knowledge")]
    MissingPok,
    #[error("proof of knowledge failed verification")]
    InvalidPok,
    #[error("counterparty spend key equals ours")]
    DuplicateSpendKey,
    #[error("combined spend key is the identity")]
    CancellingSpendKeys,
    #[error("view share does not match announced view key")]
    ViewKeyMismatch,
    #[error("reconstructed key does not match expected public key")]
    KeyMismatch,
    #[error("output does not belong to this key pair")]
    NotOurOutput,
    #[error("amount commitment mismatch")]
    CommitmentMismatch,
    #[error("vault: {0}")]
    Vault(&'static str),
    #[error("vault decryption failed (wrong credentials or tampered blob)")]
    VaultDecrypt,
    #[error("unsupported vault version {0}")]
    VaultVersion(u8),
    #[error("lws: {0}")]
    Lws(String),
    #[error("node: {0}")]
    Node(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("split: {0}")]
    Split(&'static str),
    #[error("audit failed: {0}")]
    Audit(&'static str),
}

pub type Result<T> = core::result::Result<T, Error>;
