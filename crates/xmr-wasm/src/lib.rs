//! Browser bindings for the non-custodial Solana ↔ Monero wallet.
//!
//! Every `#[wasm_bindgen]` export is a thin wrapper over a pure-Rust function in
//! [`core`] (returning `Result<_, String>`), so all logic is unit-tested natively.
//! Secrets stay inside opaque handles ([`Vault`], [`PtlcSession`]); only sealed
//! blobs, public keys and explicit recovery exports cross into JavaScript.

pub mod core;
pub mod thor;

use wasm_bindgen::prelude::*;

fn js<T>(r: Result<T, String>) -> Result<T, JsError> {
    r.map_err(|e| JsError::new(&e))
}

/// Embedded Monero staging hot vault (Argon2id + AES-256-GCM).
#[wasm_bindgen]
pub struct Vault(core::VaultState);

#[wasm_bindgen]
impl Vault {
    /// New CSPRNG seed (never derived from a wallet signature). `sig_entropy` is
    /// optional extra KDF input (e.g. a wallet signature over a fixed message).
    #[wasm_bindgen(js_name = create)]
    pub fn create(pin: &str, sig_entropy: &[u8]) -> Result<Vault, JsError> {
        js(core::VaultState::create(pin, sig_entropy)).map(Vault)
    }

    #[wasm_bindgen(js_name = unlock)]
    pub fn unlock(sealed_hex: &str, pin: &str, sig_entropy: &[u8]) -> Result<Vault, JsError> {
        js(core::VaultState::unlock(sealed_hex, pin, sig_entropy)).map(Vault)
    }

    /// Disaster recovery: rebuild from the exported recovery hex and re-seal.
    #[wasm_bindgen(js_name = importRecovery)]
    pub fn import_recovery(recovery_hex: &str, pin: &str, sig_entropy: &[u8]) -> Result<Vault, JsError> {
        js(core::VaultState::import_recovery(recovery_hex, pin, sig_entropy)).map(Vault)
    }

    /// Sealed vault blob (hex) to persist (e.g. IndexedDB).
    #[wasm_bindgen(js_name = sealedHex)]
    pub fn sealed_hex(&self) -> String {
        self.0.sealed_hex.clone()
    }

    /// Standard 95-char address; `network` is "mainnet" | "stagenet" | "testnet".
    pub fn address(&self, network: &str) -> Result<String, JsError> {
        js(self.0.address(network))
    }

    /// Recovery export (hex + checksum). Show once; the user must store it offline.
    #[wasm_bindgen(js_name = exportRecoveryHex)]
    pub fn export_recovery_hex(&self) -> String {
        self.0.export_recovery()
    }

    /// Load an existing sealed journal blob (hex). Empty string = new journal.
    #[wasm_bindgen(js_name = journalLoad)]
    pub fn journal_load(&mut self, blob_hex: &str) -> Result<(), JsError> {
        js(self.0.journal_load(blob_hex))
    }

    /// Record a swap (JSON `xmr_core::journal::Entry`) BEFORE broadcasting; returns
    /// the sealed journal blob (hex) that must be persisted first.
    #[wasm_bindgen(js_name = journalRecord)]
    pub fn journal_record(&mut self, entry_json: &str) -> Result<String, JsError> {
        js(self.0.journal_record(entry_json))
    }

    /// Restore from a backup blob; refuses a blob older than the current journal.
    #[wasm_bindgen(js_name = journalImport)]
    pub fn journal_import(&mut self, blob_hex: &str) -> Result<(), JsError> {
        js(self.0.journal_import(blob_hex))
    }

    /// Pending (not settled) swaps as a JSON array (secret shares redacted).
    #[wasm_bindgen(js_name = journalPending)]
    pub fn journal_pending(&self) -> String {
        self.0.journal_pending_json()
    }
}

/// Validates a THORChain XMR destination / refund address (standard mainnet or
/// stagenet only). Returns the network name.
#[wasm_bindgen(js_name = validateXmrDestination)]
pub fn validate_xmr_destination(addr: &str) -> Result<String, JsError> {
    js(core::validate_xmr_destination(addr))
}

/// One party's side of an `xmr-ptlc` swap: ephemeral key shares, PoK handshake.
#[wasm_bindgen]
pub struct PtlcSession(core::Session);

#[wasm_bindgen]
impl PtlcSession {
    /// `role` is "alice" (XMR seller) or "bob" (SOL funder); keys are base58.
    #[wasm_bindgen(constructor)]
    pub fn new(role: &str, swap_id_hex: &str, alice_sol: &str, bob_sol: &str) -> Result<PtlcSession, JsError> {
        js(core::Session::new(role, swap_id_hex, alice_sol, bob_sol)).map(PtlcSession)
    }

    /// Round 1: JSON `{spend_pub, view_pub}` (hex).
    pub fn announce(&self) -> String {
        self.0.announce_json()
    }

    /// Round 2: our PoK + view share, given the counterparty's round-1 JSON.
    #[wasm_bindgen(js_name = handshakeMessage)]
    pub fn handshake_message(&self, counterparty_announce_json: &str) -> Result<String, JsError> {
        js(self.0.handshake_json(counterparty_announce_json))
    }

    /// Verifies the counterparty (round-1 binding, PoK, rogue-key, degenerate keys)
    /// and returns JSON `{address, p_swap, view_pub, s_a_point, s_b_point}`.
    pub fn verify(&mut self, counterparty_announce_json: &str, counterparty_msg_json: &str, network: &str) -> Result<String, JsError> {
        js(self.0.verify_json(counterparty_announce_json, counterparty_msg_json, network))
    }

    /// Journal entry JSON for this swap (includes our shares; feed straight into
    /// `Vault.journalRecord`, never display).
    #[wasm_bindgen(js_name = journalEntry)]
    pub fn journal_entry(&self, pda: &str, counterparty_sol: &str, t1c: u64, t1r: u64, t2: u64) -> String {
        self.0.journal_entry_json(pda, counterparty_sol, t1c, t1r, t2)
    }
}

/// Escrow PDA `[b"ptlc", swap_id, bob]` → JSON `{address, bump}`.
#[wasm_bindgen(js_name = escrowPda)]
pub fn escrow_pda(program_id: &str, swap_id_hex: &str, bob: &str) -> Result<String, JsError> {
    js(core::escrow_pda_json(program_id, swap_id_hex, bob))
}

/// Co-signed `lock_claim` instruction as JSON `{program_id, accounts, data_hex}`:
/// accounts `[alice (signer, writable), escrow (writable), bob (signer)]`. Bob
/// co-signs only after verifying the XMR lock.
#[wasm_bindgen(js_name = lockClaimInstruction)]
pub fn lock_claim_instruction(program_id: &str, alice: &str, escrow: &str, bob: &str) -> Result<String, JsError> {
    js(core::lock_claim_ix_json(program_id, alice, escrow, bob))
}
