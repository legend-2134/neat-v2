//! Browser bindings for the non-custodial Solana ↔ Monero wallet.
//!
//! Every `#[wasm_bindgen]` export is a thin wrapper over a pure-Rust function in
//! [`core`] (returning `Result<_, String>`), so all logic is unit-tested natively.
//! Secrets stay inside opaque handles ([`Vault`], [`PtlcSession`]); only sealed
//! blobs, public keys and explicit recovery exports cross into JavaScript.

pub mod core;
pub mod otc;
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

    /// Deterministic Monero subaddress for `(major, minor)` (`(0, 0)` = primary address).
    pub fn subaddress(&self, network: &str, major: u32, minor: u32) -> Result<String, JsError> {
        js(self.0.subaddress(network, major, minor))
    }

    /// Next unused account-0 subaddress index (`>= 1`) tracked in the encrypted journal.
    #[wasm_bindgen(js_name = nextSubaddressIndex)]
    pub fn next_subaddress_index(&self) -> u32 {
        self.0.next_subaddress_index()
    }

    /// Recovery export (hex + checksum). Show once; the user must store it offline.
    #[wasm_bindgen(js_name = exportRecoveryHex)]
    pub fn export_recovery_hex(&self) -> String {
        self.0.export_recovery()
    }

    /// Standard 25-word Monero Electrum English mnemonic for offline seed backup.
    #[wasm_bindgen(js_name = exportMnemonic)]
    pub fn export_mnemonic(&self) -> String {
        self.0.export_mnemonic()
    }

    /// Verifies 2+ distinct 1-based word positions (`1..=25`) from the 25-word Monero mnemonic
    /// locally inside WASM without exposing the seed.
    #[wasm_bindgen(js_name = verifySeedWords)]
    pub fn verify_seed_words(&self, positions: &[u32], answers: Vec<String>) -> bool {
        self.0.verify_seed_words(positions, &answers)
    }

    /// LWS request body (`kind` = "login" | "address_info" | "unspent_outs"). Carries the private view
    /// key only; send it to the user's own LWS, never to the Solana RPC.
    #[wasm_bindgen(js_name = lwsRequest)]
    pub fn lws_request(&self, network: &str, kind: &str) -> Result<String, JsError> {
        js(self.0.lws_request(network, kind))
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

    /// Patches a journaled xmr-ptlc entry (`{status?, step?, xmr_lock_tx_hash?, lock_output?,
    /// sweep_tx_hash?, revealed_secret?}`) and returns the sealed journal blob (hex) to persist BEFORE the next
    /// broadcast. A `revealed_secret` must open the journaled counterparty spend point.
    #[wasm_bindgen(js_name = journalUpdate)]
    pub fn journal_update(&mut self, swap_id_hex: &str, patch_json: &str) -> Result<String, JsError> {
        js(self.0.journal_update(swap_id_hex, patch_json))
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

    /// Crash recovery: rebuilds the session for `swap_id_hex` from the vault's loaded journal
    /// inside wasm (shares, swap context, verified counterparty). Nothing secret is returned;
    /// `finalizeClaimTx` works on the rebuilt session exactly as before the reload.
    #[wasm_bindgen(js_name = fromJournal)]
    pub fn from_journal(vault: &Vault, swap_id_hex: &str) -> Result<PtlcSession, JsError> {
        js(core::Session::from_journal(&vault.0, swap_id_hex)).map(PtlcSession)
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

    /// Journal entry with an explicit status ("Prepared" | "Broadcast" | "Settled" | "Failed");
    /// re-recording upserts by swap id.
    #[wasm_bindgen(js_name = journalEntryStatus)]
    pub fn journal_entry_status(&self, pda: &str, counterparty_sol: &str, t1c: u64, t1r: u64, t2: u64, status: &str) -> Result<String, JsError> {
        js(self.0.journal_entry_with_status(pda, counterparty_sol, t1c, t1r, t2, status))
    }

    /// Journal entry from public progress JSON (see `core::Session::journal_entry_progress`);
    /// includes our shares and the counterparty's view share: feed straight into
    /// `Vault.journalRecord`, never display.
    #[wasm_bindgen(js_name = journalEntryProgress)]
    pub fn journal_entry_progress(&self, progress_json: &str, status: &str) -> Result<String, JsError> {
        js(self.0.journal_entry_progress(progress_json, status))
    }

    /// Unsigned `finalize_claim` transaction (base64, zero signatures): accounts
    /// `[alice (signer, writable), escrow (writable)]`, data `[2] || s_a`. Alice only,
    /// after `verify`. `s_a` leaves wasm only inside this transaction (revealed on-chain by design).
    #[wasm_bindgen(js_name = finalizeClaimTx)]
    pub fn finalize_claim_tx(&self, program_id: &str, alice: &str, escrow: &str, recent_blockhash: &str) -> Result<String, JsError> {
        js(self.0.finalize_claim_tx(program_id, alice, escrow, recent_blockhash))
    }
}

/// Unsigned `slash_grief` (base64, one zeroed signature slot): accounts `[alice (signer,
/// writable), escrow (writable)]`, data `[6]`. Valid in any non-terminal state at slot >= t2.
#[wasm_bindgen(js_name = slashGriefTx)]
pub fn slash_grief_tx(program_id: &str, alice: &str, escrow: &str, recent_blockhash: &str) -> Result<String, JsError> {
    js(otc::slash_grief_tx_b64(program_id, alice, escrow, recent_blockhash))
}

/// Unsigned `close_escrow` (base64): accounts `[closer (signer, writable), escrow (writable)]`,
/// data `[7]`. Alice closes after Refunded / Slashed, Bob after Claimed (recovers the rent).
#[wasm_bindgen(js_name = closeEscrowTx)]
pub fn close_escrow_tx(program_id: &str, closer: &str, escrow: &str, recent_blockhash: &str) -> Result<String, JsError> {
    js(otc::close_escrow_tx_b64(program_id, closer, escrow, recent_blockhash))
}

/// Decodes the 232-byte xmr-ptlc escrow account (base64 account data) into JSON
/// `{version, state, state_name, bump, swap_id, alice, bob, s_a_point, s_b_point,
/// revealed_secret, amount, t1_cancel_start, t1_claim_reveal_end, t2_slash_start}`
/// (u64 fields as decimal strings).
#[wasm_bindgen(js_name = decodeEscrow)]
pub fn decode_escrow(account_data_base64: &str) -> Result<String, JsError> {
    js(otc::decode_escrow_json(account_data_base64))
}

/// Checks the maker's partially signed `lock_claim` (exact shape + Bob's Ed25519
/// signature, Alice's slot empty). Returns JSON `{message_base64, recent_blockhash,
/// transaction_base64}`: the message bytes are what Alice's wallet signs.
#[wasm_bindgen(js_name = verifyLockClaimPartial)]
pub fn verify_lock_claim_partial(tx_base64: &str, program_id: &str, alice: &str, bob: &str, escrow: &str) -> Result<String, JsError> {
    js(otc::verify_lock_claim(tx_base64, program_id, alice, bob, escrow, false))
}

/// Same checks on the wallet-returned transaction, additionally requiring Alice's valid signature.
#[wasm_bindgen(js_name = verifyLockClaimSigned)]
pub fn verify_lock_claim_signed(tx_base64: &str, program_id: &str, alice: &str, bob: &str, escrow: &str) -> Result<String, JsError> {
    js(otc::verify_lock_claim(tx_base64, program_id, alice, bob, escrow, true))
}

/// Strict Ed25519 verification (base58 pubkey / signature), as the OTC board does.
#[wasm_bindgen(js_name = ed25519Verify)]
pub fn ed25519_verify(pubkey_b58: &str, message: &[u8], signature_b58: &str) -> bool {
    otc::ed25519_verify_b58(pubkey_b58, message, signature_b58)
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

// ---------------------------------------------------------------- THORChain
// u64 amounts cross the JS boundary as decimal strings (no floats, no BigInt plumbing).

fn u64s(s: &str, what: &str) -> Result<u64, JsError> {
    s.parse::<u64>().map_err(|_| JsError::new(&format!("{what}: expected a decimal u64")))
}

#[wasm_bindgen(js_name = thorPoolsPath)]
pub fn thor_pools_path() -> String {
    thor::pools_path()
}

#[wasm_bindgen(js_name = thorInboundPath)]
pub fn thor_inbound_path() -> String {
    thor::inbound_path()
}

#[wasm_bindgen(js_name = thorLastblockPath)]
pub fn thor_lastblock_path() -> String {
    thor::lastblock_path()
}

#[wasm_bindgen(js_name = thorMemoByHashPath)]
pub fn thor_memo_by_hash_path(hash: &str) -> String {
    thor::memo_by_hash_path(hash)
}

#[wasm_bindgen(js_name = thorMemoCheckPath)]
pub fn thor_memo_check_path(asset: &str, amount_1e8: &str) -> Result<String, JsError> {
    Ok(thor::memo_check_path(asset, u64s(amount_1e8, "amount_1e8")?))
}

/// Validated `/thorchain/quote/swap?...` path from JSON params.
#[wasm_bindgen(js_name = thorQuoteSwapPath)]
pub fn thor_quote_swap_path(params_json: &str) -> Result<String, JsError> {
    js(thor::quote_swap_path(params_json))
}

/// `{status: LIVE|PAUSED|PENDING_LAUNCH, ...}` for an asset.
#[wasm_bindgen(js_name = thorPoolStatus)]
pub fn thor_pool_status(pools_body: &str, inbound_body: &str, asset: &str) -> Result<String, JsError> {
    js(thor::pool_status(pools_body, inbound_body, asset))
}

#[wasm_bindgen(js_name = thorSummarizeQuote)]
pub fn thor_summarize_quote(quote_body: &str) -> Result<String, JsError> {
    js(thor::summarize_quote(quote_body))
}

/// THORChain XMR destination/refund check (Monero mainnet standard address only).
#[wasm_bindgen(js_name = thorValidateXmrAddress)]
pub fn thor_validate_xmr_address(addr: &str) -> Result<(), JsError> {
    js(thor::validate_thor_xmr_address(addr))
}

#[wasm_bindgen(js_name = lamportsToThor1e8)]
pub fn lamports_to_thor_1e8(lamports: &str) -> Result<String, JsError> {
    Ok(thorchain_router::units::lamports_to_thor_1e8(u64s(lamports, "lamports")?).to_string())
}

#[wasm_bindgen(js_name = piconerosToThor1e8)]
pub fn piconeros_to_thor_1e8(piconeros: &str) -> Result<String, JsError> {
    Ok(thorchain_router::units::piconeros_to_thor_1e8(u64s(piconeros, "piconeros")?).to_string())
}

/// SOL → any THORChain L1 asset unsigned Transfer + SPL Memo transaction (JSON with `transaction_base64`).
#[allow(clippy::too_many_arguments)]
#[wasm_bindgen(js_name = buildSolInboundSwapTx)]
pub fn build_sol_inbound_swap_tx(payer: &str, lamports: &str, recent_blockhash: &str, expected_to_asset: &str, expected_destination: &str, quote_body: &str, inbound_body: &str, now_unix: f64) -> Result<String, JsError> {
    js(thor::build_sol_inbound_swap_tx(payer, u64s(lamports, "lamports")?, recent_blockhash, expected_to_asset, expected_destination, quote_body, inbound_body, now_unix as i64))
}

/// SOL → XMR unsigned Transfer + SPL Memo transaction (JSON with `transaction_base64`).
#[wasm_bindgen(js_name = buildSolToXmrTx)]
pub fn build_sol_to_xmr_tx(payer: &str, lamports: &str, recent_blockhash: &str, xmr_destination: &str, quote_body: &str, inbound_body: &str, now_unix: f64) -> Result<String, JsError> {
    js(thor::build_sol_to_xmr_tx(payer, u64s(lamports, "lamports")?, recent_blockhash, xmr_destination, quote_body, inbound_body, now_unix as i64))
}

#[wasm_bindgen(js_name = xmrToSolMemo)]
pub fn xmr_to_sol_memo(sol_destination: &str, xmr_refund: &str, limit_1e8: &str, interval: u32, quantity: u32, affiliate: &str, affiliate_bps: u16) -> Result<String, JsError> {
    js(thor::xmr_to_sol_memo(sol_destination, xmr_refund, limit_1e8, interval.into(), quantity.into(), affiliate, affiliate_bps))
}

#[wasm_bindgen(js_name = encodeMemolessAmount)]
pub fn encode_memoless_amount(ref_count: &str, desired_piconeros: &str, reference: &str, dust_1e8: &str) -> Result<String, JsError> {
    js(thor::encode_memoless_amount(u64s(ref_count, "ref_count")?, u64s(desired_piconeros, "piconeros")?, reference, u64s(dust_1e8, "dust")?))
}

#[wasm_bindgen(js_name = decodeMemolessReference)]
pub fn decode_memoless_reference(ref_count: &str, piconeros: &str) -> Result<String, JsError> {
    js(thor::decode_memoless_reference(u64s(ref_count, "ref_count")?, u64s(piconeros, "piconeros")?))
}

#[wasm_bindgen(js_name = memolessPreflight)]
pub fn memoless_preflight(config_json: &str, registration_body: &str, asset: &str, memo: &str, check_body: &str, amount_1e8: &str, current_height: f64) -> Result<String, JsError> {
    js(thor::memoless_preflight(config_json, registration_body, asset, memo, check_body, u64s(amount_1e8, "amount_1e8")?, current_height as i64))
}

/// HybridRouter decision on pre-fetched THORNode bodies (+ optional maker quote wire hex).
#[wasm_bindgen(js_name = routeDecision)]
pub fn route_decision(req_json: &str, pools_body: &str, inbound_body: &str, quote_body: &str, quote_error: &str, rfq_quote_hex: &str, now_ms: f64) -> Result<String, JsError> {
    js(thor::route_decision(req_json, pools_body, inbound_body, quote_body, quote_error, rfq_quote_hex, now_ms as u64))
}
