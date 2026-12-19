//! Pure-Rust logic behind the wasm exports (natively testable).

use curve25519_dalek::edwards::CompressedEdwardsY;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmr_core::{
    journal::{Entry, Journal, PtlcEntry, SwapStatus},
    monero::{parse_thorchain_destination, Network},
    pok::{PokProof, Role, SwapContext},
    swap::{verify_counterparty, Announcement, HandshakeMsg, PartyKeys},
    vault::{HotVault, KdfParams, SealedVault, VaultCredentials},
};
use zeroize::Zeroizing;

pub type R<T> = Result<T, String>;

fn e<E: core::fmt::Display>(x: E) -> String {
    x.to_string()
}

pub fn network(s: &str) -> R<Network> {
    match s {
        "mainnet" => Ok(Network::Mainnet),
        "stagenet" => Ok(Network::Stagenet),
        "testnet" => Ok(Network::Testnet),
        _ => Err(format!("unknown network {s:?}")),
    }
}

fn hex32(s: &str) -> R<[u8; 32]> {
    let v = hex::decode(s).map_err(e)?;
    v.try_into().map_err(|_| "expected 32 bytes of hex".to_string())
}

pub fn sol_key(s: &str) -> R<[u8; 32]> {
    let v = bs58::decode(s).into_vec().map_err(e)?;
    v.try_into().map_err(|_| "expected a 32-byte base58 Solana address".to_string())
}

// ---------------------------------------------------------------- vault

pub struct VaultState {
    vault: HotVault,
    pub sealed_hex: String,
    journal: Journal,
}

impl VaultState {
    fn seal_new(vault: HotVault, pin: &str, sig_entropy: &[u8], kdf: KdfParams) -> R<Self> {
        if pin.len() < 6 {
            return Err("PIN must be at least 6 characters".into());
        }
        let creds = VaultCredentials { pin: pin.as_bytes(), wallet_sig_entropy: sig_entropy, prf_secret: None };
        let sealed = vault.seal(&creds, kdf, &mut OsRng).map_err(e)?;
        Ok(Self { vault, sealed_hex: sealed.to_hex(), journal: Journal::new() })
    }

    pub fn create(pin: &str, sig_entropy: &[u8]) -> R<Self> {
        Self::seal_new(HotVault::generate(&mut OsRng), pin, sig_entropy, KdfParams::default())
    }

    pub fn unlock(sealed_hex: &str, pin: &str, sig_entropy: &[u8]) -> R<Self> {
        let sealed = SealedVault::from_hex(sealed_hex).map_err(e)?;
        let creds = VaultCredentials { pin: pin.as_bytes(), wallet_sig_entropy: sig_entropy, prf_secret: None };
        let vault = HotVault::unseal(&sealed, &creds).map_err(e)?;
        Ok(Self { vault, sealed_hex: sealed_hex.to_string(), journal: Journal::new() })
    }

    pub fn import_recovery(recovery_hex: &str, pin: &str, sig_entropy: &[u8]) -> R<Self> {
        let vault = HotVault::import_recovery(recovery_hex).map_err(e)?;
        Self::seal_new(vault, pin, sig_entropy, KdfParams::default())
    }

    pub fn address(&self, net: &str) -> R<String> {
        Ok(self.vault.address(network(net)?).to_base58())
    }

    pub fn export_recovery(&self) -> String {
        self.vault.export_recovery_hex().to_string()
    }

    /// LWS `/login` or `/get_address_info` request body. It necessarily carries the
    /// private VIEW key (never the spend key); send it only to the user's own LWS.
    pub fn lws_request(&self, net: &str, kind: &str) -> R<String> {
        use xmr_core::lws::requests;
        let keys = self.vault.keys();
        let addr = self.vault.address(network(net)?);
        let body = match kind {
            "login" => requests::to_json(&requests::login(&addr, &keys.view, true)),
            "address_info" => requests::to_json(&requests::address_info(&addr, &keys.view)),
            "unspent_outs" => requests::to_json(&requests::unspent_outs(&addr, &keys.view, 0, 0)),
            _ => return Err("kind must be login, address_info or unspent_outs".into()),
        };
        body.map(|z| z.to_string()).map_err(e)
    }

    pub fn journal_load(&mut self, blob_hex: &str) -> R<()> {
        if blob_hex.is_empty() {
            self.journal = Journal::new();
            return Ok(());
        }
        let blob = hex::decode(blob_hex).map_err(e)?;
        self.journal = Journal::open(&blob, &self.vault.journal_key()).map_err(e)?;
        Ok(())
    }

    pub fn journal_record(&mut self, entry_json: &str) -> R<String> {
        let entry: Entry = serde_json::from_str(entry_json).map_err(e)?;
        let blob = self.journal.record_before_broadcast(entry, &self.vault.journal_key(), &mut OsRng).map_err(e)?;
        Ok(hex::encode(blob))
    }

    pub fn journal_import(&mut self, blob_hex: &str) -> R<()> {
        let blob = hex::decode(blob_hex).map_err(e)?;
        self.journal.import(&blob, &self.vault.journal_key()).map_err(e)
    }

    pub fn journal_pending_json(&self) -> String {
        let v: Vec<Value> = self
            .journal
            .pending()
            .map(|en| match en {
                Entry::Memoless(m) => serde_json::to_value(m).unwrap_or(Value::Null),
                Entry::Ptlc(p) => json!({
                    "kind": "ptlc", "swap_id": hex::encode(p.swap_id), "role": p.role, "pda": p.pda,
                    "counterparty_sol": p.counterparty_sol, "t1_cancel_start": p.t1_cancel_start,
                    "t1_claim_reveal_end": p.t1_claim_reveal_end, "t2_slash_start": p.t2_slash_start,
                    "status": p.status,
                }),
            })
            .collect();
        Value::Array(v).to_string()
    }
}

pub fn validate_xmr_destination(addr: &str) -> R<String> {
    let a = parse_thorchain_destination(addr).map_err(e)?;
    Ok(match a.network {
        Network::Mainnet => "mainnet",
        Network::Stagenet => "stagenet",
        Network::Testnet => "testnet",
    }
    .into())
}

// ---------------------------------------------------------------- xmr-ptlc

pub struct Session {
    keys: PartyKeys,
    ctx: SwapContext,
    shared: Option<(String, [u8; 32], [u8; 32])>, // (address, s_a_point, s_b_point)
}

fn ann_json(a: &Announcement) -> String {
    json!({"spend_pub": hex::encode(a.spend_pub), "view_pub": hex::encode(a.view_pub)}).to_string()
}

/// Rejects any key outside `allowed` (the board's bodies are `deny_unknown_fields`).
fn only_keys(v: &Value, allowed: &[&str], what: &str) -> R<()> {
    let obj = v.as_object().ok_or(format!("{what} must be a JSON object"))?;
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(format!("{what}: unknown field {k:?}")),
        None => Ok(()),
    }
}

/// Board round-1 body `{spend_pub, view_pub, commitment?}` (otc-board `AnnounceBody`).
fn parse_ann(s: &str) -> R<Announcement> {
    let v: Value = serde_json::from_str(s).map_err(e)?;
    only_keys(&v, &["spend_pub", "view_pub", "commitment"], "announce")?;
    if let Some(c) = v.get("commitment").filter(|c| !c.is_null()) {
        hex32(c.as_str().ok_or("commitment must be hex")?)?;
    }
    Ok(Announcement {
        spend_pub: hex32(v["spend_pub"].as_str().ok_or("spend_pub")?)?,
        view_pub: hex32(v["view_pub"].as_str().ok_or("view_pub")?)?,
    })
}

/// Board round-2 body `{spend_pub, view_pub, view_share, pok}` (otc-board `HandshakeBody`;
/// `pok` = 128 hex chars `R || z`, mandatory).
fn parse_handshake(s: &str) -> R<HandshakeMsg> {
    let v: Value = serde_json::from_str(s).map_err(e)?;
    only_keys(&v, &["spend_pub", "view_pub", "view_share", "pok"], "handshake")?;
    let pok_hex = v["pok"].as_str().ok_or("handshake: pok (128 hex chars) is required")?;
    if pok_hex.len() != 128 {
        return Err("handshake: pok must be 128 hex chars (R || z)".into());
    }
    let b: [u8; 64] = hex::decode(pok_hex).map_err(e)?.try_into().map_err(|_| "pok must be 64 bytes")?;
    Ok(HandshakeMsg {
        spend_pub: hex32(v["spend_pub"].as_str().ok_or("spend_pub")?)?,
        view_pub: hex32(v["view_pub"].as_str().ok_or("view_pub")?)?,
        view_share: Zeroizing::new(hex32(v["view_share"].as_str().ok_or("view_share")?)?),
        pok: Some(PokProof::from_bytes(&b)),
    })
}

fn parse_status(s: &str) -> R<SwapStatus> {
    match s {
        "Prepared" => Ok(SwapStatus::Prepared),
        "Broadcast" => Ok(SwapStatus::Broadcast),
        "Settled" => Ok(SwapStatus::Settled),
        "Failed" => Ok(SwapStatus::Failed),
        _ => Err(format!("unknown journal status {s:?} (Prepared | Broadcast | Settled | Failed)")),
    }
}

impl Session {
    pub fn new(role: &str, swap_id_hex: &str, alice_sol: &str, bob_sol: &str) -> R<Self> {
        let role = match role {
            "alice" => Role::Alice,
            "bob" => Role::Bob,
            _ => return Err("role must be \"alice\" or \"bob\"".into()),
        };
        let ctx = SwapContext {
            swap_id: hex32(swap_id_hex)?,
            alice_sol_pubkey: sol_key(alice_sol)?,
            bob_sol_pubkey: sol_key(bob_sol)?,
        };
        Ok(Self { keys: PartyKeys::generate(role, &mut OsRng), ctx, shared: None })
    }

    pub fn announce_json(&self) -> String {
        ann_json(&self.keys.announce())
    }

    pub fn handshake_json(&self, counterparty_announce_json: &str) -> R<String> {
        let cp = parse_ann(counterparty_announce_json)?;
        let m = self.keys.handshake_msg(&self.ctx, &cp.spend_pub, &mut OsRng).map_err(e)?;
        let pok = m.pok.ok_or("handshake produced no PoK")?;
        Ok(json!({
            "spend_pub": hex::encode(m.spend_pub),
            "view_pub": hex::encode(m.view_pub),
            "view_share": hex::encode(*m.view_share),
            "pok": hex::encode(pok.to_bytes()),
        })
        .to_string())
    }

    pub fn verify_json(&mut self, cp_announce: &str, cp_msg: &str, net: &str) -> R<String> {
        let ann = parse_ann(cp_announce)?;
        let msg = parse_handshake(cp_msg)?;
        let cp = verify_counterparty(&self.ctx, self.keys.role(), &self.keys.spend_pub(), &ann, &msg).map_err(e)?;
        let shared = self.keys.derive_shared(&cp, network(net)?).map_err(e)?;
        let (s_a, s_b) = match self.keys.role() {
            Role::Alice => (self.keys.spend_pub(), msg.spend_pub),
            Role::Bob => (msg.spend_pub, self.keys.spend_pub()),
        };
        let address = shared.address.to_base58();
        self.shared = Some((address.clone(), s_a, s_b));
        Ok(json!({
            "address": address,
            "p_swap": hex::encode(shared.p_swap.compress().to_bytes()),
            "view_pub": hex::encode(shared.view_pub.compress().to_bytes()),
            "s_a_point": hex::encode(s_a),
            "s_b_point": hex::encode(s_b),
        })
        .to_string())
    }

    pub fn journal_entry_json(&self, pda: &str, counterparty_sol: &str, t1c: u64, t1r: u64, t2: u64) -> String {
        self.journal_entry_status_json(pda, counterparty_sol, t1c, t1r, t2, SwapStatus::Prepared)
    }

    /// Same entry with an explicit status (progress updates upsert by swap id).
    pub fn journal_entry_with_status(&self, pda: &str, counterparty_sol: &str, t1c: u64, t1r: u64, t2: u64, status: &str) -> R<String> {
        Ok(self.journal_entry_status_json(pda, counterparty_sol, t1c, t1r, t2, parse_status(status)?))
    }

    fn journal_entry_status_json(&self, pda: &str, counterparty_sol: &str, t1c: u64, t1r: u64, t2: u64, status: SwapStatus) -> String {
        let entry = Entry::Ptlc(PtlcEntry {
            swap_id: self.ctx.swap_id,
            role: match self.keys.role() {
                Role::Alice => "alice",
                Role::Bob => "bob",
            }
            .into(),
            s_local: self.keys.spend_share().to_bytes(),
            v_local: self.keys.view_share().to_bytes(),
            pda: pda.into(),
            counterparty_sol: counterparty_sol.into(),
            t1_cancel_start: t1c,
            t1_claim_reveal_end: t1r,
            t2_slash_start: t2,
            status,
        });
        serde_json::to_string(&entry).unwrap_or_default()
    }

    /// Unsigned `finalize_claim` transaction (base64, one zeroed signature slot) carrying
    /// `[2] || s_a`. Alice only, and only after `verify` accepted the counterparty. The
    /// secret leaves wasm solely inside this serialized transaction, which Alice's wallet
    /// signs and which reveals `s_a` on-chain by design.
    pub fn finalize_claim_tx(&self, program_id: &str, alice: &str, escrow: &str, recent_blockhash: &str) -> R<String> {
        if self.keys.role() != Role::Alice {
            return Err("finalize_claim is Alice's instruction".into());
        }
        if self.shared.is_none() {
            return Err("verify the counterparty handshake before building finalize_claim".into());
        }
        if sol_key(alice)? != self.ctx.alice_sol_pubkey {
            return Err("alice does not match this session's Alice".into());
        }
        let s_a = Zeroizing::new(self.keys.spend_share().to_bytes());
        let tx = crate::otc::finalize_claim_tx_bytes(program_id, alice, escrow, recent_blockhash, &s_a)?;
        Ok(thorchain_router::solana::base64_encode(&Zeroizing::new(tx)))
    }

    pub fn shared_address(&self) -> Option<&str> {
        self.shared.as_ref().map(|s| s.0.as_str())
    }
}

// ---------------------------------------------------------------- Solana helpers

/// `find_program_address` (pure: SHA-256 + off-curve check, no syscall).
pub fn find_program_address(seeds: &[&[u8]], program_id: &[u8; 32]) -> Option<([u8; 32], u8)> {
    for bump in (0..=255u8).rev() {
        let mut h = Sha256::new();
        for s in seeds {
            h.update(s);
        }
        h.update([bump]);
        h.update(program_id);
        h.update(b"ProgramDerivedAddress");
        let out: [u8; 32] = h.finalize().into();
        if CompressedEdwardsY(out).decompress().is_none() {
            return Some((out, bump));
        }
    }
    None
}

pub fn escrow_pda_json(program_id: &str, swap_id_hex: &str, bob: &str) -> R<String> {
    let (addr, bump) = find_program_address(&[b"ptlc", &hex32(swap_id_hex)?, &sol_key(bob)?], &sol_key(program_id)?)
        .ok_or("no viable bump")?;
    Ok(json!({"address": bs58::encode(addr).into_string(), "bump": bump}).to_string())
}

pub fn lock_claim_ix_json(program_id: &str, alice: &str, escrow: &str, bob: &str) -> R<String> {
    for k in [program_id, alice, escrow, bob] {
        sol_key(k)?;
    }
    if alice == bob {
        return Err("alice and bob must differ".into());
    }
    Ok(json!({
        "program_id": program_id,
        "accounts": [
            {"pubkey": alice, "is_signer": true, "is_writable": true},
            {"pubkey": escrow, "is_signer": false, "is_writable": true},
            {"pubkey": bob, "is_signer": true, "is_writable": false},
        ],
        "data_hex": "01",
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "11111111111111111111111111111112";
    const B: &str = "SysvarRent111111111111111111111111111111111";

    #[test]
    fn handshake_between_two_sessions_agrees() {
        let id = hex::encode([5u8; 32]);
        let mut alice = Session::new("alice", &id, A, B).unwrap();
        let mut bob = Session::new("bob", &id, A, B).unwrap();
        let (aa, ab) = (alice.announce_json(), bob.announce_json());
        let (ma, mb) = (alice.handshake_json(&ab).unwrap(), bob.handshake_json(&aa).unwrap());
        let va: Value = serde_json::from_str(&alice.verify_json(&ab, &mb, "mainnet").unwrap()).unwrap();
        let vb: Value = serde_json::from_str(&bob.verify_json(&aa, &ma, "mainnet").unwrap()).unwrap();
        assert_eq!(va, vb);
        assert!(va["address"].as_str().unwrap().starts_with('4'));
        // Tampered round 2 (view key swapped after round 1) is rejected.
        let mut forged: Value = serde_json::from_str(&mb).unwrap();
        forged["view_pub"] = Value::String(va["p_swap"].as_str().unwrap().into());
        assert!(alice.verify_json(&ab, &forged.to_string(), "mainnet").is_err());
        // Journal entry carries our shares but the pending view redacts them.
        let entry = alice.journal_entry_json("Pda", B, 1, 2, 3);
        assert!(entry.contains("s_local"));
    }

    #[test]
    fn board_shaped_bodies_and_finalize_claim_tx() {
        use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
        use otc_board::wire::{AnnounceBody, HandshakeBody};
        let id = hex::encode([7u8; 32]);
        let mut alice = Session::new("alice", &id, A, B).unwrap();
        let bob = Session::new("bob", &id, A, B).unwrap();
        // Our round-1 / round-2 JSON parses as the board's strict (deny_unknown_fields) bodies.
        let aa: AnnounceBody = serde_json::from_str(&alice.announce_json()).unwrap();
        assert!(aa.commitment.is_none());
        let ab = bob.announce_json();
        let mb = bob.handshake_json(&alice.announce_json()).unwrap();
        let hb: HandshakeBody = serde_json::from_str(&mb).unwrap();
        assert_eq!(hb.pok.len(), 128);
        hb.to_msg().unwrap();
        // The board's own serialization (with an optional commitment) is accepted back.
        let mut with_commit: AnnounceBody = serde_json::from_str(&ab).unwrap();
        with_commit.commitment = Some("cd".repeat(32));
        let ab_board = serde_json::to_string(&with_commit).unwrap();
        let mb_board = serde_json::to_string(&hb).unwrap();
        // finalize_claim refuses before the counterparty is verified.
        const PID: &str = "Stake11111111111111111111111111111111111111";
        const ESC: &str = "SysvarC1ock11111111111111111111111111111111";
        assert!(alice.finalize_claim_tx(PID, A, ESC, B).unwrap_err().contains("verify"));
        // Unknown fields / missing PoK are refused (the board would refuse them too).
        let mut extra: Value = serde_json::from_str(&mb_board).unwrap();
        extra["s_a"] = Value::String("00".into());
        assert!(alice.verify_json(&ab_board, &extra.to_string(), "mainnet").unwrap_err().contains("unknown field"));
        let mut nopok: Value = serde_json::from_str(&mb_board).unwrap();
        nopok.as_object_mut().unwrap().remove("pok");
        assert!(alice.verify_json(&ab_board, &nopok.to_string(), "mainnet").unwrap_err().contains("pok"));
        let v: Value = serde_json::from_str(&alice.verify_json(&ab_board, &mb_board, "mainnet").unwrap()).unwrap();
        // finalize_claim carries s_a with s_a·G == S_a, and only Alice may build it.
        let tx = thorchain_router::solana::base64_decode(&alice.finalize_claim_tx(PID, A, ESC, B).unwrap()).unwrap();
        let s_a: [u8; 32] = tx[tx.len() - 32..].try_into().unwrap();
        assert_eq!(tx[tx.len() - 33], 2);
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_a)).unwrap();
        assert_eq!(hex::encode(EdwardsPoint::mul_base(&s).compress().to_bytes()), v["s_a_point"].as_str().unwrap());
        assert!(alice.finalize_claim_tx(PID, B, ESC, B).is_err(), "alice mismatch");
        assert!(bob.finalize_claim_tx(PID, A, ESC, B).unwrap_err().contains("Alice"));
        // Status-aware journal entries.
        let e: Value = serde_json::from_str(&alice.journal_entry_with_status("Pda", B, 1, 2, 3, "Broadcast").unwrap()).unwrap();
        assert_eq!(e["status"], "Broadcast");
        assert!(alice.journal_entry_with_status("Pda", B, 1, 2, 3, "Done").is_err());
    }

    #[test]
    fn pda_matches_solana_reference_and_lock_claim_layout() {
        // Cross-checked in apps/swap-sim against solana-address's find_program_address.
        let pid = [3u8; 32];
        let (addr, _bump) = find_program_address(&[b"ptlc", &[1u8; 32], &[2u8; 32]], &pid).unwrap();
        assert!(CompressedEdwardsY(addr).decompress().is_none());
        let ix: Value = serde_json::from_str(&lock_claim_ix_json(A, A, B, "Stake11111111111111111111111111111111111111").unwrap()).unwrap();
        assert_eq!(ix["accounts"][2]["is_signer"], true);
        assert_eq!(ix["data_hex"], "01");
        assert!(lock_claim_ix_json(A, A, B, A).is_err());
    }

    #[test]
    fn vault_create_unlock_journal_and_recovery() {
        let v = VaultState::create("483920", b"sig").unwrap();
        assert!(VaultState::create("123", b"").is_err(), "short PIN");
        let mut u = VaultState::unlock(&v.sealed_hex, "483920", b"sig").unwrap();
        assert!(VaultState::unlock(&v.sealed_hex, "483921", b"sig").is_err());
        assert_eq!(u.address("mainnet").unwrap(), v.address("mainnet").unwrap());
        assert_eq!(validate_xmr_destination(&u.address("stagenet").unwrap()).unwrap(), "stagenet");
        let id = hex::encode([9u8; 32]);
        let s = Session::new("alice", &id, A, B).unwrap();
        let blob = u.journal_record(&s.journal_entry_json("Pda", B, 10, 1_510, 19_510)).unwrap();
        let pending = u.journal_pending_json();
        assert!(pending.contains("\"ptlc\"") && !pending.contains("s_local"));
        let mut r = VaultState::import_recovery(&v.export_recovery(), "999999", b"").unwrap();
        assert_eq!(r.address("mainnet").unwrap(), v.address("mainnet").unwrap());
        r.journal_load(&blob).unwrap();
        let req: Value = serde_json::from_str(&r.lws_request("mainnet", "address_info").unwrap()).unwrap();
        assert_eq!(req["address"].as_str().unwrap(), v.address("mainnet").unwrap());
        assert!(r.lws_request("mainnet", "spend").is_err());
        assert_eq!(r.journal_pending_json(), pending);
    }
}
