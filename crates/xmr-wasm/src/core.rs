//! Pure-Rust logic behind the wasm exports (natively testable).

use curve25519_dalek::edwards::CompressedEdwardsY;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmr_core::{
    journal::{Entry, Journal, LockOutput, PtlcEntry, PtlcResume, SwapStatus},
    monero::{parse_thorchain_destination, MoneroAddress, Network},
    pok::{PokProof, Role, SwapContext},
    scalar::{canonical_nonzero, decode_prime_order_point},
    swap::{verify_counterparty, Announcement, HandshakeMsg, PartyKeys, SharedSwap},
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

    pub fn subaddress(&self, net: &str, major: u32, minor: u32) -> R<String> {
        Ok(self.vault.subaddress(network(net)?, major, minor).to_base58())
    }

    pub fn next_subaddress_index(&self) -> u32 {
        self.journal.next_subaddress_index()
    }

    pub fn export_recovery(&self) -> String {
        self.vault.export_recovery_hex().to_string()
    }

    pub fn export_mnemonic(&self) -> String {
        self.vault.export_mnemonic().to_string()
    }

    pub fn verify_seed_words(&self, positions: &[u32], answers: &[String]) -> bool {
        self.vault.verify_mnemonic_words(positions, answers)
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
                Entry::Ptlc(p) => ptlc_public_json(p),
                Entry::Churn(c) => serde_json::to_value(c).unwrap_or(Value::Null),
            })
            .collect();
        Value::Array(v).to_string()
    }

    /// The journaled `xmr-ptlc` entry for `swap_id` (secrets stay inside wasm).
    pub fn ptlc_entry(&self, swap_id_hex: &str) -> R<&PtlcEntry> {
        let id = format!("ptlc:{}", hex::encode(hex32(swap_id_hex)?));
        match self.journal.get(&id) {
            Some(Entry::Ptlc(p)) => Ok(p),
            _ => Err(format!("no xmr-ptlc journal entry for swap {swap_id_hex}")),
        }
    }

    /// Patches a journaled `xmr-ptlc` entry in place and reseals (returns the blob hex to
    /// persist BEFORE the next broadcast). `patch_json` may only carry `status`, `step`,
    /// `xmr_lock_tx_hash`, `lock_output`, `sweep_tx_hash` and `revealed_secret` (the counterparty's share as
    /// read from the escrow; it must open the journaled counterparty spend point).
    pub fn journal_update(&mut self, swap_id_hex: &str, patch_json: &str) -> R<String> {
        let patch: Value = serde_json::from_str(patch_json).map_err(e)?;
        only_keys(&patch, &["status", "step", "xmr_lock_tx_hash", "lock_output", "sweep_tx_hash", "revealed_secret"], "journal patch")?;
        let mut entry = self.ptlc_entry(swap_id_hex)?.clone();
        if let Some(st) = patch.get("status") {
            entry.status = parse_status(st.as_str().ok_or("status must be a string")?)?;
        }
        if let Some(st) = patch.get("step") {
            entry.resume.step = st.as_str().ok_or("step must be a string")?.to_string();
        }
        if let Some(h) = patch.get("xmr_lock_tx_hash") {
            let h = h.as_str().ok_or("xmr_lock_tx_hash must be hex")?;
            hex32(h)?;
            entry.resume.xmr_lock_tx_hash = h.to_ascii_lowercase();
        }
        if let Some(o) = patch.get("lock_output").filter(|o| !o.is_null()) {
            entry.resume.lock_output = Some(parse_lock_output(o)?);
        }
        if let Some(h) = patch.get("sweep_tx_hash") {
            let h = h.as_str().ok_or("sweep_tx_hash must be hex")?;
            hex32(h)?;
            entry.resume.sweep_tx_hash = h.to_ascii_lowercase();
        }
        if let Some(r) = patch.get("revealed_secret") {
            let b = Zeroizing::new(hex32(r.as_str().ok_or("revealed_secret must be hex")?)?);
            let s = Zeroizing::new(canonical_nonzero(&b).ok_or("revealed_secret is not a canonical non-zero scalar")?);
            let cp = decode_prime_order_point(&entry.resume.counterparty_spend_pub).map_err(|_| "entry has no counterparty spend key")?;
            if curve25519_dalek::EdwardsPoint::mul_base(&s) != cp {
                return Err("revealed_secret does not open the counterparty's spend point".into());
            }
            entry.resume.revealed_secret = Some(*b);
        }
        let blob = self.journal.record_before_broadcast(Entry::Ptlc(entry), &self.vault.journal_key(), &mut OsRng).map_err(e)?;
        Ok(hex::encode(blob))
    }
}

/// Public (non-secret) view of a journaled `xmr-ptlc` entry.
fn ptlc_public_json(p: &PtlcEntry) -> Value {
    let r = &p.resume;
    let nz = |b: &[u8; 32]| if *b == [0u8; 32] { String::new() } else { hex::encode(b) };
    json!({
        "kind": "ptlc", "swap_id": hex::encode(p.swap_id), "role": p.role, "pda": p.pda,
        "counterparty_sol": p.counterparty_sol, "t1_cancel_start": p.t1_cancel_start,
        "t1_claim_reveal_end": p.t1_claim_reveal_end, "t2_slash_start": p.t2_slash_start,
        "status": p.status, "local_sol": r.local_sol, "counterparty_spend_pub": nz(&r.counterparty_spend_pub),
        "p_swap": nz(&r.p_swap), "shared_address": r.shared_address, "program_id": r.program_id,
        "amount_piconeros": r.amount_piconeros.to_string(), "amount_lamports": r.amount_lamports.to_string(),
        "required_xmr_confs": r.required_xmr_confs, "step": r.step, "xmr_lock_tx_hash": r.xmr_lock_tx_hash,
        "lock_output": r.lock_output, "sweep_tx_hash": r.sweep_tx_hash, "has_counterparty_view": r.v_counterparty != [0u8; 32],
        "has_revealed_secret": r.revealed_secret.is_some(),
    })
}

fn json_u64(v: &Value, k: &str) -> R<u64> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(n)) => n.as_u64().ok_or(format!("{k}: not a u64")),
        Some(Value::String(s)) if s.is_empty() => Ok(0),
        Some(Value::String(s)) => s.parse().map_err(|_| format!("{k}: not a decimal u64")),
        _ => Err(format!("{k}: expected a u64")),
    }
}

fn json_str(v: &Value, k: &str) -> R<String> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        _ => Err(format!("{k}: expected a string")),
    }
}

/// `{tx_pubkey, index_in_tx, one_time_key, amount_xor, commitment, view_tag?}` (u64 as
/// number or decimal string), every key checked for length.
fn parse_lock_output(o: &Value) -> R<LockOutput> {
    only_keys(o, &["tx_pubkey", "index_in_tx", "one_time_key", "amount_xor", "commitment", "view_tag"], "lock_output")?;
    let h32 = |k: &str| -> R<String> {
        let s = json_str(o, k)?;
        hex32(&s).map_err(|_| format!("lock_output.{k}: expected 32 bytes of hex"))?;
        Ok(s.to_ascii_lowercase())
    };
    let ax = json_str(o, "amount_xor")?;
    if hex::decode(&ax).map(|b| b.len()) != Ok(8) {
        return Err("lock_output.amount_xor: expected 8 bytes of hex".into());
    }
    let view_tag = match o.get("view_tag") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(n.as_u64().and_then(|t| u8::try_from(t).ok()).ok_or("lock_output.view_tag: expected a byte")?),
        Some(Value::String(s)) => Some(u8::from_str_radix(s, 16).map_err(|_| "lock_output.view_tag: expected a hex byte")?),
        _ => return Err("lock_output.view_tag: expected a byte".into()),
    };
    Ok(LockOutput {
        tx_pubkey: h32("tx_pubkey")?,
        index_in_tx: json_u64(o, "index_in_tx")?,
        one_time_key: h32("one_time_key")?,
        amount_xor: ax.to_ascii_lowercase(),
        commitment: h32("commitment")?,
        view_tag,
    })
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
    cp: Option<Counterparty>,
}

/// Verified counterparty material kept for the journal (crash recovery).
struct Counterparty {
    spend_pub: [u8; 32],
    view_share: Zeroizing<[u8; 32]>,
    p_swap: [u8; 32],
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
        Ok(Self { keys: PartyKeys::generate(role, &mut OsRng), ctx, shared: None, cp: None })
    }

    /// Rebuilds the session for `swap_id` from the vault's journal, entirely inside wasm:
    /// our shares, the swap context and (once the handshake was journaled) the verified
    /// counterparty, re-checked against the journaled `P_swap` and shared address.
    pub fn from_journal(vault: &VaultState, swap_id_hex: &str) -> R<Self> {
        let p = vault.ptlc_entry(swap_id_hex)?;
        let role = match p.role.as_str() {
            "alice" => Role::Alice,
            "bob" => Role::Bob,
            _ => return Err("journal entry has an unknown role".into()),
        };
        if p.resume.local_sol.is_empty() {
            return Err("journal entry predates crash-recovery fields (no local Solana address)".into());
        }
        let (alice, bob) = match role {
            Role::Alice => (&p.resume.local_sol, &p.counterparty_sol),
            Role::Bob => (&p.counterparty_sol, &p.resume.local_sol),
        };
        let ctx = SwapContext { swap_id: p.swap_id, alice_sol_pubkey: sol_key(alice)?, bob_sol_pubkey: sol_key(bob)? };
        let keys = PartyKeys::from_shares(role, &p.s_local, &p.v_local).map_err(e)?;
        let mut s = Self { keys, ctx, shared: None, cp: None };
        let r = &p.resume;
        if r.counterparty_spend_pub != [0u8; 32] {
            let theirs = decode_prime_order_point(&r.counterparty_spend_pub).map_err(e)?;
            let p_swap = decode_prime_order_point(&s.keys.spend_pub()).map_err(e)? + theirs;
            if p_swap.compress().to_bytes() != r.p_swap {
                return Err("journaled P_swap does not match the journaled shares".into());
            }
            let v_local = Zeroizing::new(canonical_nonzero(&p.v_local).ok_or("bad journaled view share")?);
            let v_cp = Zeroizing::new(canonical_nonzero(&r.v_counterparty).ok_or("journal entry lacks the counterparty view share")?);
            let addr = MoneroAddress::from_base58(&r.shared_address).map_err(e)?;
            let shared = SharedSwap::new(p_swap, Zeroizing::new(*v_local + *v_cp), addr.network);
            if shared.address != addr {
                return Err("journaled shared address does not match the journaled keys".into());
            }
            let (s_a, s_b) = match role {
                Role::Alice => (s.keys.spend_pub(), r.counterparty_spend_pub),
                Role::Bob => (r.counterparty_spend_pub, s.keys.spend_pub()),
            };
            s.shared = Some((r.shared_address.clone(), s_a, s_b));
            s.cp = Some(Counterparty { spend_pub: r.counterparty_spend_pub, view_share: Zeroizing::new(r.v_counterparty), p_swap: r.p_swap });
        }
        Ok(s)
    }

    pub fn swap_id_hex(&self) -> String {
        hex::encode(self.ctx.swap_id)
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
        self.cp = Some(Counterparty {
            spend_pub: msg.spend_pub,
            view_share: Zeroizing::new(*msg.view_share),
            p_swap: shared.p_swap.compress().to_bytes(),
        });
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
        let entry = self.entry(pda, counterparty_sol, t1c, t1r, t2, status, self.resume_base());
        serde_json::to_string(&entry).unwrap_or_default()
    }

    /// Resume fields the session itself knows (our address, verified counterparty).
    fn resume_base(&self) -> PtlcResume {
        let mut r = PtlcResume::default();
        r.local_sol = bs58::encode(match self.keys.role() {
            Role::Alice => self.ctx.alice_sol_pubkey,
            Role::Bob => self.ctx.bob_sol_pubkey,
        })
        .into_string();
        if let (Some(cp), Some(sh)) = (&self.cp, &self.shared) {
            r.v_counterparty = *cp.view_share;
            r.counterparty_spend_pub = cp.spend_pub;
            r.p_swap = cp.p_swap;
            r.shared_address = sh.0.clone();
        }
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn entry(&self, pda: &str, counterparty_sol: &str, t1c: u64, t1r: u64, t2: u64, status: SwapStatus, resume: PtlcResume) -> Entry {
        Entry::Ptlc(PtlcEntry {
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
            resume,
        })
    }

    /// Full journal entry (feed straight into `Vault.journalRecord`, never display) from a
    /// JSON object of PUBLIC progress: `{pda, counterparty_sol, t1_cancel_start,
    /// t1_claim_reveal_end, t2_slash_start, program_id, amount_piconeros, amount_lamports,
    /// required_xmr_confs, step, xmr_lock_tx_hash, lock_output}` (u64 as number or decimal
    /// string; all optional). The session adds our shares, our Solana address and, once
    /// verified, the counterparty's spend point + view share, `P_swap` and the shared address.
    pub fn journal_entry_progress(&self, progress_json: &str, status: &str) -> R<String> {
        let v: Value = serde_json::from_str(progress_json).map_err(e)?;
        only_keys(
            &v,
            &["pda", "counterparty_sol", "t1_cancel_start", "t1_claim_reveal_end", "t2_slash_start", "program_id", "amount_piconeros",
              "amount_lamports", "required_xmr_confs", "step", "xmr_lock_tx_hash", "lock_output"],
            "journal progress",
        )?;
        let mut r = self.resume_base();
        r.program_id = json_str(&v, "program_id")?;
        r.amount_piconeros = json_u64(&v, "amount_piconeros")?;
        r.amount_lamports = json_u64(&v, "amount_lamports")?;
        r.required_xmr_confs = u32::try_from(json_u64(&v, "required_xmr_confs")?).map_err(|_| "required_xmr_confs out of range")?;
        r.step = json_str(&v, "step")?;
        let h = json_str(&v, "xmr_lock_tx_hash")?;
        if !h.is_empty() {
            hex32(&h)?;
        }
        r.xmr_lock_tx_hash = h.to_ascii_lowercase();
        if let Some(o) = v.get("lock_output").filter(|o| !o.is_null()) {
            r.lock_output = Some(parse_lock_output(o)?);
        }
        let entry = self.entry(
            &json_str(&v, "pda")?,
            &json_str(&v, "counterparty_sol")?,
            json_u64(&v, "t1_cancel_start")?,
            json_u64(&v, "t1_claim_reveal_end")?,
            json_u64(&v, "t2_slash_start")?,
            parse_status(status)?,
            r,
        );
        serde_json::to_string(&entry).map_err(e)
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
    fn session_rebuilt_from_journal_finalizes_and_patches_are_checked() {
        use curve25519_dalek::{edwards::EdwardsPoint, scalar::Scalar};
        const PID: &str = "Stake11111111111111111111111111111111111111";
        const ESC: &str = "SysvarC1ock11111111111111111111111111111111";
        let id = hex::encode([0x31u8; 32]);
        let mut alice = Session::new("alice", &id, A, B).unwrap();
        let mut bob = Session::new("bob", &id, A, B).unwrap();
        let (aa, ab) = (alice.announce_json(), bob.announce_json());
        let (ma, mb) = (alice.handshake_json(&ab).unwrap(), bob.handshake_json(&aa).unwrap());
        let shared: Value = serde_json::from_str(&alice.verify_json(&ab, &mb, "stagenet").unwrap()).unwrap();
        bob.verify_json(&aa, &ma, "stagenet").unwrap();

        let mut v = VaultState::create("483920", b"").unwrap();
        // Entry journaled before the handshake: the rebuilt session has no counterparty yet.
        let pre = Session::new("alice", &id, A, B).unwrap();
        v.journal_record(&pre.journal_entry_progress(&json!({"pda": ESC, "counterparty_sol": B, "step": "prepared"}).to_string(), "Prepared").unwrap()).unwrap();
        let early = Session::from_journal(&v, &id).unwrap();
        assert!(early.finalize_claim_tx(PID, A, ESC, B).unwrap_err().contains("verify"));

        let progress = json!({
            "pda": ESC, "counterparty_sol": B, "t1_cancel_start": 10, "t1_claim_reveal_end": "1510", "t2_slash_start": 19_510,
            "program_id": PID, "amount_piconeros": "400000000000", "amount_lamports": 1_000_000_000u64, "required_xmr_confs": 3,
            "step": "xmr_lock_signed", "xmr_lock_tx_hash": "AB".repeat(32),
            "lock_output": {"tx_pubkey": "11".repeat(32), "index_in_tx": "1", "one_time_key": "22".repeat(32), "amount_xor": "33".repeat(8), "commitment": "44".repeat(32), "view_tag": 9},
        });
        let entry = alice.journal_entry_progress(&progress.to_string(), "Broadcast").unwrap();
        assert!(alice.journal_entry_progress(&json!({"s_local": "00"}).to_string(), "Broadcast").unwrap_err().contains("unknown field"));
        let blob = v.journal_record(&entry).unwrap();
        let pending: Value = serde_json::from_str(&v.journal_pending_json()).unwrap();
        let p = &pending[0];
        assert_eq!(p["step"], "xmr_lock_signed");
        assert_eq!(p["shared_address"], shared["address"]);
        assert_eq!(p["p_swap"], shared["p_swap"]);
        assert_eq!(p["local_sol"], A);
        assert_eq!(p["xmr_lock_tx_hash"], "ab".repeat(32));
        assert_eq!(p["lock_output"]["view_tag"], 9);
        assert_eq!(p["amount_piconeros"], "400000000000");
        assert_eq!(p["has_counterparty_view"], true);
        let raw = v.journal_pending_json();
        assert!(!raw.contains("s_local") && !raw.contains("v_counterparty") && !raw.contains("\"revealed_secret\""));

        // "Reload": a fresh vault unlock + journal load, then the session is rebuilt in wasm.
        let mut u = VaultState::unlock(&v.sealed_hex, "483920", b"").unwrap();
        u.journal_load(&blob).unwrap();
        let re = Session::from_journal(&u, &id).unwrap();
        assert_eq!(re.shared_address(), Some(shared["address"].as_str().unwrap()));
        let tx = thorchain_router::solana::base64_decode(&re.finalize_claim_tx(PID, A, ESC, B).unwrap()).unwrap();
        let s_a = Scalar::from_canonical_bytes(tx[tx.len() - 32..].try_into().unwrap()).unwrap();
        assert_eq!(hex::encode(EdwardsPoint::mul_base(&s_a).compress().to_bytes()), shared["s_a_point"].as_str().unwrap());
        assert!(Session::from_journal(&u, &hex::encode([0x32u8; 32])).is_err());

        // Patches: status / step / revealed secret (must open S_b), unknown keys refused.
        let s_b_wrong = hex::encode(Scalar::from(5u64).to_bytes());
        assert!(u.journal_update(&id, &json!({"revealed_secret": s_b_wrong}).to_string()).unwrap_err().contains("does not open"));
        assert!(u.journal_update(&id, &json!({"s_local": "00"}).to_string()).unwrap_err().contains("unknown field"));
        assert!(u.journal_update(&id, &json!({"status": "Done"}).to_string()).is_err());
        let b2 = u.journal_update(&id, &json!({"status": "Settled", "step": "closed"}).to_string()).unwrap();
        assert_eq!(u.journal_pending_json(), "[]");
        let mut w = VaultState::unlock(&v.sealed_hex, "483920", b"").unwrap();
        w.journal_load(&b2).unwrap();
        assert_eq!(w.ptlc_entry(&id).unwrap().resume.step, "closed");
        // A tampered journal (P_swap edited) cannot rebuild a session.
        let mut bad = w.ptlc_entry(&id).unwrap().clone();
        bad.resume.p_swap = bad.resume.counterparty_spend_pub;
        bad.status = SwapStatus::Broadcast;
        w.journal_record(&serde_json::to_string(&Entry::Ptlc(bad)).unwrap()).unwrap();
        assert!(Session::from_journal(&w, &id).is_err());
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
        let mnemonic = v.export_mnemonic();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 25);
        assert_eq!(r.export_mnemonic(), mnemonic);
        assert!(v.verify_seed_words(&[1, 25], &[words[0].to_string(), words[24].to_string()]));
        assert!(!v.verify_seed_words(&[1, 25], &[words[0].to_string(), "wrongword".to_string()]));
        assert!(!v.verify_seed_words(&[5, 5], &[words[4].to_string(), words[4].to_string()]));
        r.journal_load(&blob).unwrap();
        let req: Value = serde_json::from_str(&r.lws_request("mainnet", "address_info").unwrap()).unwrap();
        assert_eq!(req["address"].as_str().unwrap(), v.address("mainnet").unwrap());
        assert!(r.lws_request("mainnet", "spend").is_err());
        assert_eq!(r.journal_pending_json(), pending);
    }
}
