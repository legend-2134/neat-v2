//! Taker-side (Alice) helpers for the live P2P OTC rail: escrow account decoding,
//! the exact `lock_claim` / `finalize_claim` transaction shapes, and Ed25519 checks.
//!
//! Transactions are compiled and serialized with `thorchain_router::solana` (the same
//! legacy-message compiler the THORChain inbound builder uses), so there is one Solana
//! wire encoder in the browser build. Shapes mirror `apps/maker-daemon/src/escrow.rs`,
//! `apps/otc-board/src/txcheck.rs` and `programs/xmr-ptlc`.

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::json;
use thorchain_router::solana::{base64_decode, base64_encode, compile_legacy_message, AccountMeta, Instruction, Pubkey};

use crate::core::{sol_key, R};

/// Escrow account size (`programs/xmr-ptlc/src/state.rs`).
pub const ESCROW_LEN: usize = 232;
pub const ESCROW_VERSION: u8 = 1;
pub const TAG_LOCK_CLAIM: u8 = 1;
pub const TAG_FINALIZE_CLAIM: u8 = 2;
pub const TAG_SLASH_GRIEF: u8 = 6;
pub const TAG_CLOSE_ESCROW: u8 = 7;
/// Solana's maximum serialized transaction size.
pub const MAX_TX_BYTES: usize = 1232;

pub const STATE_NAMES: [&str; 6] = ["Open", "ClaimLocked", "CancelLocked", "Claimed", "Refunded", "Slashed"];

fn a32(d: &[u8], at: usize) -> [u8; 32] {
    let mut o = [0u8; 32];
    o.copy_from_slice(&d[at..at + 32]);
    o
}

fn u64le(d: &[u8], at: usize) -> u64 {
    let mut o = [0u8; 8];
    o.copy_from_slice(&d[at..at + 8]);
    u64::from_le_bytes(o)
}

fn b58(b: &[u8]) -> String {
    bs58::encode(b).into_string()
}

/// Decodes the 232-byte escrow account (base64 `getAccountInfo` data) into JSON.
/// u64 fields are decimal strings.
pub fn decode_escrow_json(account_data_base64: &str) -> R<String> {
    let d = base64_decode(account_data_base64.trim()).map_err(|e| e.to_string())?;
    if d.len() != ESCROW_LEN {
        return Err(format!("escrow account must be {ESCROW_LEN} bytes, got {}", d.len()));
    }
    if d[0] != ESCROW_VERSION {
        return Err(format!("unknown escrow version {}", d[0]));
    }
    let state = d[1];
    Ok(json!({
        "version": d[0],
        "state": state,
        "state_name": STATE_NAMES.get(usize::from(state)).copied().unwrap_or("Unknown"),
        "bump": d[2],
        "swap_id": hex::encode(a32(&d, 8)),
        "alice": b58(&a32(&d, 40)),
        "bob": b58(&a32(&d, 72)),
        "s_a_point": hex::encode(a32(&d, 104)),
        "s_b_point": hex::encode(a32(&d, 136)),
        "revealed_secret": hex::encode(a32(&d, 168)),
        "amount": u64le(&d, 200).to_string(),
        "t1_cancel_start": u64le(&d, 208).to_string(),
        "t1_claim_reveal_end": u64le(&d, 216).to_string(),
        "t2_slash_start": u64le(&d, 224).to_string(),
    })
    .to_string())
}

fn pk(s: &str) -> R<Pubkey> {
    sol_key(s).map(Pubkey)
}

/// `lock_claim`: `[alice (signer, writable), escrow (writable), bob (signer)]`, data `[1]`.
fn lock_claim_ix(program: Pubkey, alice: Pubkey, escrow: Pubkey, bob: Pubkey) -> Instruction {
    Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta { pubkey: alice, is_signer: true, is_writable: true },
            AccountMeta { pubkey: escrow, is_signer: false, is_writable: true },
            AccountMeta { pubkey: bob, is_signer: true, is_writable: false },
        ],
        data: vec![TAG_LOCK_CLAIM],
    }
}

/// Unsigned `finalize_claim` transaction (Alice is the fee payer and only signer):
/// accounts `[alice (signer, writable), escrow (writable)]`, data `[2] || s_a`.
pub fn finalize_claim_tx_bytes(program_id: &str, alice: &str, escrow: &str, recent_blockhash: &str, s_a: &[u8; 32]) -> R<Vec<u8>> {
    let (program, alice, escrow) = (pk(program_id)?, pk(alice)?, pk(escrow)?);
    if alice == escrow || alice == program || escrow == program {
        return Err("program, alice and escrow must be distinct".into());
    }
    let bh = sol_key(recent_blockhash).map_err(|_| "recent_blockhash must be a base58 32-byte hash".to_string())?;
    let mut data = Vec::with_capacity(33);
    data.push(TAG_FINALIZE_CLAIM);
    data.extend_from_slice(s_a);
    let ix = Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta { pubkey: alice, is_signer: true, is_writable: true },
            AccountMeta { pubkey: escrow, is_signer: false, is_writable: true },
        ],
        data,
    };
    compile_legacy_message(&alice, &[ix], bh).and_then(|m| m.serialize_unsigned_transaction()).map_err(|e| e.to_string())
}

/// Unsigned single-signer escrow operation (`signer` is the fee payer and only signer):
/// accounts `[signer (signer, writable), escrow (writable)]`, data `[tag]`.
fn op_tx_bytes(tag: u8, program_id: &str, signer: &str, escrow: &str, recent_blockhash: &str) -> R<Vec<u8>> {
    let (program, signer, escrow) = (pk(program_id)?, pk(signer)?, pk(escrow)?);
    if signer == escrow || signer == program || escrow == program {
        return Err("program, signer and escrow must be distinct".into());
    }
    let bh = sol_key(recent_blockhash).map_err(|_| "recent_blockhash must be a base58 32-byte hash".to_string())?;
    let ix = Instruction {
        program_id: program,
        accounts: vec![
            AccountMeta { pubkey: signer, is_signer: true, is_writable: true },
            AccountMeta { pubkey: escrow, is_signer: false, is_writable: true },
        ],
        data: vec![tag],
    };
    compile_legacy_message(&signer, &[ix], bh).and_then(|m| m.serialize_unsigned_transaction()).map_err(|e| e.to_string())
}

/// Unsigned `slash_grief` (Alice, any non-terminal state at slot >= t2): data `[6]`.
pub fn slash_grief_tx_bytes(program_id: &str, alice: &str, escrow: &str, recent_blockhash: &str) -> R<Vec<u8>> {
    op_tx_bytes(TAG_SLASH_GRIEF, program_id, alice, escrow, recent_blockhash)
}

/// Unsigned `close_escrow` (Alice after Refunded / Slashed, Bob after Claimed): data `[7]`.
pub fn close_escrow_tx_bytes(program_id: &str, closer: &str, escrow: &str, recent_blockhash: &str) -> R<Vec<u8>> {
    op_tx_bytes(TAG_CLOSE_ESCROW, program_id, closer, escrow, recent_blockhash)
}

pub fn slash_grief_tx_b64(program_id: &str, alice: &str, escrow: &str, recent_blockhash: &str) -> R<String> {
    slash_grief_tx_bytes(program_id, alice, escrow, recent_blockhash).map(|b| base64_encode(&b))
}

pub fn close_escrow_tx_b64(program_id: &str, closer: &str, escrow: &str, recent_blockhash: &str) -> R<String> {
    close_escrow_tx_bytes(program_id, closer, escrow, recent_blockhash).map(|b| base64_encode(&b))
}

pub fn ed25519_verify_strict(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else { return false };
    vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
}

/// Base58 pubkey / signature wrapper for JS.
pub fn ed25519_verify_b58(pubkey_b58: &str, msg: &[u8], sig_b58: &str) -> bool {
    let (Ok(p), Ok(s)) = (bs58::decode(pubkey_b58).into_vec(), bs58::decode(sig_b58).into_vec()) else { return false };
    let (Ok(p), Ok(s)) = (<[u8; 32]>::try_from(p), <[u8; 64]>::try_from(s)) else { return false };
    ed25519_verify_strict(&p, msg, &s)
}

/// Checks a `lock_claim` transaction relayed by Bob: canonical legacy encoding, exactly
/// two signature slots, a message byte-identical to `lock_claim(alice, escrow, bob)`
/// paid by Alice (header `(2,1,1)`, keys `[alice, bob, escrow, program]`, one instruction
/// with accounts `[0, 2, 1]` and data `[1]`), and Bob's strict Ed25519 signature.
///
/// `alice_signed = false`: Alice's slot must be empty (the partial Bob relays).
/// `alice_signed = true`: Alice's slot must also verify (what the wallet returned).
///
/// Returns JSON `{message_base64, recent_blockhash, transaction_base64}`.
pub fn verify_lock_claim(tx_base64: &str, program_id: &str, alice: &str, bob: &str, escrow: &str, alice_signed: bool) -> R<String> {
    let (program, alice_k, bob_k, escrow_k) = (pk(program_id)?, pk(alice)?, pk(bob)?, pk(escrow)?);
    let keys = [program, alice_k, bob_k, escrow_k];
    for (i, a) in keys.iter().enumerate() {
        if keys[i + 1..].contains(a) {
            return Err("program, alice, bob and escrow must be distinct".into());
        }
    }
    let raw = base64_decode(tx_base64.trim()).map_err(|_| "lock_claim tx is not valid base64".to_string())?;
    if raw.len() > MAX_TX_BYTES {
        return Err("lock_claim tx exceeds the Solana packet size".into());
    }
    // compact-u16(2) is the single byte 0x02.
    if raw.first() != Some(&2) {
        return Err("lock_claim tx: expected exactly 2 signature slots".into());
    }
    const MSG_AT: usize = 1 + 2 * 64;
    // header(3) + compact-u16(4)(1) + 4 keys + blockhash
    const BH_AT: usize = 3 + 1 + 4 * 32;
    if raw.len() < MSG_AT + BH_AT + 32 {
        return Err("lock_claim tx is truncated".into());
    }
    let sig_alice: [u8; 64] = raw[1..65].try_into().map_err(|_| "sig")?;
    let sig_bob: [u8; 64] = raw[65..MSG_AT].try_into().map_err(|_| "sig")?;
    let msg = &raw[MSG_AT..];
    let bh = a32(msg, BH_AT);
    let expected = compile_legacy_message(&alice_k, &[lock_claim_ix(program, alice_k, escrow_k, bob_k)], bh)
        .and_then(|m| m.serialize())
        .map_err(|e| e.to_string())?;
    if msg != expected.as_slice() {
        return Err("lock_claim tx: message is not exactly lock_claim(alice, escrow, bob) paid by alice \
                    (header (2,1,1), keys [alice, bob, escrow, program], accounts [0,2,1], data [1])"
            .into());
    }
    if !ed25519_verify_strict(&bob_k.0, msg, &sig_bob) {
        return Err("lock_claim tx: Bob's signature is missing or invalid".into());
    }
    if alice_signed {
        if !ed25519_verify_strict(&alice_k.0, msg, &sig_alice) {
            return Err("lock_claim tx: Alice's signature is missing or invalid".into());
        }
    } else if sig_alice != [0u8; 64] {
        return Err("lock_claim tx: Alice's signature slot must be empty (only the maker signs)".into());
    }
    Ok(json!({
        "message_base64": base64_encode(msg),
        "recent_blockhash": b58(&bh),
        "transaction_base64": base64_encode(&raw),
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::Value;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn addr(k: &SigningKey) -> String {
        b58(k.verifying_key().as_bytes())
    }
    const PROGRAM: &str = "SysvarRent111111111111111111111111111111111";
    const ESCROW: &str = "Stake11111111111111111111111111111111111111";
    const BH: &str = "SysvarC1ock11111111111111111111111111111111";

    /// Bob-signed partial built independently of `verify_lock_claim` (layout by hand).
    fn partial(alice: &SigningKey, bob: &SigningKey, sign_alice: bool) -> String {
        let (a, b) = (pk(&addr(alice)).unwrap(), pk(&addr(bob)).unwrap());
        let mut msg = vec![2u8, 1, 1, 4];
        for k in [a.0, b.0, pk(ESCROW).unwrap().0, pk(PROGRAM).unwrap().0] {
            msg.extend_from_slice(&k);
        }
        msg.extend_from_slice(&pk(BH).unwrap().0);
        msg.extend_from_slice(&[1, 3, 3, 0, 2, 1, 1, 1]);
        let mut tx = vec![2u8];
        tx.extend_from_slice(&if sign_alice { alice.sign(&msg).to_bytes() } else { [0u8; 64] });
        tx.extend_from_slice(&bob.sign(&msg).to_bytes());
        tx.extend_from_slice(&msg);
        base64_encode(&tx)
    }

    #[test]
    fn lock_claim_partial_accepts_exact_shape_and_rejects_tampering() {
        let (alice, bob, eve) = (key(1), key(2), key(3));
        let (a, b) = (addr(&alice), addr(&bob));
        let ok: Value = serde_json::from_str(&verify_lock_claim(&partial(&alice, &bob, false), PROGRAM, &a, &b, ESCROW, false).unwrap()).unwrap();
        assert_eq!(ok["recent_blockhash"], BH);
        // The returned message is what the wallet must sign.
        let msg = base64_decode(ok["message_base64"].as_str().unwrap()).unwrap();
        assert_eq!(&msg[..4], &[2, 1, 1, 4]);
        // Fully signed version passes the signed check, fails the partial check.
        let full = partial(&alice, &bob, true);
        assert!(verify_lock_claim(&full, PROGRAM, &a, &b, ESCROW, true).is_ok());
        assert!(verify_lock_claim(&full, PROGRAM, &a, &b, ESCROW, false).unwrap_err().contains("must be empty"));
        assert!(verify_lock_claim(&partial(&alice, &bob, false), PROGRAM, &a, &b, ESCROW, true).unwrap_err().contains("Alice"));
        // Signed by someone other than Bob.
        assert!(verify_lock_claim(&partial(&alice, &eve, false), PROGRAM, &a, &b, ESCROW, false).is_err());
        // Wrong escrow / program / swapped roles.
        assert!(verify_lock_claim(&partial(&alice, &bob, false), PROGRAM, &a, &b, BH, false).is_err());
        assert!(verify_lock_claim(&partial(&alice, &bob, false), ESCROW, &a, &b, PROGRAM, false).is_err());
        assert!(verify_lock_claim(&partial(&alice, &bob, false), PROGRAM, &b, &a, ESCROW, false).is_err());
        // Bit flip in the data byte, appended bytes, truncation, bad base64.
        let mut raw = base64_decode(&partial(&alice, &bob, false)).unwrap();
        let n = raw.len();
        raw[n - 1] = 2;
        assert!(verify_lock_claim(&base64_encode(&raw), PROGRAM, &a, &b, ESCROW, false).unwrap_err().contains("not exactly"));
        let mut long = base64_decode(&partial(&alice, &bob, false)).unwrap();
        long.push(0);
        assert!(verify_lock_claim(&base64_encode(&long), PROGRAM, &a, &b, ESCROW, false).is_err());
        assert!(verify_lock_claim(&base64_encode(&raw[..100]), PROGRAM, &a, &b, ESCROW, false).is_err());
        assert!(verify_lock_claim("!!", PROGRAM, &a, &b, ESCROW, false).is_err());
        assert!(verify_lock_claim(&partial(&alice, &bob, false), PROGRAM, &a, &a, ESCROW, false).is_err());
    }

    #[test]
    fn finalize_claim_layout() {
        let alice = addr(&key(1));
        let s_a = [0x42u8; 32];
        let tx = finalize_claim_tx_bytes(PROGRAM, &alice, ESCROW, BH, &s_a).unwrap();
        assert_eq!(tx[0], 1, "one signature slot");
        assert!(tx[1..65].iter().all(|&b| b == 0), "unsigned");
        let m = &tx[65..];
        assert_eq!(&m[..4], &[1, 0, 1, 3], "header (1,0,1), 3 keys");
        assert_eq!(&m[4..36], &pk(&alice).unwrap().0);
        assert_eq!(&m[36..68], &pk(ESCROW).unwrap().0);
        assert_eq!(&m[68..100], &pk(PROGRAM).unwrap().0);
        assert_eq!(&m[100..132], &pk(BH).unwrap().0);
        // 1 ix: program idx 2, accounts [0,1], data len 33 = [2] || s_a
        assert_eq!(&m[132..138], &[1, 2, 2, 0, 1, 33]);
        assert_eq!(m[138], TAG_FINALIZE_CLAIM);
        assert_eq!(&m[139..], &s_a);
        assert!(finalize_claim_tx_bytes(PROGRAM, &alice, &alice, BH, &s_a).is_err());
        assert!(finalize_claim_tx_bytes(PROGRAM, &alice, ESCROW, "xyz", &s_a).is_err());
    }

    #[test]
    fn slash_and_close_layouts() {
        let alice = addr(&key(1));
        for (tag, tx) in [
            (TAG_SLASH_GRIEF, slash_grief_tx_bytes(PROGRAM, &alice, ESCROW, BH).unwrap()),
            (TAG_CLOSE_ESCROW, close_escrow_tx_bytes(PROGRAM, &alice, ESCROW, BH).unwrap()),
        ] {
            assert_eq!(tx[0], 1, "one signature slot");
            assert!(tx[1..65].iter().all(|&b| b == 0), "unsigned");
            let m = &tx[65..];
            assert_eq!(&m[..4], &[1, 0, 1, 3], "header (1,0,1), 3 keys");
            assert_eq!(&m[4..36], &pk(&alice).unwrap().0);
            assert_eq!(&m[36..68], &pk(ESCROW).unwrap().0);
            assert_eq!(&m[68..100], &pk(PROGRAM).unwrap().0);
            assert_eq!(&m[100..132], &pk(BH).unwrap().0);
            assert_eq!(&m[132..], &[1, 2, 2, 0, 1, 1, tag]);
        }
        assert!(slash_grief_tx_bytes(PROGRAM, &alice, &alice, BH).is_err());
        assert!(close_escrow_tx_bytes(PROGRAM, &alice, ESCROW, "nope").is_err());
        assert!(close_escrow_b64_roundtrip());
    }

    fn close_escrow_b64_roundtrip() -> bool {
        let alice = addr(&key(2));
        base64_decode(&close_escrow_tx_b64(PROGRAM, &alice, ESCROW, BH).unwrap()).unwrap() == close_escrow_tx_bytes(PROGRAM, &alice, ESCROW, BH).unwrap()
    }

    #[test]
    fn escrow_decode_and_ed25519() {
        let mut d = vec![0u8; ESCROW_LEN];
        d[0] = 1;
        d[1] = 1;
        d[2] = 254;
        d[8..40].copy_from_slice(&[9; 32]);
        d[40..72].copy_from_slice(key(1).verifying_key().as_bytes());
        d[104..136].copy_from_slice(&[0xaa; 32]);
        d[200..208].copy_from_slice(&u64::MAX.to_le_bytes());
        d[224..232].copy_from_slice(&7u64.to_le_bytes());
        let v: Value = serde_json::from_str(&decode_escrow_json(&base64_encode(&d)).unwrap()).unwrap();
        assert_eq!(v["state_name"], "ClaimLocked");
        assert_eq!(v["bump"], 254);
        assert_eq!(v["alice"], addr(&key(1)));
        assert_eq!(v["s_a_point"], "aa".repeat(32));
        assert_eq!(v["amount"], u64::MAX.to_string());
        assert_eq!(v["t2_slash_start"], "7");
        assert!(decode_escrow_json(&base64_encode(&d[..231])).is_err());
        d[0] = 2;
        assert!(decode_escrow_json(&base64_encode(&d)).is_err());

        let k = key(5);
        let sig = b58(&k.sign(b"hello").to_bytes());
        assert!(ed25519_verify_b58(&addr(&k), b"hello", &sig));
        assert!(!ed25519_verify_b58(&addr(&k), b"hellO", &sig));
        assert!(!ed25519_verify_b58("bad", b"hello", &sig));
    }
}
