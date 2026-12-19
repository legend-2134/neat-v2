//! JSON wire types and the signed byte encodings shared by the board, the maker
//! daemon and any web client.
//!
//! Every signed payload is `domain || fixed-width little-endian fields`. Public keys
//! and signatures are base58 (Solana convention); 32-byte protocol values are hex.
//! Signatures are plain Ed25519 over the encoded bytes (what a Solana wallet's
//! `signMessage` produces); the board verifies them with `verify_strict`.

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const OFFER_DOMAIN: &[u8] = b"xmr-sol-ptlc/otc/offer/v1";
pub const CANCEL_DOMAIN: &[u8] = b"xmr-sol-ptlc/otc/cancel/v1";
pub const TAKE_DOMAIN: &[u8] = b"xmr-sol-ptlc/otc/take/v1";
pub const MSG_DOMAIN: &[u8] = b"xmr-sol-ptlc/otc/msg/v1";
pub const READ_DOMAIN: &[u8] = b"xmr-sol-ptlc/otc/read/v1";

/// Escrow program minimums (`programs/xmr-ptlc`: CLAIM_WINDOW_MIN / SLASH_GAP_MIN).
pub const CLAIM_WINDOW_MIN: u64 = 1_500;
pub const SLASH_GAP_MIN: u64 = 18_000;
/// SOL_TO_XMR makers (who sell XMR) must hold at least this much SOL (anti-spam bond).
pub const SOL_TO_XMR_MIN_MAKER_BALANCE: u64 = 250_000_000;
pub const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
pub const MAX_OFFER_LIFETIME_SECS: u64 = 7 * 24 * 3600;

/// Headers carrying the read authorisation for `GET .../messages`.
pub const HDR_PUBKEY: &str = "x-otc-pubkey";
pub const HDR_TIMESTAMP: &str = "x-otc-timestamp";
pub const HDR_SIGNATURE: &str = "x-otc-signature";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("invalid {0}")]
    Invalid(&'static str),
}

type WResult<T> = Result<T, WireError>;

// ------------------------------------------------------------------ encodings

pub fn parse_pubkey(s: &str) -> WResult<[u8; 32]> {
    let v = bs58::decode(s).into_vec().map_err(|_| WireError::Invalid("pubkey (base58)"))?;
    v.try_into().map_err(|_| WireError::Invalid("pubkey length"))
}

pub fn parse_sig(s: &str) -> WResult<[u8; 64]> {
    let v = bs58::decode(s).into_vec().map_err(|_| WireError::Invalid("signature (base58)"))?;
    v.try_into().map_err(|_| WireError::Invalid("signature length"))
}

pub fn parse_hex32(s: &str, what: &'static str) -> WResult<[u8; 32]> {
    if s.len() != 64 {
        return Err(WireError::Invalid(what));
    }
    let v = hex::decode(s).map_err(|_| WireError::Invalid(what))?;
    v.try_into().map_err(|_| WireError::Invalid(what))
}

pub fn parse_offer_id(s: &str) -> WResult<[u8; 16]> {
    if s.len() != 32 {
        return Err(WireError::Invalid("offer_id (32 hex chars)"));
    }
    let v = hex::decode(s).map_err(|_| WireError::Invalid("offer_id (32 hex chars)"))?;
    v.try_into().map_err(|_| WireError::Invalid("offer_id (32 hex chars)"))
}

pub fn b58(b: &[u8]) -> String {
    bs58::encode(b).into_string()
}

/// Ed25519 `verify_strict` (rejects small-order keys / malleable signatures).
pub fn verify_sig(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pubkey) else { return false };
    vk.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
}

/// Anything that can sign board payloads with a Solana (Ed25519) identity.
pub trait MsgSigner {
    fn pubkey(&self) -> [u8; 32];
    fn sign(&self, msg: &[u8]) -> [u8; 64];
}

impl MsgSigner for SigningKey {
    fn pubkey(&self) -> [u8; 32] {
        self.verifying_key().to_bytes()
    }
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        ed25519_dalek::Signer::sign(self, msg).to_bytes()
    }
}

// ------------------------------------------------------------------ offers

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    /// Maker funds SOL and buys XMR (maker = Bob, taker = Alice).
    #[serde(rename = "XMR_TO_SOL")]
    XmrToSol,
    /// Maker sells XMR for SOL (maker = Alice, taker = Bob).
    #[serde(rename = "SOL_TO_XMR")]
    SolToXmr,
}

impl Side {
    pub const fn byte(self) -> u8 {
        match self {
            Side::XmrToSol => 0,
            Side::SolToXmr => 1,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Side::XmrToSol => "XMR_TO_SOL",
            Side::SolToXmr => "SOL_TO_XMR",
        }
    }
    pub fn parse(s: &str) -> WResult<Self> {
        match s {
            "XMR_TO_SOL" => Ok(Side::XmrToSol),
            "SOL_TO_XMR" => Ok(Side::SolToXmr),
            _ => Err(WireError::Invalid("side")),
        }
    }
    /// True when the maker is the escrow's Bob (SOL funder).
    pub const fn maker_is_bob(self) -> bool {
        matches!(self, Side::XmrToSol)
    }
}

/// Offer as posted / listed. `signature` covers [`OfferTerms::signing_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    pub offer_id: String,
    pub maker_sol_pubkey: String,
    pub side: Side,
    pub min_sol_lamports: u64,
    pub max_sol_lamports: u64,
    pub rate_piconeros_per_sol: u64,
    pub required_xmr_confs: u32,
    pub t1_window_slots: u64,
    pub t2_window_slots: u64,
    pub expires_at_unix: u64,
    pub signature: String,
}

/// Parsed offer terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferTerms {
    pub offer_id: [u8; 16],
    pub maker: [u8; 32],
    pub side: Side,
    pub min_sol_lamports: u64,
    pub max_sol_lamports: u64,
    pub rate_piconeros_per_sol: u64,
    pub required_xmr_confs: u32,
    pub t1_window_slots: u64,
    pub t2_window_slots: u64,
    pub expires_at_unix: u64,
}

impl OfferTerms {
    /// `OFFER_DOMAIN(25) || offer_id(16) || maker(32) || side(u8) || min(u64) || max(u64)
    ///  || rate(u64) || confs(u32) || t1_window(u64) || t2_window(u64) || expires_at(u64)`
    /// — 126 bytes, integers little-endian.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(126);
        b.extend_from_slice(OFFER_DOMAIN);
        b.extend_from_slice(&self.offer_id);
        b.extend_from_slice(&self.maker);
        b.push(self.side.byte());
        b.extend_from_slice(&self.min_sol_lamports.to_le_bytes());
        b.extend_from_slice(&self.max_sol_lamports.to_le_bytes());
        b.extend_from_slice(&self.rate_piconeros_per_sol.to_le_bytes());
        b.extend_from_slice(&self.required_xmr_confs.to_le_bytes());
        b.extend_from_slice(&self.t1_window_slots.to_le_bytes());
        b.extend_from_slice(&self.t2_window_slots.to_le_bytes());
        b.extend_from_slice(&self.expires_at_unix.to_le_bytes());
        b
    }

    pub fn sign(&self, signer: &dyn MsgSigner) -> Offer {
        let sig = signer.sign(&self.signing_bytes());
        Offer {
            offer_id: hex::encode(self.offer_id),
            maker_sol_pubkey: b58(&self.maker),
            side: self.side,
            min_sol_lamports: self.min_sol_lamports,
            max_sol_lamports: self.max_sol_lamports,
            rate_piconeros_per_sol: self.rate_piconeros_per_sol,
            required_xmr_confs: self.required_xmr_confs,
            t1_window_slots: self.t1_window_slots,
            t2_window_slots: self.t2_window_slots,
            expires_at_unix: self.expires_at_unix,
            signature: b58(&sig),
        }
    }

    /// XMR amount for `sol_lamports` at this offer's rate (floor).
    pub fn xmr_for(&self, sol_lamports: u64) -> Option<u64> {
        xmr_for(self.rate_piconeros_per_sol, sol_lamports)
    }
}

pub fn xmr_for(rate_piconeros_per_sol: u64, sol_lamports: u64) -> Option<u64> {
    let v = (rate_piconeros_per_sol as u128) * (sol_lamports as u128) / (LAMPORTS_PER_SOL as u128);
    u64::try_from(v).ok()
}

impl Offer {
    pub fn terms(&self) -> WResult<OfferTerms> {
        Ok(OfferTerms {
            offer_id: parse_offer_id(&self.offer_id)?,
            maker: parse_pubkey(&self.maker_sol_pubkey)?,
            side: self.side,
            min_sol_lamports: self.min_sol_lamports,
            max_sol_lamports: self.max_sol_lamports,
            rate_piconeros_per_sol: self.rate_piconeros_per_sol,
            required_xmr_confs: self.required_xmr_confs,
            t1_window_slots: self.t1_window_slots,
            t2_window_slots: self.t2_window_slots,
            expires_at_unix: self.expires_at_unix,
        })
    }

    /// Parses and checks the maker's signature over the canonical encoding.
    pub fn verify(&self) -> WResult<OfferTerms> {
        let t = self.terms()?;
        let sig = parse_sig(&self.signature)?;
        if !verify_sig(&t.maker, &t.signing_bytes(), &sig) {
            return Err(WireError::Invalid("offer signature"));
        }
        Ok(t)
    }
}

/// Listed offer: the signed offer plus board metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferView {
    #[serde(flatten)]
    pub offer: Offer,
    pub created_at_unix: u64,
}

/// `DELETE /api/otc/offers/:id` body. Signs `CANCEL_DOMAIN || offer_id(16) || timestamp(u64)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRequest {
    pub timestamp: u64,
    pub signature: String,
}

pub fn cancel_signing_bytes(offer_id: &[u8; 16], timestamp: u64) -> Vec<u8> {
    let mut b = CANCEL_DOMAIN.to_vec();
    b.extend_from_slice(offer_id);
    b.extend_from_slice(&timestamp.to_le_bytes());
    b
}

impl CancelRequest {
    pub fn sign(offer_id: &[u8; 16], timestamp: u64, signer: &dyn MsgSigner) -> Self {
        CancelRequest { timestamp, signature: b58(&signer.sign(&cancel_signing_bytes(offer_id, timestamp))) }
    }
}

// ------------------------------------------------------------------ taking an offer

/// `POST /api/otc/swaps`. Signs
/// `TAKE_DOMAIN || swap_id(32) || offer_id(16) || taker(32) || sol_lamports(u64) || timestamp(u64)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeRequest {
    pub swap_id: String,
    pub offer_id: String,
    pub taker_sol_pubkey: String,
    pub sol_lamports: u64,
    pub timestamp: u64,
    pub signature: String,
}

pub fn take_signing_bytes(swap_id: &[u8; 32], offer_id: &[u8; 16], taker: &[u8; 32], sol_lamports: u64, timestamp: u64) -> Vec<u8> {
    let mut b = TAKE_DOMAIN.to_vec();
    b.extend_from_slice(swap_id);
    b.extend_from_slice(offer_id);
    b.extend_from_slice(taker);
    b.extend_from_slice(&sol_lamports.to_le_bytes());
    b.extend_from_slice(&timestamp.to_le_bytes());
    b
}

impl TakeRequest {
    pub fn sign(swap_id: &[u8; 32], offer_id: &[u8; 16], sol_lamports: u64, timestamp: u64, signer: &dyn MsgSigner) -> Self {
        let taker = signer.pubkey();
        let sig = signer.sign(&take_signing_bytes(swap_id, offer_id, &taker, sol_lamports, timestamp));
        TakeRequest {
            swap_id: hex::encode(swap_id),
            offer_id: hex::encode(offer_id),
            taker_sol_pubkey: b58(&taker),
            sol_lamports,
            timestamp,
            signature: b58(&sig),
        }
    }
}

/// A swap room (public metadata; never contains secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomView {
    pub swap_id: String,
    pub offer_id: String,
    pub side: Side,
    pub maker_sol_pubkey: String,
    pub taker_sol_pubkey: String,
    pub alice_sol_pubkey: String,
    pub bob_sol_pubkey: String,
    pub sol_lamports: u64,
    pub xmr_piconeros: u64,
    pub required_xmr_confs: u32,
    pub t1_window_slots: u64,
    pub t2_window_slots: u64,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub status: String,
    pub escrow_pda: Option<String>,
    pub t2_slash_start: Option<u64>,
}

// ------------------------------------------------------------------ handshake messages

/// Message rounds.
pub const ROUND_ANNOUNCE: u8 = 1;
pub const ROUND_HANDSHAKE: u8 = 2;
pub const ROUND_COORDINATION: u8 = 3;

pub mod kind {
    pub const ANNOUNCE: &str = "announce";
    pub const HANDSHAKE: &str = "handshake";
    pub const ESCROW_INIT: &str = "escrow_init";
    pub const XMR_LOCK: &str = "xmr_lock";
    pub const LOCK_CLAIM_PARTIAL: &str = "lock_claim_partial";
    pub const FINALIZE_NOTICE: &str = "finalize_notice";
    pub const CLOSE_NOTICE: &str = "close_notice";
}

/// `POST /api/otc/swaps/:swap_id/messages`. `body` is the JSON text of the typed body;
/// the signature covers `MSG_DOMAIN || swap_id(32) || sender(32) || round(u8) ||
/// len(kind)(u8) || kind || timestamp(u64) || sha256(body)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostMessage {
    pub sender_sol_pubkey: String,
    pub round: u8,
    pub kind: String,
    pub body: String,
    pub timestamp: u64,
    pub signature: String,
}

pub fn msg_signing_bytes(swap_id: &[u8; 32], sender: &[u8; 32], round: u8, kind: &str, body: &str, timestamp: u64) -> Vec<u8> {
    let mut b = MSG_DOMAIN.to_vec();
    b.extend_from_slice(swap_id);
    b.extend_from_slice(sender);
    b.push(round);
    b.push(kind.len().min(255) as u8);
    b.extend_from_slice(kind.as_bytes());
    b.extend_from_slice(&timestamp.to_le_bytes());
    b.extend_from_slice(&Sha256::digest(body.as_bytes()));
    b
}

impl PostMessage {
    pub fn sign(swap_id: &[u8; 32], round: u8, kind: &str, body: String, timestamp: u64, signer: &dyn MsgSigner) -> Self {
        let sender = signer.pubkey();
        let sig = signer.sign(&msg_signing_bytes(swap_id, &sender, round, kind, &body, timestamp));
        PostMessage { sender_sol_pubkey: b58(&sender), round, kind: kind.to_string(), body, timestamp, signature: b58(&sig) }
    }
}

/// A relayed message as returned by `GET .../messages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageView {
    pub seq: u64,
    pub swap_id: String,
    pub sender_sol_pubkey: String,
    pub round: u8,
    pub kind: String,
    pub body: String,
    pub timestamp: u64,
    pub signature: String,
    pub received_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagesResponse {
    pub messages: Vec<MessageView>,
    pub next_since: u64,
}

/// Read authorisation: `READ_DOMAIN || swap_id(32) || reader(32) || timestamp(u64)`.
pub fn read_signing_bytes(swap_id: &[u8; 32], reader: &[u8; 32], timestamp: u64) -> Vec<u8> {
    let mut b = READ_DOMAIN.to_vec();
    b.extend_from_slice(swap_id);
    b.extend_from_slice(reader);
    b.extend_from_slice(&timestamp.to_le_bytes());
    b
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadAuth {
    pub pubkey: String,
    pub timestamp: u64,
    pub signature: String,
}

impl ReadAuth {
    pub fn sign(swap_id: &[u8; 32], timestamp: u64, signer: &dyn MsgSigner) -> Self {
        let pk = signer.pubkey();
        ReadAuth { pubkey: b58(&pk), timestamp, signature: b58(&signer.sign(&read_signing_bytes(swap_id, &pk, timestamp))) }
    }
}

// ---- typed bodies (unknown fields are rejected so nothing extra is ever stored)

/// Round 1: `(S, V)` announcement, optional commitment hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnnounceBody {
    pub spend_pub: String,
    pub view_pub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commitment: Option<String>,
}

/// Round 2: `xmr_core::swap::HandshakeMsg` (points, view share, PoK `R || z`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandshakeBody {
    pub spend_pub: String,
    pub view_pub: String,
    pub view_share: String,
    /// 128 hex chars: `R(32) || z(32)`.
    pub pok: String,
}

impl HandshakeBody {
    pub fn from_msg(m: &xmr_core::swap::HandshakeMsg) -> Self {
        HandshakeBody {
            spend_pub: hex::encode(m.spend_pub),
            view_pub: hex::encode(m.view_pub),
            view_share: hex::encode(*m.view_share),
            pok: m.pok.map(|p| hex::encode(p.to_bytes())).unwrap_or_default(),
        }
    }

    pub fn to_msg(&self) -> WResult<xmr_core::swap::HandshakeMsg> {
        let pok_raw = hex::decode(&self.pok).map_err(|_| WireError::Invalid("pok hex"))?;
        let pok: [u8; 64] = pok_raw.try_into().map_err(|_| WireError::Invalid("pok length"))?;
        Ok(xmr_core::swap::HandshakeMsg {
            spend_pub: parse_hex32(&self.spend_pub, "spend_pub")?,
            view_pub: parse_hex32(&self.view_pub, "view_pub")?,
            view_share: zeroize::Zeroizing::new(parse_hex32(&self.view_share, "view_share")?),
            pok: Some(xmr_core::pok::PokProof::from_bytes(&pok)),
        })
    }
}


/// Round 3 (Bob): escrow funded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscrowInitBody {
    pub escrow_pda: String,
    pub init_tx_sig: String,
    pub amount_lamports: u64,
    pub t1_cancel_start: u64,
    pub t1_claim_reveal_end: u64,
    pub t2_slash_start: u64,
}

/// Round 3 (Alice): XMR sent to the shared address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XmrLockBody {
    pub tx_hash: String,
    pub amount_piconero: u64,
}

/// Round 3 (Bob): `lock_claim` transaction carrying only Bob's signature (base64 wire tx).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockClaimPartialBody {
    pub tx_base64: String,
}

/// Round 3: `finalize_claim` (Alice) / `close_escrow` (Bob) transaction signature notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TxNoticeBody {
    pub tx_sig: String,
}

/// Error body for every non-2xx response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
    pub message: String,
}
