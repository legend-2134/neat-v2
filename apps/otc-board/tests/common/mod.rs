#![allow(dead_code)]

use std::sync::Arc;

use otc_board::board::{Board, BoardConfig};
use otc_board::rpc::MockRpc;
use otc_board::wire::*;
use rand_core::{OsRng, RngCore};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use xmr_core::pok::{Role, SwapContext};
use xmr_core::swap::PartyKeys;

pub const NOW: u64 = 1_800_000_000;
pub const SOL: u64 = 1_000_000_000;

pub fn program_id() -> Address {
    Address::new_from_array(*b"xmr-sol-ptlc/program-id/v1......")
}

/// A Solana identity usable as a board signer.
pub struct Party(pub Keypair);

impl Party {
    pub fn new() -> Self {
        Party(Keypair::new())
    }
    pub fn pk(&self) -> [u8; 32] {
        self.0.pubkey().to_bytes()
    }
    pub fn b58(&self) -> String {
        b58(&self.pk())
    }
    pub fn addr(&self) -> Address {
        self.0.pubkey()
    }
}

impl MsgSigner for Party {
    fn pubkey(&self) -> [u8; 32] {
        self.pk()
    }
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        *self.0.sign_message(msg).as_array()
    }
}

pub fn setup() -> (Board, Arc<MockRpc>) {
    setup_with(|_| {})
}

pub fn setup_with(f: impl FnOnce(&mut BoardConfig)) -> (Board, Arc<MockRpc>) {
    let rpc = Arc::new(MockRpc::new());
    let mut cfg = BoardConfig::new(program_id());
    f(&mut cfg);
    (Board::open_memory(rpc.clone(), cfg).unwrap(), rpc)
}

pub fn rand16() -> [u8; 16] {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b
}
pub fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn terms(maker: &Party, side: Side) -> OfferTerms {
    OfferTerms {
        offer_id: rand16(),
        maker: maker.pk(),
        side,
        min_sol_lamports: SOL,
        max_sol_lamports: 10 * SOL,
        // 0.5 XMR per SOL
        rate_piconeros_per_sol: 500_000_000_000,
        required_xmr_confs: 10,
        t1_window_slots: 1_500,
        t2_window_slots: 18_000,
        expires_at_unix: NOW + 3_600,
    }
}

/// A live room between a funded maker (Bob, XMR_TO_SOL) and a taker (Alice).
pub struct RoomFixture {
    pub maker: Party,
    pub taker: Party,
    pub swap_id: [u8; 32],
    pub sid: String,
    pub alice_keys: PartyKeys,
    pub bob_keys: PartyKeys,
    pub sol_lamports: u64,
}

impl RoomFixture {
    pub fn ctx(&self) -> SwapContext {
        SwapContext { swap_id: self.swap_id, alice_sol_pubkey: self.taker.pk(), bob_sol_pubkey: self.maker.pk() }
    }
    pub fn alice(&self) -> &Party {
        &self.taker
    }
    pub fn bob(&self) -> &Party {
        &self.maker
    }
}

pub fn room(board: &Board, rpc: &MockRpc) -> RoomFixture {
    let maker = Party::new();
    let taker = Party::new();
    rpc.set_balance(&maker.pk(), 100 * SOL);
    let t = terms(&maker, Side::XmrToSol);
    board.post_offer(&t.sign(&maker), NOW).unwrap();
    let swap_id = rand32();
    let sol = 2 * SOL;
    let req = TakeRequest::sign(&swap_id, &t.offer_id, sol, NOW, &taker);
    board.take_offer(&req, NOW).unwrap();
    RoomFixture {
        maker,
        taker,
        swap_id,
        sid: hex::encode(swap_id),
        alice_keys: PartyKeys::generate(Role::Alice, &mut OsRng),
        bob_keys: PartyKeys::generate(Role::Bob, &mut OsRng),
        sol_lamports: sol,
    }
}

pub fn msg(f: &RoomFixture, who: &Party, round: u8, kind: &str, body: serde_json::Value) -> PostMessage {
    PostMessage::sign(&f.swap_id, round, kind, body.to_string(), NOW, who)
}

pub fn announce_body(k: &PartyKeys) -> serde_json::Value {
    let a = k.announce();
    serde_json::json!({"spend_pub": hex::encode(a.spend_pub), "view_pub": hex::encode(a.view_pub)})
}

pub fn handshake_body(f: &RoomFixture, k: &PartyKeys, cp: &PartyKeys) -> serde_json::Value {
    let m = k.handshake_msg(&f.ctx(), &cp.spend_pub(), &mut OsRng).unwrap();
    serde_json::to_value(HandshakeBody::from_msg(&m)).unwrap()
}

/// Runs rounds 1 and 2 for both parties.
pub fn handshake(board: &Board, f: &RoomFixture) {
    board.post_message(&f.sid, &msg(f, f.alice(), ROUND_ANNOUNCE, kind::ANNOUNCE, announce_body(&f.alice_keys)), NOW).unwrap();
    board.post_message(&f.sid, &msg(f, f.bob(), ROUND_ANNOUNCE, kind::ANNOUNCE, announce_body(&f.bob_keys)), NOW).unwrap();
    board
        .post_message(&f.sid, &msg(f, f.alice(), ROUND_HANDSHAKE, kind::HANDSHAKE, handshake_body(f, &f.alice_keys, &f.bob_keys)), NOW)
        .unwrap();
    board
        .post_message(&f.sid, &msg(f, f.bob(), ROUND_HANDSHAKE, kind::HANDSHAKE, handshake_body(f, &f.bob_keys, &f.alice_keys)), NOW)
        .unwrap();
}

pub fn escrow_init_body(f: &RoomFixture, t1c: u64) -> serde_json::Value {
    let pda = otc_board::txcheck::escrow_pda(&program_id(), &f.swap_id, &f.maker.pk());
    serde_json::json!({
        "escrow_pda": pda.to_string(),
        "init_tx_sig": b58(&[7u8; 64]),
        "amount_lamports": f.sol_lamports,
        "t1_cancel_start": t1c,
        "t1_claim_reveal_end": t1c + 1_500,
        "t2_slash_start": t1c + 1_500 + 18_000,
    })
}

/// Builds the `lock_claim` transaction, signed by `signers` only.
pub fn lock_claim_tx(f: &RoomFixture, signers: &[&Keypair]) -> solana_transaction::Transaction {
    let pid = program_id();
    let escrow = otc_board::txcheck::escrow_pda(&pid, &f.swap_id, &f.maker.pk());
    let ix = solana_instruction::Instruction {
        program_id: pid,
        accounts: vec![
            solana_instruction::AccountMeta::new(f.taker.addr(), true),
            solana_instruction::AccountMeta::new(escrow, false),
            solana_instruction::AccountMeta::new_readonly(f.maker.addr(), true),
        ],
        data: vec![1],
    };
    let mut msg = solana_message::Message::new(&[ix], Some(&f.taker.addr()));
    msg.recent_blockhash = solana_hash::Hash::new_from_array([3; 32]);
    let mut tx = solana_transaction::Transaction::new_unsigned(msg);
    let bh = tx.message.recent_blockhash;
    tx.partial_sign(&signers.to_vec(), bh);
    tx
}

pub fn tx_b64(tx: &solana_transaction::Transaction) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bincode::serialize(tx).unwrap())
}
