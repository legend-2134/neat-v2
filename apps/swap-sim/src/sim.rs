//! Protocol-level simulator: real Curve25519 keys, the PoK handshake, a
//! deterministic Monero L1 (real CryptoNote/RingCT output crypto, scanned through
//! the LWS stub with the shared view key) and the real SBPFv3 escrow in LiteSVM.

use curve25519_dalek::{EdwardsPoint, Scalar};
use rand_core::{CryptoRng, RngCore};
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;
use xmr_core::{
    l1::{self, Confirmations, ScannedOutput, TxOutput},
    lws::{requests, verify_unspent_outs, LocalLwsStub, LwsClient},
    monero::Network,
    pok::{Role, SwapContext},
    scalar::random_nonzero_scalar,
    swap::{reconstruct_spend_key, verify_counterparty, PartyKeys, SharedSwap},
};
use zeroize::Zeroizing;

use crate::chain::{tag, Chain, EscrowView, InitArgs, TxOutcome};

/// Default timelocks relative to the init slot: minimum legal gaps + margin.
pub struct Timelocks {
    pub t1c: u64,
    pub t1r: u64,
    pub t2: u64,
}

impl Timelocks {
    pub fn after(slot: u64) -> Self {
        let t1c = slot + 3_000; // ~20 min for 10 Monero confs at 300 slots/conf
        let t1r = t1c + 1_500;
        let t2 = t1r + 18_000;
        Timelocks { t1c, t1r, t2 }
    }
}

/// Both parties' view of a negotiated swap (each derived independently).
pub struct Negotiated {
    pub swap_id: [u8; 32],
    pub alice_keys: PartyKeys,
    pub bob_keys: PartyKeys,
    pub alice_view: SharedSwap,
    pub bob_view: SharedSwap,
    pub escrow: Address,
}

impl Negotiated {
    pub fn p_swap(&self) -> EdwardsPoint {
        self.alice_view.p_swap
    }
}

/// Two-round handshake: announce spend points, then exchange PoK + view share;
/// each side verifies the other and derives the shared lock address.
pub fn negotiate<R: RngCore + CryptoRng>(
    chain: &Chain,
    rng: &mut R,
    alice_sol: &Address,
    bob_sol: &Address,
) -> Negotiated {
    let mut swap_id = [0u8; 32];
    rng.fill_bytes(&mut swap_id);
    let ctx = SwapContext {
        swap_id,
        alice_sol_pubkey: alice_sol.to_bytes(),
        bob_sol_pubkey: bob_sol.to_bytes(),
    };
    let alice_keys = PartyKeys::generate(Role::Alice, rng);
    let bob_keys = PartyKeys::generate(Role::Bob, rng);
    // Round 1: (S, V) announcements.
    let (ann_a, ann_b) = (alice_keys.announce(), bob_keys.announce());
    // Round 2: PoK + view shares, pinned to round 1.
    let msg_a = alice_keys.handshake_msg(&ctx, &ann_b.spend_pub, rng).unwrap();
    let msg_b = bob_keys.handshake_msg(&ctx, &ann_a.spend_pub, rng).unwrap();
    let bob_seen_by_alice = verify_counterparty(&ctx, Role::Alice, &alice_keys.spend_pub(), &ann_b, &msg_b).unwrap();
    let alice_seen_by_bob = verify_counterparty(&ctx, Role::Bob, &bob_keys.spend_pub(), &ann_a, &msg_a).unwrap();
    let alice_view = alice_keys.derive_shared(&bob_seen_by_alice, Network::Mainnet).unwrap();
    let bob_view = bob_keys.derive_shared(&alice_seen_by_bob, Network::Mainnet).unwrap();
    assert_eq!(alice_view.address, bob_view.address, "both sides derive the same lock address");
    assert_eq!(*alice_view.v_swap, *bob_view.v_swap);
    let (escrow, _) = chain.escrow_pda(&swap_id, bob_sol);
    Negotiated { swap_id, alice_keys, bob_keys, alice_view, bob_view, escrow }
}

pub fn init_args(n: &Negotiated, alice: &Address, amount: u64, tl: &Timelocks) -> InitArgs {
    InitArgs {
        swap_id: n.swap_id,
        alice: *alice,
        s_a: n.alice_keys.spend_pub(),
        s_b: n.bob_keys.spend_pub(),
        amount,
        t1c: tl.t1c,
        t1r: tl.t1r,
        t2: tl.t2,
    }
}

/// Bob funds the escrow.
pub fn bob_init(chain: &mut Chain, n: &Negotiated, bob: &Keypair, alice: &Address, amount: u64, tl: &Timelocks) -> TxOutcome {
    let ix = chain.init_ix(&bob.pubkey(), &bob.pubkey(), &init_args(n, alice, amount, tl));
    chain.send(ix, &[bob])
}

/// Alice's client check before locking any XMR: the escrow is live, Open, and
/// byte-for-byte what was negotiated (points, parties, amount, timelocks), and
/// it holds rent + amount.
pub fn alice_verifies_escrow(chain: &Chain, n: &Negotiated, alice: &Address, bob: &Address, amount: u64, tl: &Timelocks) -> bool {
    let Some(e) = chain.escrow(&n.escrow) else { return false };
    e.state == 0
        && e.swap_id == n.swap_id
        && e.alice == alice.to_bytes()
        && e.bob == bob.to_bytes()
        && e.s_a_point == n.alice_keys.spend_pub()
        && e.s_b_point == n.bob_keys.spend_pub()
        && e.amount == amount
        && (e.t1c, e.t1r, e.t2) == (tl.t1c, tl.t1r, tl.t2)
        && e.lamports >= chain.rent_exempt_escrow() + amount
}

/// Monero L1: Alice sends `piconero` to the shared address.
pub fn alice_locks_xmr<R: RngCore + CryptoRng>(n: &Negotiated, piconero: u64, height: u64, rng: &mut R) -> TxOutput {
    let r = random_nonzero_scalar(rng);
    l1::create_output(&r, &n.alice_view.p_swap, &n.alice_view.view_pub, 0, piconero, height)
}

/// Either party watches the lock with only the shared view key, through the LWS
/// API, and requires the exact amount and `confs` confirmations.
pub fn watch_lock(lws: &LocalLwsStub, view: &SharedSwap, expected: u64, confs: u64) -> Result<ScannedOutput, String> {
    lws.login(&requests::login(&view.address, &view.v_swap, true)).map_err(|e| e.to_string())?;
    let resp = lws
        .get_unspent_outs(&requests::unspent_outs(&view.address, &view.v_swap, 0, 0))
        .map_err(|e| e.to_string())?;
    let outs = verify_unspent_outs(&view.v_swap, &view.p_swap, &resp).map_err(|e| e.to_string())?;
    let o = outs.into_iter().find(|o| o.amount == expected).ok_or("no output with the expected amount")?;
    if !(Confirmations { required: confs }).is_final(lws.tip_height(), o.output.height) {
        return Err("not enough confirmations".into());
    }
    Ok(o)
}

/// Whoever learns the counterparty's secret from the escrow reconstructs
/// `x = (s_a + s_b) mod L`, checks `x·G == P_swap`, and derives the one-time
/// spend key of the locked output (`x_out·G == P_out`).
pub fn sweep_key(scanned: &ScannedOutput, s_a: &Scalar, s_b: &Scalar, p_swap: &EdwardsPoint) -> Zeroizing<Scalar> {
    let x = reconstruct_spend_key(s_a, s_b, p_swap).expect("x·G == P_swap");
    scanned.one_time_spend_key(&x).expect("x_out·G == P_out")
}

/// Revealed secret read back from the escrow account (what the counterparty sees on-chain).
pub fn revealed_scalar(e: &EscrowView) -> Scalar {
    Scalar::from_canonical_bytes(e.revealed_secret).into_option().expect("canonical revealed secret")
}

pub fn op(chain: &mut Chain, t: u8, who: &Keypair, escrow: &Address, secret: Option<[u8; 32]>) -> TxOutcome {
    let ix = chain.op_ix(t, &who.pubkey(), escrow, secret);
    chain.send(ix, &[who])
}

/// Alice's `lock_claim`, co-signed by Bob once he has verified her XMR lock.
pub fn lock_claim(chain: &mut Chain, alice: &Keypair, bob_approval: &Keypair, n: &Negotiated) -> TxOutcome {
    let ix = chain.lock_claim_ix(&alice.pubkey(), &n.escrow, &bob_approval.pubkey());
    chain.send(ix, &[alice, bob_approval])
}
pub fn finalize_claim(chain: &mut Chain, alice: &Keypair, n: &Negotiated) -> TxOutcome {
    op(chain, tag::FINALIZE_CLAIM, alice, &n.escrow, Some(n.alice_keys.spend_share().to_bytes()))
}
pub fn lock_cancel(chain: &mut Chain, bob: &Keypair, n: &Negotiated) -> TxOutcome {
    op(chain, tag::LOCK_CANCEL, bob, &n.escrow, None)
}
pub fn expire_claim_lock(chain: &mut Chain, bob: &Keypair, n: &Negotiated) -> TxOutcome {
    op(chain, tag::EXPIRE_CLAIM_LOCK, bob, &n.escrow, None)
}
pub fn execute_refund(chain: &mut Chain, bob: &Keypair, n: &Negotiated) -> TxOutcome {
    op(chain, tag::EXECUTE_REFUND, bob, &n.escrow, Some(n.bob_keys.spend_share().to_bytes()))
}
pub fn slash_grief(chain: &mut Chain, alice: &Keypair, n: &Negotiated) -> TxOutcome {
    op(chain, tag::SLASH_GRIEF, alice, &n.escrow, None)
}
pub fn close_escrow(chain: &mut Chain, who: &Keypair, n: &Negotiated) -> TxOutcome {
    op(chain, tag::CLOSE_ESCROW, who, &n.escrow, None)
}

/// A maker with a realistic pricing policy (bps), keyed deterministically by `seed`.
pub fn test_maker(seed: u8) -> rfq_engine::Maker {
    let mut sk = [0u8; 32];
    sk[0] = seed;
    sk[31] = 0x5a;
    rfq_engine::Maker::new(rfq_engine::MakerConfig {
        signing_key: ed25519_dalek::SigningKey::from_bytes(&sk),
        fast_fill_cap_lamports: 25_000_000_000,
        base_spread_bps: 20 + (seed as u16 % 5),
        fast_fill_premium_bps: 10,
        instant_spread_bps: 20,
        fast_confs: 2,
        standard_confs: 10,
        max_fee_bps: 35,
        quote_ttl_ms: 30_000,
    })
    .expect("valid maker config")
}

/// Reference mid: 1 XMR (1e12 piconero) = 1.5 SOL (1.5e9 lamports) ⇒ 2000/3 piconero per lamport.
pub fn reference_mid() -> rfq_engine::Price {
    rfq_engine::Price::new(2_000, 3).unwrap()
}
