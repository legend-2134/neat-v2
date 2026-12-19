//! Instruction processor. Each arm mirrors the corresponding arm of
//! `XmrPtlc.step` in `formal/XmrPtlc/Spec.lean`, including check order.

use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    sysvars::{clock::Clock, get_sysvar, rent::RENT_ID, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, CreateAccount, Transfer};

use crate::{
    curve,
    error::PtlcError::{self, *},
    ix,
    state::{self, Escrow, ESCROW_LEN},
    CLAIM_WINDOW_MIN, SEED_PREFIX, SLASH_GAP_MIN,
};

#[inline(always)]
fn err(e: PtlcError) -> ProgramResult {
    Err(e.into())
}

/// Caller guarantees `at + 32 <= b.len()` (lengths are validated up front),
/// so no bounds-check panic paths (and no `core::fmt`) are linked.
#[inline(always)]
fn arr32(b: &[u8], at: usize) -> [u8; 32] {
    debug_assert!(at + 32 <= b.len());
    unsafe { core::ptr::read_unaligned(b.as_ptr().add(at) as *const [u8; 32]) }
}

#[inline(always)]
fn u64_at(b: &[u8], at: usize) -> u64 {
    debug_assert!(at + 8 <= b.len());
    u64::from_le_bytes(unsafe { core::ptr::read_unaligned(b.as_ptr().add(at) as *const [u8; 8]) })
}

/// Rent-exempt minimum for `len` bytes, read from the `Rent` sysvar at runtime
/// (bincode: lamports_per_byte_year u64, exemption_threshold f64, burn u8).
/// Integer-only: supports thresholds 2.0 (current) and 1.0 (SIMD-0194).
fn rent_exempt_minimum(len: usize) -> Result<u64, ProgramError> {
    let mut raw = [0u8; 16];
    get_sysvar(&mut raw, &RENT_ID, 0)?;
    let per_byte = u64_at(&raw, 0);
    let threshold = u64_at(&raw, 8);
    let mult = if threshold == 2.0f64.to_bits() {
        2
    } else if threshold == 1.0f64.to_bits() {
        1
    } else {
        return Err(ProgramError::UnsupportedSysvar);
    };
    (128 + len as u64)
        .checked_mul(per_byte)
        .and_then(|v| v.checked_mul(mult))
        .ok_or_else(|| Overflow.into())
}

#[inline(always)]
fn slot() -> Result<u64, ProgramError> {
    Ok(Clock::get()?.slot)
}

pub fn process_instruction(
    program_id: &Address,
    accounts: &[AccountView],
    data: &[u8],
) -> ProgramResult {
    let (tag, rest) = match data.split_first() {
        Some(x) => x,
        None => return err(InvalidInstruction),
    };
    if *tag == ix::INIT_ESCROW {
        return init_escrow(program_id, accounts, rest);
    }
    let [signer, escrow, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    // Secret-carrying instructions take exactly 32 bytes; the rest take none.
    let wants_secret = *tag == ix::FINALIZE_CLAIM || *tag == ix::EXECUTE_REFUND;
    if *tag > ix::CLOSE_ESCROW || rest.len() != if wants_secret { 32 } else { 0 } {
        return err(InvalidInstruction);
    }
    // Live escrow: owned by this program, exact size, writable.
    if !escrow.owned_by(program_id) || escrow.data_len() != ESCROW_LEN || !escrow.is_writable() {
        return err(InvalidAccount);
    }
    let mut data_ref = escrow.try_borrow_mut()?;
    // SAFETY: length checked above; the borrow guard prevents aliasing.
    let e = unsafe { Escrow::from_bytes_mut(&mut data_ref) };
    if e.version != state::VERSION {
        return err(InvalidAccount);
    }
    let is = |who: &[u8; 32]| signer.is_signer() && signer.address().as_array() == who;

    match *tag {
        ix::LOCK_CLAIM => {
            // Bob co-signs only after verifying Alice's XMR lock; without this
            // gate Alice could claim without ever locking XMR.
            let bob_ok = match accounts.get(2) {
                Some(b) => b.is_signer() && b.address().as_array() == &e.bob,
                None => false,
            };
            if !is(&e.alice) || !bob_ok {
                return err(WrongSigner);
            }
            if e.state != state::OPEN {
                return err(BadState);
            }
            if slot()? >= e.t1c() {
                return err(TooLate);
            }
            e.state = state::CLAIM_LOCKED;
            Ok(())
        }
        ix::FINALIZE_CLAIM => {
            if !is(&e.alice) {
                return err(WrongSigner);
            }
            if e.state != state::CLAIM_LOCKED {
                return err(BadState);
            }
            if slot()? >= e.t1r() {
                return err(TooLate);
            }
            let s = arr32(rest, 0);
            if !curve::is_canonical_nonzero_scalar(&s) {
                return err(NonCanonicalScalar);
            }
            if !curve::dlog_matches(&s, &e.s_a_point) {
                return err(SecretMismatch);
            }
            e.state = state::CLAIMED;
            e.revealed_secret = s;
            let amount = e.amount();
            drop(data_ref);
            payout(escrow, signer, amount)
        }
        ix::EXPIRE_CLAIM_LOCK => {
            if !is(&e.bob) {
                return err(WrongSigner);
            }
            if e.state != state::CLAIM_LOCKED {
                return err(BadState);
            }
            if slot()? < e.t1r() {
                return err(TooEarly);
            }
            e.state = state::CANCEL_LOCKED;
            Ok(())
        }
        ix::LOCK_CANCEL => {
            if !is(&e.bob) {
                return err(WrongSigner);
            }
            if e.state != state::OPEN {
                return err(BadState);
            }
            let now = slot()?;
            if now < e.t1c() {
                return err(TooEarly);
            }
            if now >= e.t2() {
                return err(TooLate);
            }
            e.state = state::CANCEL_LOCKED;
            Ok(())
        }
        ix::EXECUTE_REFUND => {
            if !is(&e.bob) {
                return err(WrongSigner);
            }
            if e.state != state::CANCEL_LOCKED {
                return err(BadState);
            }
            if slot()? >= e.t2() {
                return err(TooLate);
            }
            let s = arr32(rest, 0);
            if !curve::is_canonical_nonzero_scalar(&s) {
                return err(NonCanonicalScalar);
            }
            if !curve::dlog_matches(&s, &e.s_b_point) {
                return err(SecretMismatch);
            }
            e.state = state::REFUNDED;
            e.revealed_secret = s;
            let amount = e.amount();
            drop(data_ref);
            payout(escrow, signer, amount)
        }
        ix::SLASH_GRIEF => {
            if !is(&e.alice) {
                return err(WrongSigner);
            }
            if state::is_terminal(e.state) {
                return err(BadState);
            }
            if slot()? < e.t2() {
                return err(TooEarly);
            }
            e.state = state::SLASHED;
            let amount = e.amount();
            drop(data_ref);
            payout(escrow, signer, amount)
        }
        _ => {
            // CLOSE_ESCROW: Bob after Claimed (he has read s_a); Alice after
            // Refunded (she has read s_b) or Slashed.
            if !state::is_terminal(e.state) {
                return err(BadState);
            }
            let closer = if e.state == state::CLAIMED { &e.bob } else { &e.alice };
            if !is(closer) {
                return err(WrongSigner);
            }
            data_ref.fill(0);
            drop(data_ref);
            let bal = escrow.lamports();
            let to = signer.lamports().checked_add(bal).ok_or(ProgramError::from(Overflow))?;
            signer.set_lamports(to);
            escrow.set_lamports(0);
            escrow.close()
        }
    }
}

/// Move exactly `amount` from the escrow PDA to `to`, leaving the rent reserve.
/// The state change has already been written; on error the whole tx reverts.
#[inline(always)]
fn payout(escrow: &AccountView, to: &AccountView, amount: u64) -> ProgramResult {
    let Some(remaining) = escrow.lamports().checked_sub(amount) else {
        return err(InsufficientFunds);
    };
    let credited = to.lamports().checked_add(amount).ok_or(ProgramError::from(Overflow))?;
    escrow.set_lamports(remaining);
    to.set_lamports(credited);
    Ok(())
}

fn init_escrow(program_id: &Address, accounts: &[AccountView], d: &[u8]) -> ProgramResult {
    let [bob, escrow, _system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if d.len() != ix::INIT_DATA_LEN {
        return err(InvalidInstruction);
    }
    let swap_id = arr32(d, 0);
    let alice = arr32(d, 32);
    let s_a = arr32(d, 64);
    let s_b = arr32(d, 96);
    let amount = u64_at(d, 128);
    let t1c = u64_at(d, 136);
    let t1r = u64_at(d, 144);
    let t2 = u64_at(d, 152);

    if !bob.is_signer() {
        return err(WrongSigner);
    }
    // Canonical PDA for (swap_id, bob): one escrow per swap per maker.
    let Some((pda, bump)) =
        Address::try_find_program_address(&[SEED_PREFIX, &swap_id, bob.address().as_array()], program_id)
    else {
        return err(InvalidAccount);
    };
    if escrow.address() != &pda || !escrow.is_writable() {
        return err(InvalidAccount);
    }
    if escrow.owned_by(program_id) {
        return err(BadState);
    }
    if &alice == bob.address().as_array() {
        return err(SameParty);
    }
    if amount == 0 {
        return err(ZeroAmount);
    }
    let now = slot()?;
    let claim_window = t1r.checked_sub(t1c);
    let slash_gap = t2.checked_sub(t1r);
    if !(now < t1c
        && claim_window.is_some_and(|w| w >= CLAIM_WINDOW_MIN)
        && slash_gap.is_some_and(|g| g >= SLASH_GAP_MIN))
    {
        return err(BadTimelocks);
    }
    if !curve::is_prime_order_point(&s_a) || !curve::is_prime_order_point(&s_b) {
        return err(BadPoint);
    }
    if s_a == s_b || curve::add(&s_a, &s_b) == Some(curve::IDENTITY) {
        return err(DegeneratePair);
    }
    // Rent is read from the sysvar at runtime, never hardcoded.
    let rent = rent_exempt_minimum(ESCROW_LEN)?;
    let funding = rent.checked_add(amount).ok_or(ProgramError::from(Overflow))?;
    if bob.lamports() < funding {
        return err(InsufficientFunds);
    }

    let bump_seed = [bump];
    let seeds = [
        Seed::from(SEED_PREFIX),
        Seed::from(&swap_id),
        Seed::from(bob.address().as_array()),
        Seed::from(&bump_seed),
    ];
    let signer = [Signer::from(&seeds)];
    if escrow.lamports() == 0 {
        CreateAccount { from: bob, to: escrow, lamports: funding, space: ESCROW_LEN as u64, owner: program_id }
            .invoke_signed(&signer)?;
    } else {
        // Someone pre-funded the PDA address to make CreateAccount fail:
        // fund, allocate and assign instead. Any donated lamports simply end up
        // with whoever closes the escrow.
        Transfer { from: bob, to: escrow, lamports: funding }.invoke()?;
        Allocate { account: escrow, space: ESCROW_LEN as u64 }.invoke_signed(&signer)?;
        Assign { account: escrow, owner: program_id }.invoke_signed(&signer)?;
    }

    let mut data_ref = escrow.try_borrow_mut()?;
    // SAFETY: freshly allocated with ESCROW_LEN bytes (zeroed by the runtime).
    let e = unsafe { Escrow::from_bytes_mut(&mut data_ref) };
    e.version = state::VERSION;
    e.state = state::OPEN;
    e.bump = bump;
    e.swap_id = swap_id;
    e.alice = alice;
    e.bob = *bob.address().as_array();
    e.s_a_point = s_a;
    e.s_b_point = s_b;
    e.amount = amount.to_le_bytes();
    e.t1_cancel_start = t1c.to_le_bytes();
    e.t1_claim_reveal_end = t1r.to_le_bytes();
    e.t2_slash_start = t2.to_le_bytes();
    Ok(())
}
