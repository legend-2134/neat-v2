//! Escrow PDA account layout (232 bytes, alignment 1).

pub const VERSION: u8 = 1;

pub const OPEN: u8 = 0;
pub const CLAIM_LOCKED: u8 = 1;
pub const CANCEL_LOCKED: u8 = 2;
pub const CLAIMED: u8 = 3;
pub const REFUNDED: u8 = 4;
pub const SLASHED: u8 = 5;

#[inline(always)]
pub fn is_terminal(state: u8) -> bool {
    state >= CLAIMED
}

/// All multi-byte integers are little-endian byte arrays so the struct has
/// alignment 1 and can be overlaid on account data at any offset.
#[repr(C)]
pub struct Escrow {
    pub version: u8,
    pub state: u8,
    pub bump: u8,
    pub _pad: [u8; 5],
    pub swap_id: [u8; 32],
    pub alice: [u8; 32],
    pub bob: [u8; 32],
    pub s_a_point: [u8; 32],
    pub s_b_point: [u8; 32],
    pub revealed_secret: [u8; 32],
    pub amount: [u8; 8],
    pub t1_cancel_start: [u8; 8],
    pub t1_claim_reveal_end: [u8; 8],
    pub t2_slash_start: [u8; 8],
}

pub const ESCROW_LEN: usize = core::mem::size_of::<Escrow>();
const _: () = assert!(ESCROW_LEN == 232);
const _: () = assert!(core::mem::align_of::<Escrow>() == 1);

impl Escrow {
    /// # Safety
    /// `data` must be exactly `ESCROW_LEN` bytes and not aliased.
    #[inline(always)]
    pub unsafe fn from_bytes_mut(data: &mut [u8]) -> &mut Escrow {
        &mut *(data.as_mut_ptr() as *mut Escrow)
    }

    #[inline(always)]
    pub fn amount(&self) -> u64 {
        u64::from_le_bytes(self.amount)
    }
    #[inline(always)]
    pub fn t1c(&self) -> u64 {
        u64::from_le_bytes(self.t1_cancel_start)
    }
    #[inline(always)]
    pub fn t1r(&self) -> u64 {
        u64::from_le_bytes(self.t1_claim_reveal_end)
    }
    #[inline(always)]
    pub fn t2(&self) -> u64 {
        u64::from_le_bytes(self.t2_slash_start)
    }
}
