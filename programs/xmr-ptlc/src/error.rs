//! Error codes, numbered exactly as `Err.code` in `formal/XmrPtlc/Spec.lean`.

use pinocchio::error::ProgramError;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PtlcError {
    WrongSigner = 1,
    BadState = 2,
    TooEarly = 3,
    TooLate = 4,
    BadTimelocks = 5,
    ZeroAmount = 6,
    SameParty = 7,
    BadPoint = 8,
    NonCanonicalScalar = 9,
    SecretMismatch = 10,
    InsufficientFunds = 11,
    DegeneratePair = 12,
    /// Rust-only: malformed instruction data or account list.
    InvalidInstruction = 13,
    /// The escrow is not a live account of this program (or wrong PDA).
    InvalidAccount = 14,
    /// Rust-only: checked arithmetic overflow.
    Overflow = 15,
}

impl From<PtlcError> for ProgramError {
    #[inline(always)]
    fn from(e: PtlcError) -> Self {
        ProgramError::Custom(e as u32)
    }
}
