//! Immutable, zero-admin Solana SBF 0.50% protocol fee router for Neat (ZEC + XMR).
//!
//! Hardcodes:
//!   - `25 bps` (`0.25%`) -> Neat Treasury (`2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg`)
//!   - `25 bps` (`0.25%`) -> `$Neat` Auto-Buyback & Burn Collector (`4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k`)
//!   - `99.50%`           -> `forward_dest` (if `forward_dest != payer`, else stays on `payer`)
//!
//! Zero mutable state, zero admin keys, zero logs/events (zero job_id leakage).
//! Deployed with `--final` (upgrade authority permanently burned).
#![no_std]

use pinocchio::{error::ProgramError, AccountView, Address, ProgramResult};
use pinocchio_system::instructions::Transfer;

#[cfg(target_os = "solana")]
mod entry {
    use pinocchio::{no_allocator, program_entrypoint};

    program_entrypoint!(crate::process_instruction, 5);
    no_allocator!();
}

pinocchio::nostd_panic_handler!();

/// Embedded Solana `security.txt` v1 metadata (parsed natively by Solscan & Solana Explorer).
#[cfg(target_os = "solana")]
#[no_mangle]
#[used]
#[link_section = ".rodata"]
pub static SECURITY_TXT: &[u8] = concat!(
    "=======BEGIN SECURITY.TXT V1=======\0",
    "name\0Neat Protocol Fee Router\0",
    "project_url\0https://www.neat.exchange\0",
    "contacts\0link:https://github.com/legend-2134/neat-v2/security/advisories/new,twitter:https://x.com/NEATSTRAT\0",
    "policy\0https://www.neat.exchange/.well-known/security.txt\0",
    "preferred_languages\0en\0",
    "source_code\0https://github.com/legend-2134/neat-v2\0",
    "expiry\02027-12-31\0",
    "=======END SECURITY.TXT V1=======\0",
)
.as_bytes();

/// Instruction tag: `[0x01, amount_le: u64]` (9 bytes total).
pub const IX_SPLIT_AND_ROUTE: u8 = 1;
/// Minimum deposit accepted (`0.01 SOL`).
pub const MIN_AMOUNT_LAMPORTS: u64 = 10_000_000;

/// Immutable Neat Treasury (`2uXh3Urq31whgR8Qx9MNk5X8KbHkghZsJL6MGHBcZkxg`, `25 bps`).
pub const TREASURY_PUBKEY: [u8; 32] = [
    28, 80, 151, 58, 115, 245, 246, 141, 216, 254, 234, 255, 135, 12, 164, 221,
    39, 189, 188, 55, 90, 251, 86, 49, 235, 60, 87, 102, 243, 43, 19, 153,
];
/// Immutable `$Neat` Burn Collector (`4k9zxa1PLucEeMrC5bof5Ba8u9kAEtobSET4qsQwD22k`, `25 bps`).
pub const BURN_COLLECTOR_PUBKEY: [u8; 32] = [
    55, 161, 54, 9, 164, 190, 211, 85, 196, 55, 90, 168, 235, 69, 119, 178,
    239, 110, 203, 65, 150, 149, 201, 42, 14, 143, 80, 9, 59, 153, 45, 169,
];
pub const SYSTEM_PROGRAM_PUBKEY: [u8; 32] = [0u8; 32];

pub const TREASURY_FEE_BPS: u64 = 25;
pub const BURN_FEE_BPS: u64 = 25;
pub const TOTAL_FEE_BPS: u64 = TREASURY_FEE_BPS + BURN_FEE_BPS;

#[inline(always)]
pub fn compute_split(amount: u64) -> Option<(u64, u64, u64)> {
    if amount < MIN_AMOUNT_LAMPORTS {
        return None;
    }
    let treasury = ((amount as u128).checked_mul(TREASURY_FEE_BPS as u128)? / 10_000u128) as u64;
    let burn = ((amount as u128).checked_mul(BURN_FEE_BPS as u128)? / 10_000u128) as u64;
    let net = amount.checked_sub(treasury)?.checked_sub(burn)?;
    Some((treasury, burn, net))
}

pub fn process_instruction(
    _program_id: &Address,
    accounts: &[AccountView],
    data: &[u8],
) -> ProgramResult {
    if data.len() != 9 || data[0] != IX_SPLIT_AND_ROUTE {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [payer, treasury, burn_collector, forward_dest, system_program, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !payer.is_signer() || !payer.is_writable() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *treasury.address().as_array() != TREASURY_PUBKEY || !treasury.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if *burn_collector.address().as_array() != BURN_COLLECTOR_PUBKEY || !burn_collector.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if !forward_dest.is_writable() {
        return Err(ProgramError::InvalidAccountData);
    }
    if *system_program.address().as_array() != SYSTEM_PROGRAM_PUBKEY {
        return Err(ProgramError::IncorrectProgramId);
    }

    let amount = u64::from_le_bytes([
        data[1], data[2], data[3], data[4], data[5], data[6], data[7], data[8],
    ]);
    let (treasury_fee, burn_fee, net_forward) =
        compute_split(amount).ok_or(ProgramError::InvalidArgument)?;

    Transfer {
        from: payer,
        to: treasury,
        lamports: treasury_fee,
    }
    .invoke()?;

    Transfer {
        from: payer,
        to: burn_collector,
        lamports: burn_fee,
    }
    .invoke()?;

    if forward_dest.address() != payer.address() && net_forward > 0 {
        Transfer {
            from: payer,
            to: forward_dest,
            lamports: net_forward,
        }
        .invoke()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_split_50bps_exact() {
        // 1 SOL -> 0.0025 Treasury + 0.0025 Burn + 0.9950 Net
        let (t, b, n) = compute_split(1_000_000_000).unwrap();
        assert_eq!(t, 2_500_000);
        assert_eq!(b, 2_500_000);
        assert_eq!(n, 995_000_000);
        assert_eq!(t + b + n, 1_000_000_000);
        assert!(compute_split(9_999_999).is_none());
    }
}
