// ============================================================================
// MALICIOUS CPI FORWARD - SECURE VERSION
// ============================================================================
// Story: Bank only forwards CPI to pre-approved, trusted programs
// All target programs are validated against a whitelist

use pinocchio::{AccountView, Address, ProgramResult, error::ProgramError};
use pinocchio_log::log;

// Trusted program IDs (in production, use real known program IDs)
// System Program: 11111111111111111111111111111111
const SYSTEM_PROGRAM_ID: [u8; 32] = [0; 32]; // Placeholder for demo

/// SECURE: Forwards CPI only to validated, trusted programs
/// 
/// Defense: Maintain a whitelist of trusted program IDs.
/// Reject any CPI to non-whitelisted targets.
pub fn forward_cpi(
    target_program: &AccountView, // Must be trusted program
    instruction_data: &[u8],
    trusted_programs: &[Address], // Whitelist of allowed targets
) -> ProgramResult {
    // PROGRAM VALIDATION - Only allow whitelisted targets
    let is_trusted = trusted_programs
        .iter()
        .any(|trusted_id| target_program.address() == trusted_id);
    
    if !is_trusted {
        log!("SECURE: Rejecting CPI to untrusted program!");
        return Err(ProgramError::IncorrectProgramId);
    }

    log!("SECURE: CPI approved to trusted program");
    log!("Processing instruction data len: {}", instruction_data.len());

    Ok(())
}

/// SECURE: Forwards funds only via System Program
/// 
/// Defense: Hardcode that transfers must go through System Program.
pub fn forward_transfer(
    _from_account: &AccountView,
    _to_account: &AccountView,
    transfer_program: &AccountView, // Must be System Program
    amount: u64,
) -> ProgramResult {
    // VALIDATE SYSTEM PROGRAM - Only transfer via known safe program
    if transfer_program.address().as_array() != &SYSTEM_PROGRAM_ID {
        log!("SECURE: Rejecting transfer through unknown program!");
        return Err(ProgramError::IncorrectProgramId);
    }

    log!("SECURE: Transfer {} approved via System Program", amount);

    Ok(())
}
