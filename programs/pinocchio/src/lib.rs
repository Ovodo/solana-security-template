
use pinocchio::{
    AccountView,
    entrypoint,
    error::ProgramError,
    Address,
    ProgramResult,
};
use pinocchio_pubkey::declare_id;

pub mod secure;
pub mod vulnerable;
pub mod state;

pub use state::*;

entrypoint!(process_instruction);
declare_id!("EDxfZr47UQSU8VHEwWcZNHX71XUcDKxJbVEXfLZe8Q5m");

// ============================================================================
// FATHER-SON-BANK STORY INSTRUCTION DISPATCH
// ============================================================================
// Instruction format: [instruction_id: u8, ...data]
//
// Instruction IDs:
// 0x00 = Secure claim allowance (Father must sign)
// 0x01 = Vulnerable claim allowance (No signer check)
// 0x02 = Secure treasury transfer (Owner verified)
// 0x03 = Vulnerable treasury transfer (No owner check)
// 0x04 = Secure access Son (PDA verified)
// 0x05 = Vulnerable access Son (No PDA check)
// 0x06 = Secure add allowance (Checked math)
// 0x07 = Vulnerable add allowance (Wrapping math)
// 0x08 = Secure CPI forward (Whitelisted programs)
// 0x09 = Vulnerable CPI forward (Any program)
// 0x0A = Secure transfer allowance (Duplicate check)
// 0x0B = Vulnerable transfer allowance (No duplicate check)
// 0x10 = Initialize Son PDA
// 0x11 = Initialize Treasury

pub fn process_instruction(
    program_id: &Address,
    accounts: &[AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match instruction_data.split_first() {
        // ====================================================================
        // 1. UNSIGNED ALLOWANCE CLAIM (Missing Signer)
        // ====================================================================
        // Secure: [father (signer), son_account], amount: u64
        Some((0x00, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            secure::unsigned_allowance_claim::claim_allowance(&accounts[0], &accounts[1], amount)
        }
        // Vulnerable: [father (no check), son_account], amount: u64
        Some((0x01, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            vulnerable::unsigned_allowance_claim::claim_allowance(&accounts[0], &accounts[1], amount)
        }

        // ====================================================================
        // 2. TREASURY TAKEOVER (Missing Owner Check)
        // ====================================================================
        // Secure: [treasury], amount: u64
        Some((0x02, data)) => {
            if accounts.is_empty() { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            secure::treasury_takeover::transfer_from_treasury(&accounts[0], amount, program_id)
        }
        // Vulnerable: [treasury], amount: u64
        Some((0x03, data)) => {
            if accounts.is_empty() { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            vulnerable::treasury_takeover::transfer_from_treasury(&accounts[0], amount)
        }

        // ====================================================================
        // 3. FAKE ACCOUNT INJECTION (Unsafe PDA)
        // ====================================================================
        // Secure: [father, son_account]
        Some((0x04, _)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            secure::fake_account_injection::access_son_account(program_id, &accounts[0], &accounts[1])
        }
        // Vulnerable: [father, son_account]
        Some((0x05, _)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            vulnerable::fake_account_injection::access_son_account(&accounts[0], &accounts[1])
        }

        // ====================================================================
        // 4. ALLOWANCE OVERFLOW (Integer Overflow)
        // ====================================================================
        // Secure: [father (signer), son_account], amount: u64
        Some((0x06, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            secure::allowance_overflow::add_allowance(&accounts[0], &accounts[1], amount)
        }
        // Vulnerable: [father, son_account], amount: u64
        Some((0x07, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            vulnerable::allowance_overflow::add_allowance(&accounts[0], &accounts[1], amount)
        }

        // ====================================================================
        // 5. MALICIOUS CPI FORWARD (Unsafe CPI)
        // ====================================================================
        // Secure: [target_program], instruction_data (rest of data), trusted programs list
        Some((0x08, data)) => {
            if accounts.is_empty() { return Err(ProgramError::NotEnoughAccountKeys); }
            // For demo, use empty trusted list - in production, pass real trusted program IDs
            let trusted: &[Address] = &[];
            secure::malicious_cpi_forward::forward_cpi(&accounts[0], data, trusted)
        }
        // Vulnerable: [target_program], instruction_data (rest of data)
        Some((0x09, data)) => {
            if accounts.is_empty() { return Err(ProgramError::NotEnoughAccountKeys); }
            vulnerable::malicious_cpi_forward::forward_cpi(&accounts[0], data)
        }

        // ====================================================================
        // 6. TWIN ACCOUNT FRAUD (Duplicate Accounts)
        // ====================================================================
        // Secure: [from_son, to_son], amount: u64
        Some((0x0A, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            secure::twin_account_fraud::transfer_allowance(&accounts[0], &accounts[1], amount)
        }
        // Vulnerable: [from_son, to_son], amount: u64
        Some((0x0B, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            vulnerable::twin_account_fraud::transfer_allowance(&accounts[0], &accounts[1], amount)
        }

        // ====================================================================
        // INITIALIZATION HELPERS
        // ====================================================================
        // Initialize Son PDA: [father (signer), son_account]
        Some((0x10, _)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            secure::fake_account_injection::init_son(program_id, &accounts[0], &accounts[1])
        }

        // Initialize Treasury: [treasury_account, owner (signer)], balance: u64
        Some((0x11, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let balance = u64::from_le_bytes(data[..8].try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
            secure::treasury_takeover::init_treasury(&accounts[0], &accounts[1], balance)
        }

        _ => Err(ProgramError::InvalidInstructionData),
    }
}