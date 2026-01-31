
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

pub fn process_instruction(
    program_id: &Address,
    accounts: &[AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    match instruction_data.split_first() {
        // Secure missing_signer: [authority (must sign), config]
        Some((0, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().unwrap());
            secure::missing_signer::update_amount(&accounts[0], &accounts[1], amount)
        }
        // Vulnerable missing_signer: [authority (no check), config]
        Some((1, data)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            let amount = u64::from_le_bytes(data[..8].try_into().unwrap());
            vulnerable::missing_signer::update_amount(&accounts[0], &accounts[1], amount)
        }
        // Secure missing_owner_check: [authority, config (program-owned), new_owner]
        Some((2, _)) => {
            if accounts.len() < 3 { return Err(ProgramError::NotEnoughAccountKeys); }
            secure::missing_owner_check::update_owner(program_id, &accounts[0], &accounts[1], &accounts[2])
        }
        // Vulnerable missing_owner_check: [authority, config (no ownership check), new_owner]
        Some((3, _)) => {
            if accounts.len() < 3 { return Err(ProgramError::NotEnoughAccountKeys); }
            vulnerable::missing_owner_check::update_owner(&accounts[0], &accounts[1], &accounts[2])
        }
        // Secure unsafe_pda: [pda_account (verified), user]
        Some((4, _)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            secure::unsafe_pda::increment_counter(program_id, &accounts[0], &accounts[1])
        }
        // Vulnerable unsafe_pda: [pda_account (no verification), user]
        Some((5, _)) => {
            if accounts.len() < 2 { return Err(ProgramError::NotEnoughAccountKeys); }
            vulnerable::unsafe_pda::increment_counter(&accounts[0], &accounts[1])
        }
        _ => Err(ProgramError::InvalidInstructionData),
    }
}