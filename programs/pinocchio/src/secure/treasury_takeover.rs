// ============================================================================
// TREASURY TAKEOVER - SECURE VERSION
// ============================================================================
// Story: Bank verifies treasury account is OWNED by the program

use pinocchio::{AccountView, Address, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::BankTreasury;

/// SECURE: Transfers from treasury WITH program ownership verification
pub fn transfer_from_treasury(
    treasury: &AccountView,
    amount: u64,
    program_id: &Address,
) -> ProgramResult {
    // OWNER CHECK - Treasury must be owned by this program
    if !treasury.owned_by(program_id) {
        log!("SECURE: Rejecting - Treasury not owned by program!");
        return Err(ProgramError::IncorrectProgramId);
    }

    let treasury_data = treasury.try_borrow()?;
    let current_balance = BankTreasury::read_balance(&treasury_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(treasury_data);

    if amount > current_balance {
        log!("Insufficient treasury balance");
        return Err(ProgramError::InsufficientFunds);
    }

    let mut treasury_data = treasury.try_borrow_mut()?;
    BankTreasury::write_balance(&mut treasury_data, current_balance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("SECURE: Treasury transfer verified");
    Ok(())
}

/// Initialize treasury account
pub fn init_treasury(
    treasury: &AccountView,
    owner: &AccountView,
    balance: u64,
) -> ProgramResult {
    if !owner.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    
    let mut treasury_data = treasury.try_borrow_mut()?;
    BankTreasury::initialize(&mut treasury_data, owner.address().as_array(), balance)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    Ok(())
}
