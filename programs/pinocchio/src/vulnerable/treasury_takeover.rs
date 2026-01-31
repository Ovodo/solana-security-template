// ============================================================================
// TREASURY TAKEOVER (Missing Owner Check Vulnerability)
// ============================================================================
// Story: Attacker drains the Bank Treasury by providing a fake treasury account

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::BankTreasury;

/// VULNERABLE: Transfers from treasury without verifying program ownership
pub fn transfer_from_treasury(
    treasury: &AccountView,
    amount: u64,
) -> ProgramResult {
    // NO OWNER CHECK - treasury could be attacker's account!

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

    log!("VULNERABLE: Treasury drained without owner check!");
    Ok(())
}
