// ============================================================================
// UNSIGNED ALLOWANCE CLAIM (Missing Signer Vulnerability)
// ============================================================================
// Story: Anyone can claim Son's allowance without Father's signature

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// VULNERABLE: Claims allowance without verifying Father's signature
pub fn claim_allowance(
    _father: &AccountView,
    son_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    // NO SIGNER CHECK - Father never verified as signer!
    
    let son_data = son_account.try_borrow()?;
    let current_allowance = Son::read_allowance(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(son_data);

    if amount > current_allowance {
        log!("Insufficient allowance");
        return Err(ProgramError::InsufficientFunds);
    }

    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, current_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    log!("VULNERABLE: Allowance claimed without signature!");
    Ok(())
}
