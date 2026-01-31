// ============================================================================
// UNSIGNED ALLOWANCE CLAIM - SECURE VERSION
// ============================================================================
// Story: Father must SIGN to authorize Son's allowance withdrawal
// The Bank verifies Father's signature before processing

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// SECURE: Claims allowance WITH Father's signature verification
pub fn claim_allowance(
    father: &AccountView,
    son_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    // SIGNER CHECK - Father must have signed the transaction
    if !father.is_signer() {
        log!("SECURE: Rejecting - Father signature required!");
        return Err(ProgramError::MissingRequiredSignature);
    }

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

    log!("SECURE: Allowance claimed with verified Father signature");
    Ok(())
}
