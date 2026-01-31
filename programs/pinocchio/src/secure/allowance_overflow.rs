// ============================================================================
// ALLOWANCE OVERFLOW - SECURE VERSION
// ============================================================================
// Story: Bank uses checked arithmetic to prevent overflow attacks
// All math operations are validated before being applied

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// SECURE: Adds allowance WITH checked arithmetic
/// 
/// Defense: Use checked_add() to detect overflow before it happens.
/// Transaction fails safely if overflow would occur.
pub fn add_allowance(
    father: &AccountView,      // Father adding allowance
    son_account: &AccountView, // Son's account
    amount: u64,               // Amount to add
) -> ProgramResult {
    // First, verify father is the signer
    if !father.is_signer() {
        log!("Father must sign");
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Read current allowance
    let son_data = son_account.try_borrow()?;
    let current_allowance = Son::read_allowance(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(son_data);

    // ✅ CHECKED ARITHMETIC - Overflow causes error, not corruption
    let new_allowance = current_allowance
        .checked_add(amount)
        .ok_or_else(|| {
            log!("SECURE: Rejecting - Addition would overflow!");
            ProgramError::ArithmeticOverflow
        })?;
    
    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, new_allowance)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!(
        "SECURE: Allowance updated with checked math. {} + {} = {}",
        current_allowance,
        amount,
        new_allowance
    );
    Ok(())
}

/// SECURE: Multiplies allowance WITH overflow check
/// 
/// Defense: Use checked_mul() to prevent silent overflow.
pub fn multiply_allowance(
    son_account: &AccountView,
    multiplier: u64,
) -> ProgramResult {
    let son_data = son_account.try_borrow()?;
    let current_allowance = Son::read_allowance(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(son_data);

    // ✅ CHECKED MULTIPLICATION - Fail on overflow
    let new_allowance = current_allowance
        .checked_mul(multiplier)
        .ok_or_else(|| {
            log!("SECURE: Rejecting - Multiplication would overflow!");
            ProgramError::ArithmeticOverflow
        })?;
    
    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, new_allowance)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!(
        "SECURE: Allowance multiplied safely. {} * {} = {}",
        current_allowance,
        multiplier,
        new_allowance
    );
    Ok(())
}
