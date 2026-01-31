// ============================================================================
// ALLOWANCE OVERFLOW (Integer Overflow Vulnerability)
// ============================================================================
// Story: Attacker adds maximum allowance to cause arithmetic overflow
// The Bank doesn't use checked arithmetic, allowing u64 to wrap around

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// VULNERABLE: Adds allowance using unchecked arithmetic
/// 
/// Attack: If current allowance is 1, adding u64::MAX causes overflow:
/// 1 + u64::MAX = 0 (wraps around)
/// Attacker can manipulate allowance to any value through strategic overflows.
pub fn add_allowance(
    _father: &AccountView,     // Father adding allowance
    son_account: &AccountView, // Son's account
    amount: u64,               // Amount to add
) -> ProgramResult {
    // Read current allowance
    let son_data = son_account.try_borrow()?;
    let current_allowance = Son::read_allowance(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(son_data);

    // ❌ UNCHECKED ARITHMETIC - can overflow!
    let new_allowance = current_allowance.wrapping_add(amount); // DANGER: wrapping add!
    
    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, new_allowance)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!(
        "VULNERABLE: Allowance updated with unchecked math! {} + {} = {} (overflow possible!)",
        current_allowance,
        amount,
        new_allowance
    );
    Ok(())
}

/// VULNERABLE: Multiplies allowance without overflow check
/// 
/// Attack: Multiplying large numbers can overflow silently:
/// u64::MAX / 2 * 3 = unpredictable result
pub fn multiply_allowance(
    son_account: &AccountView,
    multiplier: u64,
) -> ProgramResult {
    let son_data = son_account.try_borrow()?;
    let current_allowance = Son::read_allowance(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(son_data);

    // ❌ UNCHECKED MULTIPLICATION - silent overflow!
    let new_allowance = current_allowance.wrapping_mul(multiplier);
    
    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, new_allowance)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("VULNERABLE: Allowance multiplied without overflow check!");
    Ok(())
}
