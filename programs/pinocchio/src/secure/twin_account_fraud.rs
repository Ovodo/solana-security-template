// ============================================================================
// TWIN ACCOUNT FRAUD - SECURE VERSION
// ============================================================================
// Story: Bank validates that all accounts in a transaction are unique
// Duplicate account attacks are detected and rejected

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// SECURE: Transfers allowance WITH duplicate account check
/// 
/// Defense: Compare account keys before processing to ensure
/// source and destination are different accounts.
pub fn transfer_allowance(
    from_son: &AccountView, // Source Son account
    to_son: &AccountView,   // Destination Son account - must be different!
    amount: u64,
) -> ProgramResult {
    // ✅ DUPLICATE CHECK - Ensure accounts are different
    if from_son.address() == to_son.address() {
        log!("SECURE: Rejecting - Source and destination cannot be the same!");
        return Err(ProgramError::InvalidArgument);
    }

    // Read "from" balance
    let from_data = from_son.try_borrow()?;
    let from_allowance = Son::read_allowance(&from_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(from_data);

    if amount > from_allowance {
        log!("Insufficient allowance in source");
        return Err(ProgramError::InsufficientFunds);
    }

    // Read "to" balance
    let to_data = to_son.try_borrow()?;
    let to_allowance = Son::read_allowance(&to_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(to_data);

    // ✅ CHECKED ARITHMETIC for destination
    let new_to_allowance = to_allowance
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;

    // Safe to proceed - accounts verified as different
    let mut from_data = from_son.try_borrow_mut()?;
    Son::write_allowance(&mut from_data, from_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(from_data);

    let mut to_data = to_son.try_borrow_mut()?;
    Son::write_allowance(&mut to_data, new_to_allowance)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!(
        "SECURE: Transferred {} allowance (accounts verified unique)",
        amount
    );
    Ok(())
}

/// SECURE: Batch withdrawal with duplicate detection
/// 
/// Defense: Check all accounts are unique before processing
pub fn batch_withdrawal(
    son_a: &AccountView, // First source
    son_b: &AccountView, // Second source - must be different!
    amount: u64,
) -> ProgramResult {
    // ✅ DUPLICATE CHECK before any operations
    if son_a.address() == son_b.address() {
        log!("SECURE: Rejecting - Cannot withdraw from same account twice!");
        return Err(ProgramError::InvalidArgument);
    }

    // Process first withdrawal
    let a_data = son_a.try_borrow()?;
    let a_allowance = Son::read_allowance(&a_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(a_data);
    
    if amount > a_allowance {
        return Err(ProgramError::InsufficientFunds);
    }
    
    // Process second withdrawal  
    let b_data = son_b.try_borrow()?;
    let b_allowance = Son::read_allowance(&b_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(b_data);
    
    if amount > b_allowance {
        return Err(ProgramError::InsufficientFunds);
    }

    // Both verified - now update
    let mut a_data = son_a.try_borrow_mut()?;
    Son::write_allowance(&mut a_data, a_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(a_data);

    let mut b_data = son_b.try_borrow_mut()?;
    Son::write_allowance(&mut b_data, b_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("SECURE: Batch withdrawal completed (unique accounts verified)");
    Ok(())
}
