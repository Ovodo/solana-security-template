// ============================================================================
// TWIN ACCOUNT FRAUD (Duplicate Accounts Vulnerability)
// ============================================================================
// Story: Attacker passes the same account twice to steal double the allowance
// The Bank doesn't check that source and destination are different accounts

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// VULNERABLE: Transfers allowance without checking for duplicate accounts
/// 
/// Attack: Attacker passes the same Son account as both source and destination.
/// The "transfer" reads balance, writes to same account, effectively:
/// - Reads 100 from account A
/// - Deducts 50 from A (now 50)
/// - Adds 50 to A (now 100 again!)
/// No funds actually move, but accounting is corrupted.
pub fn transfer_allowance(
    from_son: &AccountView, // Source Son account
    to_son: &AccountView,   // Destination Son account - could be same!
    amount: u64,
) -> ProgramResult {
    // ❌ NO DUPLICATE CHECK - same account can be source and destination!
    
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

    // Write new balances - if same account, second write wins!
    let mut from_data = from_son.try_borrow_mut()?;
    Son::write_allowance(&mut from_data, from_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(from_data);

    let mut to_data = to_son.try_borrow_mut()?;
    Son::write_allowance(&mut to_data, to_allowance + amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!(
        "VULNERABLE: Transferred {} allowance (no duplicate check!)",
        amount
    );
    Ok(())
}

/// Even worse: Double withdrawal exploit
/// 
/// Attack: Pass same account twice as "different" withdrawal sources
pub fn batch_withdrawal(
    son_a: &AccountView, // First source
    son_b: &AccountView, // Second source - could be same as A!
    amount: u64,
) -> ProgramResult {
    // ❌ NO DUPLICATE CHECK
    
    // Process first "withdrawal"
    let a_data = son_a.try_borrow()?;
    let a_allowance = Son::read_allowance(&a_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(a_data);
    
    if amount > a_allowance {
        return Err(ProgramError::InsufficientFunds);
    }
    
    let mut a_data = son_a.try_borrow_mut()?;
    Son::write_allowance(&mut a_data, a_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(a_data);

    // Process second "withdrawal" - reads stale data if same account!
    let b_data = son_b.try_borrow()?;
    let b_allowance = Son::read_allowance(&b_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    drop(b_data);
    
    // This check might pass because we read AFTER the first write
    if amount > b_allowance {
        return Err(ProgramError::InsufficientFunds);
    }
    
    let mut b_data = son_b.try_borrow_mut()?;
    Son::write_allowance(&mut b_data, b_allowance - amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("VULNERABLE: Batch withdrawal without duplicate check!");
    Ok(())
}
