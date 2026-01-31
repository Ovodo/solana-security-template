use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

/// Vulnerable variant: Use the provided account WITHOUT verifying PDA derivation
/// This allows an attacker to provide any account, not the correct PDA
pub fn increment_counter(
    _pda_account: &AccountView,
    _user: &AccountView,
) -> ProgramResult {
    // ❌ NO PDA verification - accepts any account!
    
    // Read current counter
    let pda_data = _pda_account.try_borrow()?.to_vec();
    let current = crate::PdaAccount::from_bytes(&pda_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    // Increment counter
    let new_counter = current.counter.wrapping_add(1);
    
    // Write back
    let mut data = _pda_account.try_borrow_mut()?;
    crate::PdaAccount::write_counter(&mut data, new_counter)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    log!("vulnerable/unsafe_pda: NO PDA CHECK - counter incremented to {}", new_counter);
    Ok(())
}
