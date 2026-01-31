// ============================================================================
// FAKE ACCOUNT INJECTION (Unsafe PDA Vulnerability)
// ============================================================================
// Story: Attacker creates a fake Son account not derived from real Father
// The Bank accepts any account claiming to be Son without verifying PDA derivation

use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// VULNERABLE: Accesses Son account without verifying PDA derivation
/// 
/// Attack: Attacker creates an account with ANY father pubkey stored,
/// not necessarily derived from the actual Father's key. The Bank accepts
/// it because it never re-derives and verifies the PDA.
pub fn access_son_account(
    _father: &AccountView,     // Claimed father
    son_account: &AccountView, // Should be PDA, but we don't verify!
) -> ProgramResult {
    // NO PDA VERIFICATION - could be any account!
    
    // We just trust whatever is in the account
    let son_data = son_account.try_borrow()?.to_vec();
    let _son = Son::from_bytes(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    // Attacker can inject fake Son with fake Father reference
    log!("VULNERABLE: Accessing Son without PDA check!");
    
    Ok(())
}

/// VULNERABLE: Initializes Son account at arbitrary address
/// 
/// Attack: Attacker can initialize Son data at any address they control,
/// then use that fake Son in other vulnerable instructions.
pub fn init_fake_son(
    father: &AccountView,
    son_account: &AccountView,
) -> ProgramResult {
    // NO PDA DERIVATION CHECK - account could be anywhere!
    
    let mut son_data = son_account.try_borrow_mut()?;
    
    // Initialize with father's key but at wrong address
    Son::initialize(
        &mut son_data,
        father.address().as_array(),
        0, // Fake bump
    ).map_err(|_| ProgramError::InvalidAccountData)?;
    
    log!("VULNERABLE: Son initialized at arbitrary address!");
    Ok(())
}
