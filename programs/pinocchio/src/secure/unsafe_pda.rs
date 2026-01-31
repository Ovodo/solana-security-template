use pinocchio::{AccountView, ProgramResult, error::ProgramError, Address};
use pinocchio_log::log;

/// Secure variant: Verify PDA derivation before using the account
/// This prevents attacks where an attacker provides an arbitrary account
pub fn increment_counter(
    program_id: &Address,
    pda_account: &AccountView,
    user: &AccountView,
) -> ProgramResult {
    // ✅ Find the correct PDA by searching for valid bump
    let mut found_pda = false;
    for bump in (0..=255u8).rev() {
        let seeds = &[
            crate::PdaAccount::SEED_PREFIX,
            user.address().as_ref(),
            &[bump],
        ];
        
        let derived = pinocchio_pubkey::derive_address(
            seeds,
            None,
            Address::as_array(program_id)
        );
        
        // Check if this matches the provided account
        if pda_account.address().as_ref() == &derived {
            found_pda = true;
            break;
        }
    }
    
    // ✅ Verify the provided account matches a valid PDA
    if !found_pda {
        log!("ERROR: Provided account is not a valid PDA for this user");
        return Err(ProgramError::InvalidAccountData);
    }
    
    // Read current counter
    let pda_data = pda_account.try_borrow()?.to_vec();
    let current = crate::PdaAccount::from_bytes(&pda_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    // Increment counter
    let new_counter = current.counter.wrapping_add(1);
    
    // Write back
    let mut data = pda_account.try_borrow_mut()?;
    crate::PdaAccount::write_counter(&mut data, new_counter)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    log!("secure/unsafe_pda: PDA verified, counter incremented to {}", new_counter);
    Ok(())
}
