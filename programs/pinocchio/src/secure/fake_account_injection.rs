// ============================================================================
// FAKE ACCOUNT INJECTION - SECURE VERSION
// ============================================================================
// Story: Bank re-derives PDA to verify Son account is legitimate
// Only properly derived Son accounts are accepted

use pinocchio::{AccountView, Address, ProgramResult, error::ProgramError};
use pinocchio_log::log;

use crate::state::Son;

/// SECURE: Accesses Son account WITH PDA derivation verification
/// 
/// Defense: Re-derive the expected PDA address and compare with provided account.
/// Only accept accounts at the correctly derived address.
pub fn access_son_account(
    program_id: &Address,      // Program ID for derivation
    father: &AccountView,      // Claimed father
    son_account: &AccountView, // Must be valid PDA
) -> ProgramResult {
    // Find a valid PDA by trying bumps from 255 down
    let mut found_pda = false;
    for bump in (0..=255u8).rev() {
        let seeds = &[
            Son::SEED_PREFIX,
            father.address().as_array().as_slice(),
            &[bump],
        ];
        
        let derived = pinocchio_pubkey::derive_address(seeds, None, program_id.as_array());
        
        if son_account.address().as_array() == &derived {
            found_pda = true;
            break;
        }
    }
    
    if !found_pda {
        log!("SECURE: Rejecting - Son account not at expected PDA!");
        return Err(ProgramError::InvalidSeeds);
    }

    // Also verify stored father matches
    let son_data = son_account.try_borrow()?.to_vec();
    let son = Son::from_bytes(&son_data)
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    if &son.father != father.address().as_array() {
        log!("SECURE: Rejecting - Stored father doesn't match claimed father!");
        return Err(ProgramError::InvalidAccountData);
    }
    
    log!("SECURE: Son account verified at correct PDA");
    Ok(())
}

/// SECURE: Initializes Son account at verified PDA address
/// 
/// Defense: Verify the provided address matches the derived PDA before initializing.
pub fn init_son(
    program_id: &Address,
    father: &AccountView,
    son_account: &AccountView,
) -> ProgramResult {
    // Find valid PDA and bump
    let mut found_bump: Option<u8> = None;
    for bump in (0..=255u8).rev() {
        let seeds = &[
            Son::SEED_PREFIX,
            father.address().as_array().as_slice(),
            &[bump],
        ];
        
        let derived = pinocchio_pubkey::derive_address(seeds, None, program_id.as_array());
        
        if son_account.address().as_array() == &derived {
            found_bump = Some(bump);
            break;
        }
    }
    
    let bump = found_bump.ok_or_else(|| {
        log!("SECURE: Rejecting - Cannot initialize at wrong address!");
        ProgramError::InvalidSeeds
    })?;

    let mut son_data = son_account.try_borrow_mut()?;
    Son::initialize(&mut son_data, father.address().as_array(), bump)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("SECURE: Son initialized at verified PDA address");
    Ok(())
}
