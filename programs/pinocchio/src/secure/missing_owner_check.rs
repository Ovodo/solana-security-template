use pinocchio::{AccountView, ProgramResult, error::ProgramError, Address};
use pinocchio_log::log;

/// Secure variant: Validate that the config account is owned by this program
/// before updating the owner field. This prevents attacks on accounts owned by other programs.
pub fn update_owner(
    program_id: &Address,
    _authority: &AccountView,
    config: &AccountView,
    new_owner: &AccountView,
) -> ProgramResult {
    // ✅ Check that config is owned by this program
    if !config.owned_by(program_id) {
        log!("ERROR: Config account must be owned by this program");
        return Err(ProgramError::InvalidAccountOwner);
    }

    // Update owner in config account
    let new_owner_bytes: &[u8; 32] = new_owner.address().as_ref()
        .try_into()
        .map_err(|_| ProgramError::InvalidAccountData)?;
    
    let mut data = config.try_borrow_mut()?;
    crate::Config::write_owner(&mut data, new_owner_bytes)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("secure/missing_owner_check: owner updated (ownership verified)");
    Ok(())
}
