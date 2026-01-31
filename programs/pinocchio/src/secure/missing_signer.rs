use pinocchio::{AccountView, ProgramResult, error::ProgramError};
use pinocchio_log::log;

/// Secure variant: Require authority to be a signer before updating the amount field.
/// This demonstrates proper authorization checks.
pub fn update_amount(authority: &AccountView, config: &AccountView, new_amount: u64) -> ProgramResult {
    // ✅ Check that authority is a signer
    if !authority.is_signer() {
        log!("ERROR: Authority must be a signer");
        return Err(ProgramError::MissingRequiredSignature);
    }

    // Update amount in config account
    let mut data = config.try_borrow_mut()?;
    crate::Config::write_amount(&mut data, new_amount)
        .map_err(|_| ProgramError::InvalidAccountData)?;

    log!("secure/missing_signer: amount updated to {} (signer verified)", new_amount);
    Ok(())
}
