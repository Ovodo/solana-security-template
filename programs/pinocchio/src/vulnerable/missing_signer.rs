use pinocchio::{AccountView, ProgramResult};
use pinocchio_log::log;

/// Vulnerable variant: Updates amount WITHOUT checking if authority is a signer.
/// This allows anyone to pass any account as authority and modify the config.
pub fn update_amount(_authority: &AccountView, config: &AccountView, new_amount: u64) -> ProgramResult {
    // ❌ NO signer check - anyone can call this!
    
    if let Ok(mut data) = config.try_borrow_mut() {
        let _ = crate::Config::write_amount(&mut data, new_amount);
        log!("vulnerable/missing_signer: amount updated to {} (NO CHECKS!)", new_amount);
    }
    Ok(())
}
