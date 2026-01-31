use pinocchio::{AccountView, ProgramResult};
use pinocchio_log::log;

/// Vulnerable variant: Updates owner WITHOUT checking account ownership.
/// This allows modification of accounts owned by other programs (e.g., System Program).
pub fn update_owner(
    _authority: &AccountView,
    config: &AccountView,
    new_owner: &AccountView,
) -> ProgramResult {
    // ❌ NO ownership check - can modify ANY account!
    
    if let Ok(mut data) = config.try_borrow_mut() {
        if let Ok(new_owner_bytes) = new_owner.address().as_ref().try_into() {
            let _ = crate::Config::write_owner(&mut data, new_owner_bytes);
            log!("vulnerable/missing_owner_check: owner updated (NO OWNERSHIP CHECK!)");
        }
    }
    Ok(())
}
