use anchor_lang::prelude::*;

pub fn withdraw(ctx: Context<crate::WithdrawSecure>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    // NOTE: This only updates the stored number in the Vault account data.
    // It does NOT move lamports/tokens anywhere. No value is transferred.
    vault.balance = vault.balance.checked_sub(amount).ok_or(crate::state::CustomError::InsufficientFunds)?;
    Ok(())
}
