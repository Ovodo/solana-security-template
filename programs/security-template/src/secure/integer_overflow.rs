use anchor_lang::prelude::*;

pub fn subtract(ctx: Context<crate::WithdrawSecure>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    vault.balance = vault
        .balance
        .checked_sub(amount)
        .ok_or(crate::state::CustomError::InsufficientFunds)?;
    Ok(())
}
