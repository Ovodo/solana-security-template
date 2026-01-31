use anchor_lang::prelude::*;

pub fn subtract(ctx: Context<crate::WithdrawSecure>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    vault.balance = vault
        .balance
        .checked_sub(amount)
        .ok_or(crate::state::CustomError::InsufficientFunds)?;
    Ok(())
}

// ========================================================================================
// SAFE STRUCT USED: WithdrawSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct WithdrawSecure<'info> {
//     #[account(mut)]
//     pub vault: Account<'info, state::Vault>,
//     pub authority: Signer<'info>,  // ✅ Signer requirement added!
// }
//
// SAFE APPROACH:
// - Uses checked_sub() which returns None on underflow
// - Handles with .ok_or(CustomError::InsufficientFunds)?
// - Transaction fails instead of wrapping around
// - Also adds signer requirement for authorization
// ========================================================================================
