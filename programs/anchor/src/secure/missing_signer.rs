use anchor_lang::prelude::*;

pub fn withdraw(ctx: Context<crate::WithdrawSecure>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    // NOTE: This only updates the stored number in the Vault account data.
    // It does NOT move lamports/tokens anywhere. No value is transferred.
    vault.balance = vault.balance.checked_sub(amount).ok_or(crate::state::CustomError::InsufficientFunds)?;
    Ok(())
}

// ========================================================================================
// SAFE STRUCT USED: WithdrawSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct WithdrawSecure<'info> {
//     #[account(mut)]
//     pub vault: Account<'info, state::Vault>,
//     pub authority: Signer<'info>,  // ✅ Requires signature!
// }
//
// SAFE APPROACH:
// - Uses Signer<'info> type to enforce signature requirement
// - Transaction fails if authority hasn't signed
// - Can optionally add owner check: require!(vault.owner == authority.key())
// ========================================================================================
