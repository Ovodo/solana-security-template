use anchor_lang::prelude::*;

pub fn update_owner(ctx: Context<crate::UpdateOwnerSecure>) -> Result<()> {
    require!(
        ctx.accounts.config.owner == ctx.accounts.authority.key(),
        crate::state::CustomError::Unauthorized
    );

    ctx.accounts.config.owner = ctx.accounts.new_owner.key();
    Ok(())
}

// ========================================================================================
// SAFE STRUCT USED: UpdateOwnerSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct UpdateOwnerSecure<'info> {
//     #[account(mut)]
//     pub config: Account<'info, state::Config>,
//     pub authority: Signer<'info>,  // ✅ Authority signer added!
//     pub new_owner: SystemAccount<'info>,
// }
//
// SAFE APPROACH:
// - Adds authority: Signer<'info> to accounts
// - Validates: require!(config.owner == authority.key(), CustomError::Unauthorized)
// - Only current owner can update to new owner
// ========================================================================================
