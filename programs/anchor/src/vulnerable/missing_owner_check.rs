use anchor_lang::prelude::*;

pub fn update_owner(ctx: Context<crate::UpdateOwner>) -> Result<()> {
    // ❌ No check if caller is authorized!
    ctx.accounts.config.owner = ctx.accounts.new_owner.key();
    Ok(())
}

// ========================================================================================
// VULNERABLE STRUCT USED: UpdateOwner
// ========================================================================================
// #[derive(Accounts)]
// pub struct UpdateOwner<'info> {
//     #[account(mut)]
//     pub config: Account<'info, state::Config>,
//     pub new_owner: SystemAccount<'info>,
//     // ❌ MISSING: No authority field to verify who's calling!
// }
//
// VULNERABILITY:
// - No authority/signer in the accounts struct
// - No check that caller is the current owner
// - Anyone can change the owner to themselves
// ========================================================================================
