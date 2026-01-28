use anchor_lang::prelude::*;

pub fn update_owner(ctx: Context<crate::UpdateOwnerSecure>) -> Result<()> {
    require!(
        ctx.accounts.config.owner == ctx.accounts.authority.key(),
        crate::state::CustomError::Unauthorized
    );

    ctx.accounts.config.owner = ctx.accounts.new_owner.key();
    Ok(())
}
