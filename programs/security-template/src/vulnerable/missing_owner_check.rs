use anchor_lang::prelude::*;

pub fn update_owner(ctx: Context<crate::UpdateOwner>) -> Result<()> {
    ctx.accounts.config.owner = ctx.accounts.new_owner.key();
    Ok(())
}
