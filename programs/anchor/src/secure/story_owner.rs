use anchor_lang::prelude::*;

pub fn transfer(ctx: Context<crate::TransferTreasurySecure>) -> Result<()> {
    // ✅ SECURE: Ensure signer is current owner
    require!(ctx.accounts.treasury.owner == ctx.accounts.authority.key(), crate::state::CustomError::Unauthorized);

    ctx.accounts.treasury.owner = ctx.accounts.new_owner.key();
    msg!("(secure) treasury new owner: {}", ctx.accounts.treasury.owner);
    Ok(())
}
