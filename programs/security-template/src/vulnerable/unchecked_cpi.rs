use anchor_lang::prelude::*;

pub fn unsafe_transfer(ctx: Context<crate::Transfer>) -> Result<()> {
    let ix = anchor_lang::solana_program::system_instruction::transfer(
        &ctx.accounts.source.key(),
        &ctx.accounts.dest.key(),
        1_000_000,
    );

    anchor_lang::solana_program::program::invoke(
        &ix,
        &ctx.accounts.to_account_infos(),
    )?;

    Ok(())
}
