use anchor_lang::prelude::*;

pub fn safe_transfer(ctx: Context<crate::TransferSecure>) -> Result<()> {
    let ix = anchor_lang::solana_program::system_instruction::transfer(
        &ctx.accounts.vault.key(), // using PDA as the signer source
        &ctx.accounts.dest.key(),
        1_000_000,
    );

    anchor_lang::solana_program::program::invoke_signed(
        &ix,
        &[
            ctx.accounts.vault.to_account_info(),
            ctx.accounts.dest.to_account_info(),
            ctx.accounts.system_program.to_account_info(),
        ],
        &[&[b"vault", ctx.accounts.authority.key.as_ref(), &[ctx.bumps.vault]]],
    )?;

    Ok(())
}
