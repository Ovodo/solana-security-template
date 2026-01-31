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

// ========================================================================================
// SAFE STRUCT USED: TransferSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct TransferSecure<'info> {
//     #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]  // ✅ PDA validated!
//     pub vault: Account<'info, state::Vault>,
//     pub authority: Signer<'info>,  // ✅ Signer required!
//     #[account(mut)]
//     pub dest: AccountInfo<'info>,
//     pub system_program: Program<'info, System>,  // ✅ System program validated!
// }
//
// SAFE APPROACH:
// - Validates source account as PDA with seeds/bump constraints
// - Uses invoke_signed() with PDA seeds: &[&[b"vault", authority.key.as_ref(), &[bump]]]
// - This allows the PDA to sign the transaction properly
// - Requires authority signature and validated system program
// ========================================================================================
