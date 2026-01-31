use anchor_lang::prelude::*;

pub fn unsafe_transfer(ctx: Context<crate::Transfer>) -> Result<()> {
    let ix = anchor_lang::solana_program::system_instruction::transfer(
        &ctx.accounts.source.key(),
        &ctx.accounts.dest.key(),
        1_000_000,
    );

    // ❌ Using invoke() - cannot sign with PDA authority!
    // This will fail if source is a PDA because no signature is provided
    anchor_lang::solana_program::program::invoke(
        &ix,
        &ctx.accounts.to_account_infos(),
    )?;

    Ok(())
}

// ========================================================================================
// VULNERABLE STRUCT USED: Transfer
// ========================================================================================
// #[derive(Accounts)]
// pub struct Transfer<'info> {
//     /// CHECK: vulnerable example doesn't validate
//     pub source: AccountInfo<'info>,  // ❌ Just AccountInfo, not validated as PDA!
//     /// CHECK: vulnerable example doesn't validate
//     pub dest: AccountInfo<'info>,
//     /// CHECK: vulnerable example doesn't validate
//     pub authority: AccountInfo<'info>,  // ❌ Not a Signer!
// }
//
// VULNERABILITY:
// - Uses invoke() instead of invoke_signed()
// - No PDA seeds provided to sign the transfer
// - Cannot transfer from PDA account (will fail authorization)
// - Tries to use arbitrary source account instead of controlled PDA
// ========================================================================================
