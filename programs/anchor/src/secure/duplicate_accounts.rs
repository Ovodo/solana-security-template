use anchor_lang::prelude::*;

pub fn transfer(ctx: Context<crate::TransferBetweenVaultsSecure>, amount: u64) -> Result<()> {
    let from = &mut ctx.accounts.from_vault;
    let to = &mut ctx.accounts.to_vault;

    // ✅ Prevent same account attack
    require!(
        from.key() != to.key(),
        crate::state::CustomError::DuplicateAccount
    );

    // ✅ Verify authority owns the from_vault
    require!(
        from.owner == ctx.accounts.authority.key(),
        crate::state::CustomError::Unauthorized
    );

    // ✅ Use checked arithmetic
    from.balance = from
        .balance
        .checked_sub(amount)
        .ok_or(crate::state::CustomError::InsufficientFunds)?;

    to.balance = to
        .balance
        .checked_add(amount)
        .ok_or(crate::state::CustomError::ArithmeticOverflow)?;

    Ok(())
}

// ========================================================================================
// SAFE STRUCT USED: TransferBetweenVaultsSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct TransferBetweenVaultsSecure<'info> {
//     #[account(mut)]
//     pub from_vault: Account<'info, state::Vault>,
//     #[account(mut)]
//     pub to_vault: Account<'info, state::Vault>,
//     pub authority: Signer<'info>,
// }
//
// SAFE APPROACH:
// - Explicitly checks from.key() != to.key()
// - Validates authority ownership
// - Uses checked arithmetic to prevent overflow/underflow
// - Fails transaction if same account is provided twice
// ========================================================================================
