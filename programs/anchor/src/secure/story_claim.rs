use anchor_lang::prelude::*;

pub fn claim(ctx: Context<crate::ClaimCheckSecure>, amount: u64) -> Result<()> {
    // ✅ SECURE: Father must be Signer (enforced by accounts struct)
    // Additional ownership check (redundant with constraint but explicit)
    require!(ctx.accounts.son.father == ctx.accounts.father.key(), crate::state::CustomError::Unauthorized);

    let treasury = &mut ctx.accounts.treasury;
    let son = &mut ctx.accounts.son;

    treasury.balance = treasury.balance.checked_sub(amount).ok_or(crate::state::CustomError::InsufficientFunds)?;
    son.allowance = son.allowance.checked_add(amount).ok_or(crate::state::CustomError::ArithmeticOverflow)?;

    msg!("(secure) treasury balance: {}", treasury.balance);
    Ok(())
}
