use anchor_lang::prelude::*;

pub fn access(ctx: Context<crate::AccessSonSecure>) -> Result<()> {
    // ✅ SECURE: PDA + owner constraint enforced by accounts struct
    let son = &mut ctx.accounts.son;
    son.allowance = son.allowance.checked_add(100).ok_or(crate::state::CustomError::ArithmeticOverflow)?;
    msg!("(secure) son allowance: {}", son.allowance);
    Ok(())
}
