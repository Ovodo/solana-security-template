use anchor_lang::prelude::*;

pub fn add_allowance(ctx: Context<crate::AllowanceSecure>, amount: u64) -> Result<()> {
    // ✅ SECURE: checked_add and signer/ownership enforced
    let son = &mut ctx.accounts.son;
    son.allowance = son.allowance.checked_add(amount).ok_or(crate::state::CustomError::ArithmeticOverflow)?;
    msg!("(secure) son allowance: {}", son.allowance);
    Ok(())
}
