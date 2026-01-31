use anchor_lang::prelude::*;

pub fn transfer_allowance(ctx: Context<crate::TransferAllowanceSecure>, amount: u64) -> Result<()> {
    // ✅ SECURE: Constraint ensures from_son != to_son (checked in account validation)
    let from_son = &mut ctx.accounts.from_son;
    let to_son = &mut ctx.accounts.to_son;
    
    from_son.allowance = from_son.allowance.checked_sub(amount)
        .ok_or(crate::state::CustomError::InsufficientFunds)?;
    to_son.allowance = to_son.allowance.checked_add(amount)
        .ok_or(crate::state::CustomError::ArithmeticOverflow)?;
    
    msg!("(secure) transferred {} allowance", amount);
    Ok(())
}
