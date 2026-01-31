use anchor_lang::prelude::*;

pub fn add_allowance(ctx: Context<crate::AllowanceVulnerable>, amount: u64) -> Result<()> {
    // ❌ VULNERABLE: uses wrapping_add (can overflow)
    let son = &mut ctx.accounts.son;
    son.allowance = son.allowance.wrapping_add(amount);
    msg!("(vulnerable) son allowance: {}", son.allowance);
    Ok(())
}
