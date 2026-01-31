use anchor_lang::prelude::*;

pub fn access(ctx: Context<crate::AccessSonVulnerable>) -> Result<()> {
    // ❌ VULNERABLE: Accepts any Son account without PDA validation
    let son = &mut ctx.accounts.son;
    son.allowance = son.allowance.wrapping_add(100);
    msg!("(vulnerable) son allowance: {}", son.allowance);
    Ok(())
}
