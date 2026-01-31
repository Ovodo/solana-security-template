use anchor_lang::prelude::*;

pub fn claim(ctx: Context<crate::ClaimCheckVulnerable>, amount: u64) -> Result<()> {
    // ❌ VULNERABLE: No signer check for `father` and no ownership validation
    let treasury = &mut ctx.accounts.treasury;
    let son = &mut ctx.accounts.son;

    // Vulnerable arithmetic (wrapping)
    treasury.balance = treasury.balance.wrapping_sub(amount);
    son.allowance = son.allowance.wrapping_add(amount);

    msg!("(vulnerable) treasury balance: {}", treasury.balance);
    Ok(())
}
