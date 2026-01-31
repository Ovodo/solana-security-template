use anchor_lang::prelude::*;

pub fn transfer_allowance(ctx: Context<crate::TransferAllowanceVulnerable>, amount: u64) -> Result<()> {
    // ❌ VULNERABLE: No check if from_son == to_son (same account passed twice)
    // Attacker can subtract from self and add to self, manipulating state
    let from_son = &mut ctx.accounts.from_son;
    let to_son = &mut ctx.accounts.to_son;
    
    from_son.allowance = from_son.allowance.saturating_sub(amount);
    to_son.allowance = to_son.allowance.saturating_add(amount);
    
    msg!("(vulnerable) transferred {} from {:?} to {:?}", amount, from_son.key(), to_son.key());
    Ok(())
}
