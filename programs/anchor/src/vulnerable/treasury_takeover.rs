use anchor_lang::prelude::*;

pub fn transfer(ctx: Context<crate::TransferTreasuryVulnerable>) -> Result<()> {
    // ❌ VULNERABLE: No authority check — anyone can change treasury.owner
    ctx.accounts.treasury.owner = ctx.accounts.new_owner.key();
    msg!("(vulnerable) treasury new owner: {}", ctx.accounts.treasury.owner);
    Ok(())
}
