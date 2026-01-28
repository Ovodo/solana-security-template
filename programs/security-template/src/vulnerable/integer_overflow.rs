use anchor_lang::prelude::*;

pub fn subtract(ctx: Context<crate::Withdraw>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    // ❌ Underflow — wrapping subtraction
    vault.balance = vault.balance.wrapping_sub(amount);
    Ok(())
}
