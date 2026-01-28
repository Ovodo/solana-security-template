use anchor_lang::prelude::*;

pub fn withdraw(ctx: Context<crate::Withdraw>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;

    // ❌ No signer check
    // Any account can invoke this instruction
    // NOTE: This only updates the stored number in the Vault account data.
    // It does NOT move lamports/tokens anywhere. No value is transferred.
    vault.balance = vault.balance.wrapping_sub(amount);

    Ok(())
}
