use anchor_lang::prelude::*;

pub fn transfer(ctx: Context<crate::TransferBetweenVaults>, amount: u64) -> Result<()> {
    let from = &mut ctx.accounts.from_vault;
    let to = &mut ctx.accounts.to_vault;

    // ❌ NO CHECK: Same account can be passed as both from and to!
    // This allows balance manipulation
    // Example: vault has 100, transfer 50 to itself
    //   from.balance = 100 - 50 = 50
    //   to.balance = 50 + 50 = 100 (but it's the same account!)
    // Result: Balance stays 100 instead of being reduced

    from.balance = from.balance.wrapping_sub(amount);
    to.balance = to.balance.wrapping_add(amount);

    Ok(())
}

// ========================================================================================
// VULNERABLE STRUCT USED: TransferBetweenVaults
// ========================================================================================
// #[derive(Accounts)]
// pub struct TransferBetweenVaults<'info> {
//     #[account(mut)]
//     pub from_vault: Account<'info, state::Vault>,
//     #[account(mut)]
//     pub to_vault: Account<'info, state::Vault>,  // ❌ Could be same as from_vault!
//     pub authority: Signer<'info>,
// }
//
// VULNERABILITY:
// - No check preventing from_vault.key() == to_vault.key()
// - Allows passing same account twice
// - Enables double-spend and balance manipulation attacks
// - Common in DEX and transfer implementations
// ========================================================================================
