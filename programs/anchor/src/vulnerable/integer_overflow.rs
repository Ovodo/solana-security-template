use anchor_lang::prelude::*;

pub fn subtract(ctx: Context<crate::Withdraw>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    // ❌ Underflow — wrapping subtraction
    // Example: 100 - 200 = 18446744073709551516 (wraps around!)
    vault.balance = vault.balance.wrapping_sub(amount);
    Ok(())
}

// ========================================================================================
// VULNERABLE STRUCT USED: Withdraw
// ========================================================================================
// #[derive(Accounts)]
// pub struct Withdraw<'info> {
//     #[account(mut)]
//     pub vault: Account<'info, state::Vault>,  // Contains: { owner: Pubkey, balance: u64 }
//     /// CHECK: intentionally unchecked for vulnerable example
//     pub authority: AccountInfo<'info>,
// }
//
// VULNERABILITY:
// - Uses wrapping_sub() which wraps on underflow
// - If balance = 100 and amount = 200, result wraps to u64::MAX - 99
// - Creates massive balance instead of failing
// ========================================================================================
