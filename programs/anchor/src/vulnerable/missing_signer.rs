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

// ========================================================================================
// VULNERABLE STRUCT USED: Withdraw
// ========================================================================================
// #[derive(Accounts)]
// pub struct Withdraw<'info> {
//     #[account(mut)]
//     pub vault: Account<'info, state::Vault>,
//     /// CHECK: intentionally unchecked for vulnerable example
//     pub authority: AccountInfo<'info>,  // ❌ NOT a Signer! Just AccountInfo!
// }
//
// VULNERABILITY:
// - authority is AccountInfo, not Signer
// - No validation that authority actually signed the transaction
// - Anyone can call this and pass any public key as authority
// ========================================================================================
