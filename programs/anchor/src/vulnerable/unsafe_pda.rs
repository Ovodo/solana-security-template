use anchor_lang::prelude::*;

pub fn access_vault(ctx: Context<crate::AccessVault>) -> Result<()> {
    // ❌ Accepts any Vault account without PDA validation
    // An attacker could pass their own vault instead of the intended PDA
    let vault = &mut ctx.accounts.vault;
    
    // Modify the vault data to demonstrate the vulnerability
    // This could be any privileged operation on the vault
    vault.balance = vault.balance.wrapping_add(100);
    
    msg!("Vault balance updated to: {}", vault.balance);
    Ok(())
}

// ========================================================================================
// VULNERABLE STRUCT USED: AccessVault
// ========================================================================================
// #[derive(Accounts)]
// pub struct AccessVault<'info> {
//     #[account(mut)]
//     pub vault: Account<'info, state::Vault>,  // ❌ NO PDA seeds/bump validation!
// }
//
// VULNERABILITY:
// - No PDA derivation check (missing seeds/bump)
// - Accepts ANY account that matches Vault data structure
// - Attacker can create fake Vault account and pass it in
// ========================================================================================
