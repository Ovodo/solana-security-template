use anchor_lang::prelude::*;

pub fn access_vault(ctx: Context<crate::AccessVaultSecure>) -> Result<()> {
    // ✅ PDA validation enforced by account constraints
    // seeds = [b"vault", authority.key().as_ref()], bump
    // Only the correct PDA for this authority can be used
    let vault = &mut ctx.accounts.vault;
    
    // Safely modify the vault data
    vault.balance = vault.balance.wrapping_add(100);
    
    msg!("Vault balance updated to: {}", vault.balance);
    Ok(())
}

// ========================================================================================
// SAFE STRUCT USED: AccessVaultSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct AccessVaultSecure<'info> {
//     #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]  // ✅ PDA validated!
//     pub vault: Account<'info, state::Vault>,
//     pub authority: Signer<'info>,  // ✅ Authority required!
// }
//
// SAFE APPROACH:
// - Uses seeds = [...] and bump to enforce PDA derivation
// - Requires authority signer to verify ownership
// - Only accepts valid PDA accounts, not arbitrary accounts
// ========================================================================================
