use anchor_lang::prelude::*;

pub fn access_vault(ctx: Context<crate::AccessVault>) -> Result<()> {
    // ❌ Accepts any account as `vault` — unsafe
    let _v = &ctx.accounts.vault;
    Ok(())
}
