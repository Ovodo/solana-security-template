use anchor_lang::prelude::*;

pub fn access_vault(ctx: Context<crate::AccessVaultSecure>) -> Result<()> {
    let _v = &ctx.accounts.vault;
    Ok(())
}
