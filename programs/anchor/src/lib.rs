use anchor_lang::prelude::*;

declare_id!("715DoeQzoJSQmhmAyPmmEQZYsjoUoTo4kY1uTsnL8WTi");

#[program]
pub mod security_template {
    use super::*;

    pub fn initialize(ctx: Context<Initialize>) -> Result<()> {
        msg!("Greetings from: {:?}", ctx.program_id);
        Ok(())
    }

    // Initialize a plain Vault (for testing)
    pub fn init_vault(ctx: Context<InitVault>, owner: Pubkey, balance: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.owner = owner;
        vault.balance = balance;
        Ok(())
    }

    // Initialize a PDA-backed Vault using seeds ["vault", authority]
    pub fn init_vault_pda(ctx: Context<InitVaultPda>, owner: Pubkey, balance: u64) -> Result<()> {
        let vault = &mut ctx.accounts.vault;
        vault.owner = owner;
        vault.balance = balance;
        Ok(())
    }

    pub fn init_config(ctx: Context<InitConfig>, owner: Pubkey) -> Result<()> {
        let config = &mut ctx.accounts.config;
        config.owner = owner;
        Ok(())
    }

    // Examples - vulnerable vs secure wrappers
    pub fn withdraw_vulnerable(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        vulnerable::missing_signer::withdraw(ctx, amount)
    }

    pub fn withdraw_secure(ctx: Context<WithdrawSecure>, amount: u64) -> Result<()> {
        secure::missing_signer::withdraw(ctx, amount)
    }

    pub fn update_owner_vulnerable(ctx: Context<UpdateOwner>) -> Result<()> {
        vulnerable::missing_owner_check::update_owner(ctx)
    }

    pub fn update_owner_secure(ctx: Context<UpdateOwnerSecure>) -> Result<()> {
        secure::missing_owner_check::update_owner(ctx)
    }

    pub fn unsafe_transfer_vulnerable(ctx: Context<Transfer>) -> Result<()> {
        vulnerable::unchecked_cpi::unsafe_transfer(ctx)
    }

    pub fn safe_transfer_secure(ctx: Context<TransferSecure>) -> Result<()> {
        secure::unchecked_cpi::safe_transfer(ctx)
    }

    pub fn subtract_vulnerable(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
        vulnerable::integer_overflow::subtract(ctx, amount)
    }

    pub fn subtract_secure(ctx: Context<WithdrawSecure>, amount: u64) -> Result<()> {
        secure::integer_overflow::subtract(ctx, amount)
    }

    pub fn access_vault_vulnerable(ctx: Context<AccessVault>) -> Result<()> {
        vulnerable::unsafe_pda::access_vault(ctx)
    }

    pub fn access_vault_secure(ctx: Context<AccessVaultSecure>) -> Result<()> {
        secure::unsafe_pda::access_vault(ctx)
    }
}

#[derive(Accounts)]
pub struct Initialize {}

// Initialization account contexts
#[derive(Accounts)]
pub struct InitVault<'info> {
    #[account(init, payer = payer, space = 8 + 32 + 8)]
    pub vault: Account<'info, state::Vault>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitVaultPda<'info> {
    #[account(init, payer = payer, seeds = [b"vault", authority.key().as_ref()], bump, space = 8 + 32 + 8)]
    pub vault: Account<'info, state::Vault>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitConfig<'info> {
    #[account(init, payer = payer, space = 8 + 32)]
    pub config: Account<'info, state::Config>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

// Account structures for vulnerable patterns
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, state::Vault>,
    /// CHECK: intentionally unchecked for vulnerable example
    pub authority: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct UpdateOwner<'info> {
    #[account(mut)]
    pub config: Account<'info, state::Config>,
    pub new_owner: SystemAccount<'info>,
}

#[derive(Accounts)]
pub struct Transfer<'info> {
    /// CHECK: vulnerable example doesn't validate
    pub source: AccountInfo<'info>,
    /// CHECK: vulnerable example doesn't validate
    pub dest: AccountInfo<'info>,
    /// CHECK: vulnerable example doesn't validate
    pub authority: AccountInfo<'info>,
}

#[derive(Accounts)]
pub struct AccessVault<'info> {
    #[account(mut)]
    pub vault: Account<'info, state::Vault>,
}

// Account structures for secure patterns
#[derive(Accounts)]
pub struct WithdrawSecure<'info> {
    #[account(mut)]
    pub vault: Account<'info, state::Vault>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct UpdateOwnerSecure<'info> {
    #[account(mut)]
    pub config: Account<'info, state::Config>,
    pub authority: Signer<'info>,
    pub new_owner: SystemAccount<'info>,
}

#[derive(Accounts)]
pub struct TransferSecure<'info> {
    /// PDA enforced in the secure example (see module)
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, state::Vault>,
    pub authority: Signer<'info>,
    /// CHECK: destination
    #[account(mut)]
    pub dest: AccountInfo<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct AccessVaultSecure<'info> {
    #[account(mut, seeds = [b"vault", authority.key().as_ref()], bump)]
    pub vault: Account<'info, state::Vault>,
    pub authority: Signer<'info>,
}

// Re-export modules
pub mod vulnerable;
pub mod secure;
pub mod state;
