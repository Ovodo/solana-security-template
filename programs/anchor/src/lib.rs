use anchor_lang::prelude::*;

declare_id!("715DoeQzoJSQmhmAyPmmEQZYsjoUoTo4kY1uTsnL8WTi");

pub mod state;
pub mod vulnerable;
pub mod secure;

#[program]
pub mod security_template {
    use super::*;

    pub fn initialize(_ctx: Context<Initialize>) -> Result<()> {
        msg!("Security Story: Father -> Son -> Bank");
        Ok(())
    }

    // ========================================================================
    // 1. CLAIM CHECK (Missing Signer)
    // Story: Someone claims to be sent by Father without Father's signature
    // ========================================================================
    pub fn claim_check_vulnerable(ctx: Context<ClaimCheckVulnerable>, amount: u64) -> Result<()> {
        vulnerable::unsigned_allowance_claim::claim(ctx, amount)
    }

    pub fn claim_check_secure(ctx: Context<ClaimCheckSecure>, amount: u64) -> Result<()> {
        secure::unsigned_allowance_claim::claim(ctx, amount)
    }

    // ========================================================================
    // 2. TRANSFER TREASURY (Missing Owner Check)
    // Story: Anyone can change treasury owner without authorization
    // ========================================================================
    pub fn transfer_treasury_vulnerable(ctx: Context<TransferTreasuryVulnerable>) -> Result<()> {
        vulnerable::treasury_takeover::transfer(ctx)
    }

    pub fn transfer_treasury_secure(ctx: Context<TransferTreasurySecure>) -> Result<()> {
        secure::treasury_takeover::transfer(ctx)
    }

    // ========================================================================
    // 3. ACCESS SON (Unsafe PDA)
    // Story: Fake Son account is accepted without PDA validation
    // ========================================================================
    pub fn access_son_vulnerable(ctx: Context<AccessSonVulnerable>) -> Result<()> {
        vulnerable::fake_account_injection::access(ctx)
    }

    pub fn access_son_secure(ctx: Context<AccessSonSecure>) -> Result<()> {
        secure::fake_account_injection::access(ctx)
    }

    // ========================================================================
    // 4. ADD ALLOWANCE (Integer Overflow)
    // Story: Huge amount causes allowance to overflow and wrap
    // ========================================================================
    pub fn add_allowance_vulnerable(ctx: Context<AllowanceVulnerable>, amount: u64) -> Result<()> {
        vulnerable::allowance_overflow::add_allowance(ctx, amount)
    }

    pub fn add_allowance_secure(ctx: Context<AllowanceSecure>, amount: u64) -> Result<()> {
        secure::allowance_overflow::add_allowance(ctx, amount)
    }

    // ========================================================================
    // 5. UNSAFE CPI (Arbitrary CPI)
    // Story: Bank forwards Father's authority to an untrusted program
    // ========================================================================
    pub fn unsafe_cpi_vulnerable(ctx: Context<UnsafeCpiVulnerable>) -> Result<()> {
        vulnerable::malicious_cpi_forward::call(ctx)
    }

    pub fn unsafe_cpi_secure(ctx: Context<UnsafeCpiSecure>) -> Result<()> {
        secure::malicious_cpi_forward::call(ctx)
    }

    // ========================================================================
    // 6. TWIN ACCOUNT FRAUD (Duplicate Accounts)
    // Story: Scammer presents as both depositor AND recipient of transfer
    // ========================================================================
    pub fn transfer_allowance_vulnerable(ctx: Context<TransferAllowanceVulnerable>, amount: u64) -> Result<()> {
        vulnerable::twin_account_fraud::transfer_allowance(ctx, amount)
    }

    pub fn transfer_allowance_secure(ctx: Context<TransferAllowanceSecure>, amount: u64) -> Result<()> {
        secure::twin_account_fraud::transfer_allowance(ctx, amount)
    }

    // ========================================================================
    // INITIALIZATION HELPERS
    // ========================================================================
    pub fn init_treasury(ctx: Context<InitTreasury>, balance: u64) -> Result<()> {
        let treasury = &mut ctx.accounts.treasury;
        treasury.owner = ctx.accounts.authority.key();
        treasury.balance = balance;
        Ok(())
    }

    pub fn init_son(ctx: Context<InitSon>) -> Result<()> {
        let son = &mut ctx.accounts.son;
        son.father = ctx.accounts.father.key();
        son.allowance = 0;
        Ok(())
    }
}

// ============================================================================
// ACCOUNT CONTEXTS
// ============================================================================

#[derive(Accounts)]
pub struct Initialize {}

// --- Initialization ---
#[derive(Accounts)]
pub struct InitTreasury<'info> {
    #[account(init, payer = authority, space = 8 + 32 + 8)]
    pub treasury: Account<'info, state::BankTreasury>,
    #[account(mut)]
    pub authority: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct InitSon<'info> {
    #[account(
        init,
        payer = payer,
        space = 8 + 32 + 8,
        seeds = [b"son", father.key().as_ref()],
        bump
    )]
    pub son: Account<'info, state::Son>,
    pub father: Signer<'info>,
    #[account(mut)]
    pub payer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

// --- 1. Claim Check ---
#[derive(Accounts)]
pub struct ClaimCheckVulnerable<'info> {
    #[account(mut)]
    pub treasury: Account<'info, state::BankTreasury>,
    /// CHECK: Intentionally unchecked - vulnerable example
    pub father: AccountInfo<'info>,
    #[account(mut)]
    pub son: Account<'info, state::Son>,
}

#[derive(Accounts)]
pub struct ClaimCheckSecure<'info> {
    #[account(mut)]
    pub treasury: Account<'info, state::BankTreasury>,
    pub father: Signer<'info>,
    #[account(
        mut,
        seeds = [b"son", father.key().as_ref()],
        bump,
        constraint = son.father == father.key() @ state::CustomError::NotFathersSon
    )]
    pub son: Account<'info, state::Son>,
}

// --- 2. Transfer Treasury ---
#[derive(Accounts)]
pub struct TransferTreasuryVulnerable<'info> {
    #[account(mut)]
    pub treasury: Account<'info, state::BankTreasury>,
    pub new_owner: SystemAccount<'info>,
}

#[derive(Accounts)]
pub struct TransferTreasurySecure<'info> {
    #[account(mut)]
    pub treasury: Account<'info, state::BankTreasury>,
    pub authority: Signer<'info>,
    pub new_owner: SystemAccount<'info>,
}

// --- 3. Access Son ---
#[derive(Accounts)]
pub struct AccessSonVulnerable<'info> {
    #[account(mut)]
    pub son: Account<'info, state::Son>,
}

#[derive(Accounts)]
pub struct AccessSonSecure<'info> {
    #[account(
        mut,
        seeds = [b"son", authority.key().as_ref()],
        bump,
        constraint = son.father == authority.key() @ state::CustomError::NotFathersSon
    )]
    pub son: Account<'info, state::Son>,
    pub authority: Signer<'info>,
}

// --- 4. Allowance ---
#[derive(Accounts)]
pub struct AllowanceVulnerable<'info> {
    #[account(mut)]
    pub son: Account<'info, state::Son>,
}

#[derive(Accounts)]
pub struct AllowanceSecure<'info> {
    #[account(
        mut,
        seeds = [b"son", authority.key().as_ref()],
        bump,
        constraint = son.father == authority.key() @ state::CustomError::NotFathersSon
    )]
    pub son: Account<'info, state::Son>,
    pub authority: Signer<'info>,
}

// --- 5. Unsafe CPI ---
#[derive(Accounts)]
pub struct UnsafeCpiVulnerable<'info> {
    /// CHECK: User-supplied program - vulnerable example
    pub target_program: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

#[derive(Accounts)]
pub struct UnsafeCpiSecure<'info> {
    /// CHECK: Validated in handler
    pub target_program: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

// --- 6. Twin Account Fraud ---
#[derive(Accounts)]
pub struct TransferAllowanceVulnerable<'info> {
    #[account(mut)]
    pub from_son: Account<'info, state::Son>,
    #[account(mut)]
    pub to_son: Account<'info, state::Son>,
}

#[derive(Accounts)]
pub struct TransferAllowanceSecure<'info> {
    #[account(
        mut,
        constraint = from_son.key() != to_son.key() @ state::CustomError::DuplicateAccounts
    )]
    pub from_son: Account<'info, state::Son>,
    #[account(mut)]
    pub to_son: Account<'info, state::Son>,
    pub authority: Signer<'info>,
}
