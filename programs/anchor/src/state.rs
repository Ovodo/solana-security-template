use anchor_lang::prelude::*;

#[account]
pub struct Vault {
    pub owner: Pubkey,
    pub balance: u64,
}

impl Vault {
    pub fn new(owner: Pubkey, balance: u64) -> Self {
        Self { owner, balance }
    }
}

#[account]
pub struct Config {
    pub owner: Pubkey,
}

#[error_code]
pub enum CustomError {
    #[msg("Insufficient funds")] 
    InsufficientFunds,

    #[msg("Unauthorized")] 
    Unauthorized,

    #[msg("Duplicate account detected")]
    DuplicateAccount,

    #[msg("Arithmetic overflow")]
    ArithmeticOverflow,
}
