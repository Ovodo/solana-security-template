use anchor_lang::prelude::*;

#[account]
pub struct Son {
    pub father: Pubkey,
    pub allowance: u64,
}

#[account]
pub struct BankTreasury {
    pub owner: Pubkey,
    pub balance: u64,
}

#[error_code]
pub enum CustomError {
    #[msg("Insufficient funds")]
    InsufficientFunds,

    #[msg("Unauthorized")]
    Unauthorized,

    #[msg("Arithmetic overflow")]
    ArithmeticOverflow,

    #[msg("This is not the Father's Son")]
    NotFathersSon,

    #[msg("Duplicate accounts not allowed")]
    DuplicateAccounts,
}
