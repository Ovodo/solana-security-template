// ============================================================================
// SECURE EXAMPLES - FATHER-SON-BANK STORY
// ============================================================================
// These demonstrate proper security checks to protect against attacks.
// Each module tells part of the Father-Son-Bank story with proper defenses.

// Story-based secure implementations
pub mod unsigned_allowance_claim;    // Secure: Father's signature verified
pub mod treasury_takeover;           // Secure: Treasury ownership verified
pub mod fake_account_injection;      // Secure: PDA derivation verified
pub mod allowance_overflow;          // Secure: Checked arithmetic used
pub mod malicious_cpi_forward;       // Secure: CPI targets whitelisted
pub mod twin_account_fraud;          // Secure: Duplicate accounts rejected

// Re-exports for convenience
pub use unsigned_allowance_claim::claim_allowance as secure_claim_allowance;
pub use treasury_takeover::transfer_from_treasury as secure_transfer_treasury;
pub use fake_account_injection::{access_son_account as secure_access_son, init_son};
pub use allowance_overflow::{add_allowance as secure_add_allowance, multiply_allowance as secure_multiply};
pub use malicious_cpi_forward::{forward_cpi as secure_forward_cpi, forward_transfer as secure_forward_transfer};
pub use twin_account_fraud::{transfer_allowance as secure_transfer_allowance, batch_withdrawal as secure_batch};
