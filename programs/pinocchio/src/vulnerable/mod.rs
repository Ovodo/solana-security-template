// ============================================================================
// VULNERABLE EXAMPLES - FATHER-SON-BANK STORY
// ============================================================================
// These intentionally omit important checks to demonstrate insecure patterns.
// Each module tells part of the Father-Son-Bank story from an attacker's perspective.

// Story-based vulnerability demonstrations
pub mod unsigned_allowance_claim;    // Missing Signer: Anyone claims Son's allowance
pub mod treasury_takeover;           // Missing Owner: Attacker drains fake treasury
pub mod fake_account_injection;      // Unsafe PDA: Fake Son accounts accepted
pub mod allowance_overflow;          // Integer Overflow: Corrupt allowance via math
pub mod malicious_cpi_forward;       // Unsafe CPI: Bank forwards to malicious programs
pub mod twin_account_fraud;          // Duplicate Accounts: Same account double-spent

// Re-exports for convenience
pub use unsigned_allowance_claim::claim_allowance as vuln_claim_allowance;
pub use treasury_takeover::transfer_from_treasury as vuln_transfer_treasury;
pub use fake_account_injection::{access_son_account as vuln_access_son, init_fake_son};
pub use allowance_overflow::{add_allowance as vuln_add_allowance, multiply_allowance as vuln_multiply};
pub use malicious_cpi_forward::{forward_cpi as vuln_forward_cpi, forward_transfer as vuln_forward_transfer};
pub use twin_account_fraud::{transfer_allowance as vuln_transfer_allowance, batch_withdrawal as vuln_batch};
