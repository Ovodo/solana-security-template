// Vulnerable examples for `pino` program
// These intentionally omit important checks to demonstrate insecure patterns.

// Vulnerable examples grouped per pattern.  Each module contains a tiny,
// intentionally insecure implementation that demonstrates the flaw.

pub mod missing_owner_check;
pub use missing_owner_check::*;
pub mod missing_signer;
pub mod unsafe_pda;
