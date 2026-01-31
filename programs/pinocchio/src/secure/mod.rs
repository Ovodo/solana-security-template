// Secure examples grouped per vulnerability pattern.  Implementations are
// intentionally small and well-commented so they can be compared to the
// corresponding vulnerable variants.

pub mod missing_owner_check;
pub use missing_owner_check::*;
pub mod missing_signer;
pub mod unsafe_pda;
