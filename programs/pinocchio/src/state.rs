// ============================================================================
// FATHER-SON-BANK STORY STATE STRUCTURES
// ============================================================================

/// Son account - PDA derived from Father's pubkey
/// Represents the Father's child who can receive allowance
///
/// Layout:
/// - bytes 0..32: father pubkey (32 bytes)
/// - bytes 32..40: allowance u64 (8 bytes)
/// - bytes 40..41: bump u8 (1 byte)
/// Total: 41 bytes
pub struct Son {
    pub father: [u8; 32],
    pub allowance: u64,
    pub bump: u8,
}

impl Son {
    pub const LEN: usize = 41;
    pub const SEED_PREFIX: &'static [u8] = b"son";

    /// Read Son from account data
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < Self::LEN {
            return Err("Account data too small for Son");
        }

        let father: [u8; 32] = data[0..32].try_into().map_err(|_| "Invalid father bytes")?;
        let allowance_bytes: [u8; 8] = data[32..40].try_into().map_err(|_| "Invalid allowance bytes")?;
        let allowance = u64::from_le_bytes(allowance_bytes);
        let bump = data[40];

        Ok(Self { father, allowance, bump })
    }

    /// Write father pubkey to account data
    pub fn write_father(data: &mut [u8], father: &[u8; 32]) -> Result<(), &'static str> {
        if data.len() < 32 {
            return Err("Insufficient space for father");
        }
        data[0..32].copy_from_slice(father);
        Ok(())
    }

    /// Write allowance to account data
    pub fn write_allowance(data: &mut [u8], allowance: u64) -> Result<(), &'static str> {
        if data.len() < 40 {
            return Err("Insufficient space for allowance");
        }
        data[32..40].copy_from_slice(&allowance.to_le_bytes());
        Ok(())
    }

    /// Read allowance from account data
    pub fn read_allowance(data: &[u8]) -> Result<u64, &'static str> {
        if data.len() < 40 {
            return Err("Account data too small");
        }
        let allowance_bytes: [u8; 8] = data[32..40].try_into().map_err(|_| "Invalid allowance bytes")?;
        Ok(u64::from_le_bytes(allowance_bytes))
    }

    /// Initialize Son account data
    pub fn initialize(data: &mut [u8], father: &[u8; 32], bump: u8) -> Result<(), &'static str> {
        if data.len() < Self::LEN {
            return Err("Insufficient space for Son");
        }
        data[0..32].copy_from_slice(father);
        data[32..40].copy_from_slice(&0u64.to_le_bytes());
        data[40] = bump;
        Ok(())
    }
}

/// BankTreasury account - stores funds with an owner
/// Represents the Bank's vault that holds the Father's funds
///
/// Layout:
/// - bytes 0..32: owner pubkey (32 bytes)
/// - bytes 32..40: balance u64 (8 bytes)
/// Total: 40 bytes
pub struct BankTreasury {
    pub owner: [u8; 32],
    pub balance: u64,
}

impl BankTreasury {
    pub const LEN: usize = 40;

    /// Read BankTreasury from account data
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < Self::LEN {
            return Err("Account data too small for BankTreasury");
        }

        let owner: [u8; 32] = data[0..32].try_into().map_err(|_| "Invalid owner bytes")?;
        let balance_bytes: [u8; 8] = data[32..40].try_into().map_err(|_| "Invalid balance bytes")?;
        let balance = u64::from_le_bytes(balance_bytes);

        Ok(Self { owner, balance })
    }

    /// Write owner to account data
    pub fn write_owner(data: &mut [u8], owner: &[u8; 32]) -> Result<(), &'static str> {
        if data.len() < 32 {
            return Err("Insufficient space for owner");
        }
        data[0..32].copy_from_slice(owner);
        Ok(())
    }

    /// Write balance to account data
    pub fn write_balance(data: &mut [u8], balance: u64) -> Result<(), &'static str> {
        if data.len() < Self::LEN {
            return Err("Insufficient space for balance");
        }
        data[32..40].copy_from_slice(&balance.to_le_bytes());
        Ok(())
    }

    /// Read balance from account data
    pub fn read_balance(data: &[u8]) -> Result<u64, &'static str> {
        if data.len() < Self::LEN {
            return Err("Account data too small");
        }
        let balance_bytes: [u8; 8] = data[32..40].try_into().map_err(|_| "Invalid balance bytes")?;
        Ok(u64::from_le_bytes(balance_bytes))
    }

    /// Initialize BankTreasury account data
    pub fn initialize(data: &mut [u8], owner: &[u8; 32], balance: u64) -> Result<(), &'static str> {
        if data.len() < Self::LEN {
            return Err("Insufficient space for BankTreasury");
        }
        data[0..32].copy_from_slice(owner);
        data[32..40].copy_from_slice(&balance.to_le_bytes());
        Ok(())
    }
}


