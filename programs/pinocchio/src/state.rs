/// Central Config account data structure used by all security pattern examples.
/// This allows clear demonstration of different attack patterns using the same data layout.
///
/// Layout:
/// - bytes 0..32: owner pubkey (32 bytes)
/// - bytes 32..40: amount u64 (8 bytes)
/// Total: 40 bytes
pub struct Config<'a> {
    pub owner: &'a [u8; 32],
    pub amount: u64,
}

impl<'a> Config<'a> {
    pub const LEN: usize = 40;

    /// Read Config from account data
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < Self::LEN {
            return Err("Account data too small");
        }

        let owner = data[0..32].try_into().map_err(|_| "Invalid owner bytes")?;
        let amount_bytes: [u8; 8] = data[32..40]
            .try_into()
            .map_err(|_| "Invalid amount bytes")?;
        let amount = u64::from_le_bytes(amount_bytes);

        Ok(Self { owner, amount })
    }

    /// Write owner to account data
    pub fn write_owner(data: &mut [u8], owner: &[u8; 32]) -> Result<(), &'static str> {
        if data.len() < 32 {
            return Err("Insufficient space for owner");
        }
        data[0..32].copy_from_slice(owner);
        Ok(())
    }

    /// Write amount to account data
    pub fn write_amount(data: &mut [u8], amount: u64) -> Result<(), &'static str> {
        if data.len() < Self::LEN {
            return Err("Insufficient space for amount");
        }
        data[32..40].copy_from_slice(&amount.to_le_bytes());
        Ok(())
    }

    /// Read amount from account data
    pub fn read_amount(data: &[u8]) -> Result<u64, &'static str> {
        if data.len() < Self::LEN {
            return Err("Account data too small");
        }
        let amount_bytes: [u8; 8] = data[32..40]
            .try_into()
            .map_err(|_| "Invalid amount bytes")?;
        Ok(u64::from_le_bytes(amount_bytes))
    }
}

/// PdaAccount for PDA demonstration
/// Layout:
/// - bytes 0..4: counter u32 (4 bytes)
/// - bytes 4..5: bump u8 (1 byte)
/// Total: 5 bytes
pub struct PdaAccount {
    pub counter: u32,
    pub bump: u8,
}

impl PdaAccount {
    pub const LEN: usize = 5;
    pub const SEED_PREFIX: &'static [u8] = b"pda";

    /// Read PdaAccount from account data
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < Self::LEN {
            return Err("Account data too small");
        }

        let counter_bytes: [u8; 4] = data[0..4]
            .try_into()
            .map_err(|_| "Invalid counter bytes")?;
        let counter = u32::from_le_bytes(counter_bytes);
        let bump = data[4];

        Ok(Self { counter, bump })
    }

    /// Write counter to account data
    pub fn write_counter(data: &mut [u8], counter: u32) -> Result<(), &'static str> {
        if data.len() < 4 {
            return Err("Insufficient space for counter");
        }
        data[0..4].copy_from_slice(&counter.to_le_bytes());
        Ok(())
    }

    /// Initialize PdaAccount data
    pub fn initialize(data: &mut [u8], bump: u8) -> Result<(), &'static str> {
        if data.len() < Self::LEN {
            return Err("Insufficient space for PdaAccount");
        }
        data[0..4].copy_from_slice(&0u32.to_le_bytes());
        data[4] = bump;
        Ok(())
    }
}
