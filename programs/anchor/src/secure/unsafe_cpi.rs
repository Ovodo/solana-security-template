use anchor_lang::prelude::*;
use anchor_lang::solana_program::{instruction::Instruction, program::invoke};

const TRUSTED_PROGRAM: Pubkey = Pubkey::new_from_array([2u8; 32]);

pub fn call(ctx: Context<crate::UnsafeCpiSecure>) -> Result<()> {
    // ✅ SECURE: Validate the program ID before invoking
    let program_id = ctx.accounts.target_program.key();
    require!(program_id == TRUSTED_PROGRAM, crate::state::CustomError::Unauthorized);

    let ix = Instruction {
        program_id: program_id.clone(),
        accounts: vec![],
        data: vec![],
    };

    invoke(&ix, &[]).map_err(|e| anchor_lang::error::Error::from(e))?;
    msg!("(secure) called trusted program: {}", program_id);
    Ok(())
}
