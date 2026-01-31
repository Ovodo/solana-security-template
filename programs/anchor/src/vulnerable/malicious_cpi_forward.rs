use anchor_lang::prelude::*;
use anchor_lang::solana_program::{instruction::Instruction, program::invoke};

pub fn call(ctx: Context<crate::UnsafeCpiVulnerable>) -> Result<()> {
    // ❌ VULNERABLE: Uses a user-supplied program id without validation
    let program_id = ctx.accounts.target_program.key();

    let ix = Instruction {
        program_id: program_id.clone(),
        accounts: vec![],
        data: vec![],
    };

    invoke(&ix, &[]).map_err(|e| anchor_lang::error::Error::from(e))?;
    msg!("(vulnerable) called user-supplied program: {}", program_id);
    Ok(())
}
