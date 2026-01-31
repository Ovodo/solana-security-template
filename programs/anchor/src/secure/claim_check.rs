use anchor_lang::prelude::*;

/// # 📖 STORY: The Bank's Diligent Teller
/// 
/// A man walks into the bank and says: "My father sent me to claim a check."
/// The diligent teller carefully verifies:
/// - ✅ Did the father actually sign an authorization? (Signer Check)
/// - ✅ Is this person really the father's son? (Owner Check)
/// - ✅ Is the "son" account legitimately derived? (PDA Validation)
/// 
/// Result: Only authorized claims are processed!

pub fn claim_check(ctx: Context<crate::ClaimCheckSecure>, amount: u64) -> Result<()> {
    let treasury = &mut ctx.accounts.treasury;
    let son = &mut ctx.accounts.son;

    // ✅ SECURITY 1: Signer Check
    // father is declared as Signer<'info> in the accounts struct
    // Anchor automatically verifies the transaction was signed by father
    // If not signed → Transaction fails before reaching this code!
    
    // ✅ SECURITY 2: Owner Check  
    // The constraint `son.father == father.key()` ensures
    // the son account actually belongs to this father
    // A different family's son cannot be used!
    
    // ✅ SECURITY 3: PDA Validation
    // seeds = [b"son", father.key().as_ref()] + bump
    // Anchor verifies the son account is the exact PDA derived from father
    // A fake son account at a different address is rejected!
    
    // Safely process the claim with checked arithmetic
    treasury.balance = treasury.balance
        .checked_sub(amount)
        .ok_or(crate::state::CustomError::InsufficientFunds)?;
        
    son.allowance = son.allowance
        .checked_add(amount)
        .ok_or(crate::state::CustomError::ArithmeticOverflow)?;
    
    msg!("🏦 Bank securely processed claim of {}", amount);
    msg!("✅ Father {} authorized", ctx.accounts.father.key());
    msg!("✅ Son verified as Father's child");
    msg!("✅ Treasury balance: {}", treasury.balance);
    msg!("✅ Son allowance: {}", son.allowance);
    
    Ok(())
}

// ========================================================================================
// SECURE STRUCT USED: ClaimCheckSecure
// ========================================================================================
// #[derive(Accounts)]
// pub struct ClaimCheckSecure<'info> {
//     #[account(mut)]
//     pub treasury: Account<'info, state::BankTreasury>,
//     
//     pub father: Signer<'info>,  // ✅ MUST sign the transaction!
//     
//     #[account(
//         mut,
//         seeds = [b"son", father.key().as_ref()],  // ✅ PDA derived from father
//         bump = son.bump,
//         constraint = son.father == father.key() @ CustomError::NotFathersSon  // ✅ Owner check
//     )]
//     pub son: Account<'info, state::Son>,
// }
//
// SECURITY LAYERS:
//
// Layer 1 - Signer Verification:
//    → Attacker cannot call without father's private key
//    → Transaction rejected at Solana runtime level
//
// Layer 2 - Ownership Verification:
//    → son.father must equal father.key()
//    → Even if attacker somehow gets father to sign, can't use wrong son
//
// Layer 3 - PDA Derivation:
//    → Son address must be: PDA([b"son", father_pubkey], program_id)
//    → Fake accounts at different addresses are rejected
//    → Bump ensures canonical PDA address
//
// ATTACK PREVENTION:
//
// ❌ Missing Signer Attack → BLOCKED: Signer<'info> enforces signature
// ❌ Wrong Son Attack → BLOCKED: constraint checks son.father
// ❌ Fake PDA Attack → BLOCKED: seeds + bump verify derivation
// ========================================================================================
