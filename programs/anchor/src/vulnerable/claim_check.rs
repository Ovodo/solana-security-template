use anchor_lang::prelude::*;

/// # 📖 STORY: The Bank's Careless Teller
/// 
/// A man walks into the bank and says: "My father sent me to claim a check."
/// The careless teller doesn't verify:
/// - ❌ Did the father actually sign an authorization?
/// - ❌ Is this person really the father's son?
/// - ❌ Is the "son" account legitimate?
/// 
/// Result: Anyone can claim anyone's money!

pub fn claim_check(ctx: Context<crate::ClaimCheckVulnerable>, amount: u64) -> Result<()> {
    let treasury = &mut ctx.accounts.treasury;
    let son = &mut ctx.accounts.son;

    // ❌ VULNERABILITY 1: Missing Signer Check
    // We accept `father` as AccountInfo, not Signer
    // Anyone can pass any pubkey as "father" without proving ownership
    
    // ❌ VULNERABILITY 2: Missing Owner Check  
    // We don't verify that son.father == father.key()
    // An attacker can use someone else's son account
    
    // ❌ VULNERABILITY 3: No PDA Validation
    // We don't verify the son account is a valid PDA derived from father
    // A fake "son" account could be passed in
    
    // The bank blindly processes the claim
    treasury.balance = treasury.balance.wrapping_sub(amount);
    son.allowance = son.allowance.wrapping_add(amount);
    
    msg!("🏦 Bank processed claim of {} (NO VERIFICATION!)", amount);
    msg!("⚠️  Treasury balance: {}", treasury.balance);
    msg!("⚠️  Son allowance: {}", son.allowance);
    
    Ok(())
}

// ========================================================================================
// VULNERABLE STRUCT USED: ClaimCheckVulnerable
// ========================================================================================
// #[derive(Accounts)]
// pub struct ClaimCheckVulnerable<'info> {
//     #[account(mut)]
//     pub treasury: Account<'info, state::BankTreasury>,
//     
//     /// CHECK: ❌ VULNERABLE - Not a Signer! Anyone can pass any pubkey
//     pub father: AccountInfo<'info>,
//     
//     #[account(mut)]
//     pub son: Account<'info, state::Son>,
//     // ❌ No seeds/bump constraint - accepts ANY Son account
//     // ❌ No constraint checking son.father == father.key()
// }
//
// ATTACK SCENARIOS:
//
// 1. Missing Signer Attack:
//    - Attacker calls claim_check with victim's father pubkey
//    - Father never signed the transaction
//    - Bank processes claim anyway → Funds stolen!
//
// 2. Wrong Son Attack:
//    - Attacker creates their own Son account
//    - Passes legitimate father (who signed for different purpose)
//    - Claims funds to attacker's Son → Funds stolen!
//
// 3. Fake PDA Attack:
//    - Attacker creates fake Son account with arbitrary data
//    - Sets son.father to any pubkey they want
//    - No PDA validation means bank accepts it → Funds stolen!
// ========================================================================================
