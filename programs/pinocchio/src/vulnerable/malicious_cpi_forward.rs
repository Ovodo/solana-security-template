// ============================================================================
// MALICIOUS CPI FORWARD (Unsafe CPI Vulnerability)
// ============================================================================
// Story: Bank blindly forwards transactions to any program attacker specifies
// Attacker can make the Bank CPI into malicious programs with elevated privileges

use pinocchio::{AccountView, ProgramResult};
use pinocchio_log::log;

/// VULNERABLE: Forwards CPI to arbitrary program without validation
/// 
/// Attack: Attacker passes a malicious program as the "target".
/// The Bank forwards the call with its own privileges/PDAs,
/// allowing the malicious program to abuse the Bank's authority.
pub fn forward_cpi(
    _target_program: &AccountView, // Should be trusted program, but we don't verify!
    instruction_data: &[u8],
) -> ProgramResult {
    // NO PROGRAM ID VALIDATION - attacker controls target!
    
    log!("VULNERABLE: Forwarding CPI to unverified program!");

    // In real attack, this would invoke the target program:
    // invoke(
    //     &Instruction::new_with_bytes(*target_program.address(), instruction_data, accounts),
    //     &account_infos,
    // );
    
    // For demo, we just log the danger
    log!("CPI would be made with instruction data len: {}", instruction_data.len());

    Ok(())
}

/// VULNERABLE: Forwards funds via CPI without program validation
/// 
/// Attack: Attacker can redirect funds through malicious intermediary
pub fn forward_transfer(
    _from_account: &AccountView,
    _to_account: &AccountView,
    _transfer_program: &AccountView, // Could be malicious!
    amount: u64,
) -> ProgramResult {
    // NO VALIDATION that transfer_program is System Program!
    
    log!("VULNERABLE: Transfer {} via unverified program", amount);

    // In real attack, funds could go anywhere
    Ok(())
}
