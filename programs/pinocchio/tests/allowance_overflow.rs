// ============================================================================
// ALLOWANCE OVERFLOW TESTS (Integer Overflow Vulnerability)
// ============================================================================
// Story: Son's allowance overflows when adding large amounts

use litesvm::LiteSVM;
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};

const PROGRAM_ID: Pubkey = solana_pubkey::pubkey!("EDxfZr47UQSU8VHEwWcZNHX71XUcDKxJbVEXfLZe8Q5m");
const SON_SIZE: usize = 41; // father (32) + allowance (8) + bump (1)

fn create_son_account(father: Pubkey, allowance: u64, bump: u8) -> Account {
    let mut data = vec![0u8; SON_SIZE];
    data[0..32].copy_from_slice(father.as_ref());
    data[32..40].copy_from_slice(&allowance.to_le_bytes());
    data[40] = bump;

    Account {
        lamports: 1_000_000,
        data,
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

#[test]
fn test_vulnerable_overflow_wraps_around() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&father.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with MAX - 10 allowance
    let initial_allowance = u64::MAX - 10;
    let account = create_son_account(father.pubkey(), initial_allowance, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x07 (vulnerable add), amount = 20 (will overflow!)
    let mut instruction_data = vec![0x07u8];
    instruction_data.extend_from_slice(&20u64.to_le_bytes());

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), true),
            AccountMeta::new(son_account, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer, &father],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "VULNERABLE: Accepts overflow addition");

    // Verify overflow wrapped around to small value
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    
    // After overflow: (MAX - 10) + 20 wraps to 9
    assert_eq!(allowance, 9, "Allowance wrapped around due to overflow");
}

#[test]
fn test_secure_rejects_overflow() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&father.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with MAX - 10 allowance
    let initial_allowance = u64::MAX - 10;
    let account = create_son_account(father.pubkey(), initial_allowance, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x06 (secure add), amount = 20 (would overflow!)
    let mut instruction_data = vec![0x06u8];
    instruction_data.extend_from_slice(&20u64.to_le_bytes());

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), true),
            AccountMeta::new(son_account, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer, &father],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_err(), "SECURE: Rejects overflow addition");

    // Verify allowance unchanged
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    assert_eq!(allowance, initial_allowance, "Allowance unchanged after rejected overflow");
}

#[test]
fn test_secure_allows_valid_addition() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&father.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with normal allowance
    let account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x06 (secure add), amount = 50
    let mut instruction_data = vec![0x06u8];
    instruction_data.extend_from_slice(&50u64.to_le_bytes());

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), true),
            AccountMeta::new(son_account, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer, &father],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "SECURE: Accepts valid addition");

    // Verify allowance updated
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    assert_eq!(allowance, 150, "Allowance updated correctly");
}
