// ============================================================================
// FAKE ACCOUNT INJECTION TESTS (Unsafe PDA Vulnerability)
// ============================================================================
// Story: Attacker creates fake Son not derived from real Father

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
fn test_vulnerable_accepts_fake_pda() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Derive the correct PDA for reference
    let (correct_pda, bump) = Pubkey::find_program_address(
        &[b"son", father.pubkey().as_ref()],
        &PROGRAM_ID,
    );

    // Create correct PDA account
    let correct_account = create_son_account(father.pubkey(), 100, bump);
    svm.set_account(correct_pda, correct_account).unwrap();

    // Attacker creates FAKE account (not at correct PDA address)
    let fake_son = Pubkey::new_unique();
    let fake_account = create_son_account(father.pubkey(), 9999, 255);
    svm.set_account(fake_son, fake_account).unwrap();

    // Instruction data: 0x05 (vulnerable access)
    let instruction_data = vec![0x05u8];

    // ATTACK: Use fake account instead of real PDA
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), false),
            AccountMeta::new(fake_son, false), // Fake account!
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "VULNERABLE: Accepts fake Son account");
}

#[test]
fn test_secure_rejects_fake_pda() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Derive correct PDA
    let (correct_pda, bump) = Pubkey::find_program_address(
        &[b"son", father.pubkey().as_ref()],
        &PROGRAM_ID,
    );

    // Create correct PDA account
    let correct_account = create_son_account(father.pubkey(), 100, bump);
    svm.set_account(correct_pda, correct_account).unwrap();

    // Attacker creates FAKE account
    let fake_son = Pubkey::new_unique();
    let fake_account = create_son_account(father.pubkey(), 9999, 255);
    svm.set_account(fake_son, fake_account).unwrap();

    // Instruction data: 0x04 (secure access)
    let instruction_data = vec![0x04u8];

    // Try to use fake account
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), false),
            AccountMeta::new(fake_son, false), // Fake account!
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_err(), "SECURE: Rejects fake Son account (wrong PDA)");
}

#[test]
fn test_secure_accepts_correct_pda() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Derive correct PDA
    let (correct_pda, bump) = Pubkey::find_program_address(
        &[b"son", father.pubkey().as_ref()],
        &PROGRAM_ID,
    );

    // Create correct PDA account
    let correct_account = create_son_account(father.pubkey(), 100, bump);
    svm.set_account(correct_pda, correct_account).unwrap();

    // Instruction data: 0x04 (secure access)
    let instruction_data = vec![0x04u8];

    // Use correct PDA
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), false),
            AccountMeta::new(correct_pda, false), // Correct PDA!
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "SECURE: Accepts correct PDA Son account");
}
