// ============================================================================
// UNSIGNED ALLOWANCE CLAIM TESTS (Missing Signer Vulnerability)
// ============================================================================
// Story: Son tries to claim allowance without Father's signature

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
fn test_vulnerable_allows_unsigned_claim() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with initial allowance of 100
    let account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x01 (vulnerable claim), amount = 50
    let mut instruction_data = vec![0x01u8];
    instruction_data.extend_from_slice(&50u64.to_le_bytes());

    // ATTACK: Father is NOT a signer but we still try to claim
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), false), // Father NOT signing!
            AccountMeta::new(son_account, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer], // Only payer signs, NOT father
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "VULNERABLE: Accepts claim without Father's signature");

    // Verify allowance was stolen
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    assert_eq!(allowance, 50, "Allowance was updated without authorization");
}

#[test]
fn test_secure_requires_father_signature() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with initial allowance of 100
    let account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x00 (secure claim), amount = 50
    let mut instruction_data = vec![0x00u8];
    instruction_data.extend_from_slice(&50u64.to_le_bytes());

    // Try to claim without Father's signature
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), false), // Father NOT signing!
            AccountMeta::new(son_account, false),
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
    assert!(result.is_err(), "SECURE: Rejects claim without Father's signature");

    // Verify allowance was NOT changed
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    assert_eq!(allowance, 100, "Allowance unchanged without authorization");
}

#[test]
fn test_secure_allows_signed_claim() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();
    svm.airdrop(&father.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with initial allowance of 100
    let account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x00 (secure claim), amount = 50
    let mut instruction_data = vec![0x00u8];
    instruction_data.extend_from_slice(&50u64.to_le_bytes());

    // Father properly signs
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(father.pubkey(), true), // Father IS signing
            AccountMeta::new(son_account, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer, &father], // Father signs!
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "SECURE: Accepts claim with Father's signature");

    // Verify allowance was updated
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    assert_eq!(allowance, 50, "Allowance updated with authorization");
}
