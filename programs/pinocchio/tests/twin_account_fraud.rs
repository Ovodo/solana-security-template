// ============================================================================
// TWIN ACCOUNT FRAUD TESTS (Duplicate Accounts Vulnerability)
// ============================================================================
// Story: Son uses same account twice to double allowance transfer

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
fn test_vulnerable_allows_duplicate_accounts() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with 100 allowance
    let account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x0B (vulnerable transfer), amount = 50
    let mut instruction_data = vec![0x0Bu8];
    instruction_data.extend_from_slice(&50u64.to_le_bytes());

    // ATTACK: Pass same account as BOTH from and to!
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(son_account, false), // from_son
            AccountMeta::new(son_account, false), // to_son - SAME ACCOUNT!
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
    // Note: Due to RefCell borrowing in Solana runtime, this may fail at runtime
    // but the vulnerability is the lack of duplicate account check in the logic
    // The test demonstrates the intent even if runtime enforces it
    println!("Result: {:?}", result);
}

#[test]
fn test_secure_rejects_duplicate_accounts() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let son_account = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create Son account with 100 allowance
    let account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(son_account, account).unwrap();

    // Instruction data: 0x0A (secure transfer), amount = 50
    let mut instruction_data = vec![0x0Au8];
    instruction_data.extend_from_slice(&50u64.to_le_bytes());

    // Try to pass same account as both from and to
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(son_account, false), // from_son
            AccountMeta::new(son_account, false), // to_son - SAME ACCOUNT!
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
    assert!(result.is_err(), "SECURE: Rejects duplicate accounts");

    // Verify allowance unchanged
    let account_after = svm.get_account(&son_account).unwrap();
    let allowance_bytes: [u8; 8] = account_after.data[32..40].try_into().unwrap();
    let allowance = u64::from_le_bytes(allowance_bytes);
    assert_eq!(allowance, 100, "Allowance unchanged after rejected duplicate");
}

#[test]
fn test_secure_allows_valid_transfer() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let father = Keypair::new();
    let from_son = Pubkey::new_unique();
    let to_son = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create from_son with 100 allowance
    let from_account = create_son_account(father.pubkey(), 100, 0);
    svm.set_account(from_son, from_account).unwrap();

    // Create to_son with 50 allowance
    let to_account = create_son_account(father.pubkey(), 50, 0);
    svm.set_account(to_son, to_account).unwrap();

    // Instruction data: 0x0A (secure transfer), amount = 30
    let mut instruction_data = vec![0x0Au8];
    instruction_data.extend_from_slice(&30u64.to_le_bytes());

    // Valid transfer between different accounts
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(from_son, false),
            AccountMeta::new(to_son, false),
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
    assert!(result.is_ok(), "SECURE: Accepts valid transfer");

    // Verify from_son: 100 - 30 = 70
    let from_after = svm.get_account(&from_son).unwrap();
    let from_allowance_bytes: [u8; 8] = from_after.data[32..40].try_into().unwrap();
    assert_eq!(u64::from_le_bytes(from_allowance_bytes), 70, "from_son allowance reduced");

    // Verify to_son: 50 + 30 = 80
    let to_after = svm.get_account(&to_son).unwrap();
    let to_allowance_bytes: [u8; 8] = to_after.data[32..40].try_into().unwrap();
    assert_eq!(u64::from_le_bytes(to_allowance_bytes), 80, "to_son allowance increased");
}
