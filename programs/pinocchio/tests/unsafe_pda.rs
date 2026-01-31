use litesvm::LiteSVM;
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};

const PROGRAM_ID: Pubkey = solana_pubkey::pubkey!("EDxfZr47UQSU8VHEwWcZNHX71XUcDKxJbVEXfLZe8Q5m");
const PDA_ACCOUNT_SIZE: usize = 5;

fn create_pda_account(counter: u32, bump: u8) -> Account {
    let mut data = vec![0u8; PDA_ACCOUNT_SIZE];
    // Write counter (bytes 0..4)
    data[0..4].copy_from_slice(&counter.to_le_bytes());
    // Write bump (byte 4)
    data[4] = bump;

    Account {
        lamports: 1_000_000,
        data,
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

#[test]
fn test_unsafe_pda_vulnerability() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let user = Keypair::new();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Derive the correct PDA for the user
    let (correct_pda, bump) = Pubkey::find_program_address(
        &[b"pda", user.pubkey().as_ref()],
        &PROGRAM_ID,
    );

    // Create the correct PDA account
    let correct_account = create_pda_account(0, bump);
    svm.set_account(correct_pda, correct_account).unwrap();

    // Attacker creates their own fake account (not a PDA)
    let fake_account_key = Pubkey::new_unique();
    let fake_account = create_pda_account(0, 255); // Wrong bump
    svm.set_account(fake_account_key, fake_account).unwrap();

    // Instruction data: discriminator 5 (vulnerable unsafe_pda)
    let instruction_data = vec![5u8];

    // VULNERABILITY: Attacker passes their fake account instead of the correct PDA
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(fake_account_key, false), // Fake account!
            AccountMeta::new_readonly(user.pubkey(), false),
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
    assert!(result.is_ok(), "Vulnerable version accepts fake account");

    // Verify the vulnerability - fake account was modified instead of correct PDA
    let fake_account_after = svm.get_account(&fake_account_key).unwrap();
    let counter_bytes: [u8; 4] = fake_account_after.data[0..4].try_into().unwrap();
    let counter = u32::from_le_bytes(counter_bytes);
    assert_eq!(counter, 1); // Attacker's fake account was incremented!

    // Correct PDA remains unchanged
    let correct_pda_after = svm.get_account(&correct_pda).unwrap();
    let correct_counter_bytes: [u8; 4] = correct_pda_after.data[0..4].try_into().unwrap();
    let correct_counter = u32::from_le_bytes(correct_counter_bytes);
    assert_eq!(correct_counter, 0); // Still at 0
}

#[test]
fn test_secure_pda_verification() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let user = Keypair::new();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Derive the correct PDA for the user
    let (correct_pda, bump) = Pubkey::find_program_address(
        &[b"pda", user.pubkey().as_ref()],
        &PROGRAM_ID,
    );

    // Create the correct PDA account
    let correct_account = create_pda_account(0, bump);
    svm.set_account(correct_pda, correct_account).unwrap();

    // Attacker creates their own fake account
    let fake_account_key = Pubkey::new_unique();
    let fake_account = create_pda_account(0, 255);
    svm.set_account(fake_account_key, fake_account).unwrap();

    // Instruction data: discriminator 4 (secure unsafe_pda)
    let instruction_data = vec![4u8];

    // Try to use fake account with secure version
    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(fake_account_key, false), // Fake account!
            AccountMeta::new_readonly(user.pubkey(), false),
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
    assert!(result.is_err(), "Secure version rejects fake account");

    // Verify fake account was NOT modified
    let fake_account_after = svm.get_account(&fake_account_key).unwrap();
    let counter_bytes: [u8; 4] = fake_account_after.data[0..4].try_into().unwrap();
    let counter = u32::from_le_bytes(counter_bytes);
    assert_eq!(counter, 0); // Still at 0
}
