use litesvm::LiteSVM;
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    transaction::Transaction,
};

const PROGRAM_ID: Pubkey = solana_pubkey::pubkey!("EDxfZr47UQSU8VHEwWcZNHX71XUcDKxJbVEXfLZe8Q5m");
const CONFIG_SIZE: usize = 40;

fn create_config_account(owner: Pubkey, amount: u64) -> Account {
    let mut data = vec![0u8; CONFIG_SIZE];
    // Write owner (bytes 0..32)
    data[0..32].copy_from_slice(owner.as_ref());
    // Write amount (bytes 32..40)
    data[32..40].copy_from_slice(&amount.to_le_bytes());

    Account {
        lamports: 1_000_000,
        data,
        owner: PROGRAM_ID,
        executable: false,
        rent_epoch: 0,
    }
}

#[test]
fn test_missing_signer_vulnerability() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let authority = Keypair::new();
    let config = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create config account
    let config_account = create_config_account(authority.pubkey(), 100);
    svm.set_account(config, config_account).unwrap();

    // Instruction data: discriminator 1 (vulnerable), amount = 999
    let mut instruction_data = vec![1u8];
    instruction_data.extend_from_slice(&999u64.to_le_bytes());

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(authority.pubkey(), false),  // authority NOT a signer!
            AccountMeta::new(config, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer],  // authority does NOT sign - ATTACK!
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_ok(), "Vulnerable version accepts transaction without signer");

    // Verify the vulnerability - amount was updated without authorization
    let config_account = svm.get_account(&config).unwrap();
    let amount_bytes: [u8; 8] = config_account.data[32..40].try_into().unwrap();
    assert_eq!(u64::from_le_bytes(amount_bytes), 999);
}

#[test]
fn test_secure_signer_check() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let authority = Keypair::new();
    let config = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create config account
    let config_account = create_config_account(authority.pubkey(), 100);
    svm.set_account(config, config_account).unwrap();

    // Instruction data: discriminator 0 (secure), amount = 999
    let mut instruction_data = vec![0u8];
    instruction_data.extend_from_slice(&999u64.to_le_bytes());

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(authority.pubkey(), false),  // authority NOT a signer!
            AccountMeta::new(config, false),
        ],
        data: instruction_data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[instruction],
        Some(&payer.pubkey()),
        &[&payer],  // authority does NOT sign
        svm.latest_blockhash(),
    );

    let result = svm.send_transaction(tx);
    assert!(result.is_err(), "Secure version rejects transaction without signer");

    // Verify amount was NOT updated
    let config_account = svm.get_account(&config).unwrap();
    let amount_bytes: [u8; 8] = config_account.data[32..40].try_into().unwrap();
    assert_eq!(u64::from_le_bytes(amount_bytes), 100);  // Original value unchanged
}
