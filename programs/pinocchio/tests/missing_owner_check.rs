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

fn create_config_account(owner: Pubkey, amount: u64, account_owner: Pubkey) -> Account {
    let mut data = vec![0u8; CONFIG_SIZE];
    // Write owner (bytes 0..32)
    data[0..32].copy_from_slice(owner.as_ref());
    // Write amount (bytes 32..40)
    data[32..40].copy_from_slice(&amount.to_le_bytes());

    Account {
        lamports: 1_000_000,
        data,
        owner: account_owner,
        executable: false,
        rent_epoch: 0,
    }
}

#[test]
fn test_missing_owner_check_vulnerability() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let authority = Keypair::new();
    let legitimate_config = Pubkey::new_unique();
    let attacker_config = Pubkey::new_unique();  // Attacker's own config account
    let new_owner = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create legitimate config account owned by our program
    let legit_account = create_config_account(authority.pubkey(), 100, PROGRAM_ID);
    svm.set_account(legitimate_config, legit_account).unwrap();

    // Create attacker's config account also owned by our program
    // The vulnerability: program doesn't validate WHICH program-owned account it operates on
    let attacker_account = create_config_account(payer.pubkey(), 999, PROGRAM_ID);
    svm.set_account(attacker_config, attacker_account).unwrap();

    // Instruction data: discriminator 3 (vulnerable - no owner check)
    let instruction_data = vec![3u8];

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(authority.pubkey(), false),
            AccountMeta::new(attacker_config, false),  // Attacker passes their own account!
            AccountMeta::new_readonly(new_owner, false),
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
    assert!(result.is_ok(), "Vulnerable version accepts any program-owned account");

    // Verify the vulnerability - attacker can modify any program-owned account
    let attacker_account_after = svm.get_account(&attacker_config).unwrap();
    let owner_bytes = &attacker_account_after.data[0..32];
    assert_eq!(owner_bytes, new_owner.as_ref());
}

#[test]
fn test_secure_owner_check() {
    let mut svm = LiteSVM::new();
    let program_bytecode = include_bytes!("../../../target/sbpf-solana-solana/release/pino.so");
    svm.add_program(PROGRAM_ID, program_bytecode).unwrap();

    let payer = Keypair::new();
    let authority = Keypair::new();
    let config = Pubkey::new_unique();
    let new_owner = Pubkey::new_unique();

    svm.airdrop(&payer.pubkey(), 10_000_000_000).unwrap();

    // Create config account owned by System Program (not our program)
    let system_program_id = Pubkey::new_from_array(
        solana_system_interface::program::ID
            .as_ref()
            .try_into()
            .unwrap(),
    );
    let config_account = create_config_account(authority.pubkey(), 100, system_program_id);
    svm.set_account(config, config_account).unwrap();

    // Instruction data: discriminator 2 (secure owner check)
    let instruction_data = vec![2u8];

    let instruction = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(authority.pubkey(), false),
            AccountMeta::new(config, false),  // Account owned by System Program!
            AccountMeta::new_readonly(new_owner, false),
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
    assert!(result.is_err(), "Secure version rejects non-program-owned account");

    // Verify owner was NOT updated
    let config_account = svm.get_account(&config).unwrap();
    let owner_bytes = &config_account.data[0..32];
    assert_eq!(owner_bytes, authority.pubkey().as_ref());  // Original value unchanged
}
