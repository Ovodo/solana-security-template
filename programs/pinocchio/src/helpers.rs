
// Shared helpers for the `pino` examples
use core::mem::size_of;
use pinocchio::{
    AccountView, Address, ProgramResult, cpi::{Seed, Signer}, error::ProgramError, sysvars::{Sysvar, rent::Rent}
};
use pinocchio_system::instructions::CreateAccount;
use pinocchio_system::ID as PROGRAM_ID;
/// Derive the vault PDA for an owner and return (pda, bump).
pub fn derive_vault(owner: &AccountView) -> (Address, u8) {
    let bump = 0;
    // Use create_program_address with a bump search and then convert to `Address`.
    let seeds= &[b"vault", owner.address().as_ref()];
    // let (pda, bump) = find_pda(&Address::new_from_array(PROGRAM_ID.to_bytes()), seeds);
    let pda = pinocchio_pubkey::derive_address(seeds,core::option::Option::None, Address::as_array(&PROGRAM_ID));
    (Address::new_from_array(pda), bump)
}


/// Ensure the vault PDA exists and is rent-exempt; create it if necessary.
pub fn ensure_vault_exists(owner: &AccountView, vault: &AccountView) -> ProgramResult {
    if !owner.is_signer() {
        return Err(ProgramError::InvalidAccountOwner);
    }

    if vault.lamports() == 0 {
        const ACCOUNT_DISCRIMINATOR_SIZE: usize = 8;
        let (_pda, bump) = derive_vault(owner);
        let signer_seeds = [
            Seed::from(b"vault".as_slice()),
            Seed::from(owner.address().as_ref()),
            Seed::from(core::slice::from_ref(&bump)),
        ];
        let signer = Signer::from(&signer_seeds);

        const VAULT_SIZE: usize = ACCOUNT_DISCRIMINATOR_SIZE + size_of::<u64>();
        let needed_lamports = Rent::get()?.try_minimum_balance(VAULT_SIZE)?;

        CreateAccount {
            from: owner,
            to: vault,
            lamports: needed_lamports,
            space: VAULT_SIZE as u64,
            owner: &Address::new_from_array(PROGRAM_ID.to_bytes()),
        }
        .invoke_signed(&[signer])?;
    } else {
        // Validate owner of the vault
        if !vault.owned_by(&Address::new_from_array(PROGRAM_ID.to_bytes())) {
            return Err(ProgramError::InvalidAccountOwner);
        }
    }

    Ok(())
}



#[cfg(test)]
mod tests {
    // use mollusk_svm::{result::Check, Mollusk};
    // use solana_sdk::{instruction::Instruction, pubkey::Pubkey};
    use litesvm::LiteSVM;
    use solana_instruction::{AccountMeta, Instruction};
    use solana_keypair::{Keypair, Signer};
    use solana_native_token::LAMPORTS_PER_SOL;
    use solana_pubkey::Pubkey;
    use solana_rent::Rent;
    use solana_system_interface::instruction::create_account;
    use solana_transaction::Transaction;

    #[test]
    fn test_hello_world() {
        let mut svm = LiteSVM::new();

        let program_id = Pubkey::new_unique();
        let program_bytes = include_bytes!("../../../target/deploy/pino.so");
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 10 * LAMPORTS_PER_SOL)
            .unwrap();

        let test_user = Keypair::new();
        let rent = Rent::default();
        let create_ix = create_account(
            &payer.pubkey(),
            &test_user.pubkey(),
            solana_rent::Rent::minimum_balance(&rent,0),
            0,
            &solana_system_interface::program::ID,
        );
        let tx = Transaction::new_signed_with_payer(
            &[create_ix],
            Some(&payer.pubkey()),
            &[&payer, &test_user],
            svm.latest_blockhash(),
        );
        assert!(svm.send_transaction(tx).is_ok());

        let (pda,bump) = Pubkey::find_program_address(&[b"vault",test_user.pubkey().as_ref()], &program_id);

        let mut data = Vec::new();
        data.push(0);
        data.extend_from_slice(&u32::to_le_bytes(0));
        data.extend_from_slice(&u8::to_le_bytes(bump));

        dbg!(data.len());

        
    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pda, false),
            AccountMeta::new(test_user.pubkey(), false),
            AccountMeta::new(payer.pubkey(), true),
            AccountMeta::new(solana_system_interface::program::ID, false),
        ],
        data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let res = svm.send_transaction(tx);
    assert!(res.is_ok());

    let mut data = Vec::new();
    data.push(1);

    let ix = Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new(pda, false),
            // AccountMeta::new(payer.pubkey(), true),
        ],
        data,
    };

    let tx = Transaction::new_signed_with_payer(
        &[ix],
        Some(&payer.pubkey()),
        &[&payer],
        svm.latest_blockhash(),
    );

    let res = svm.send_transaction(tx);
    assert!(res.is_ok());

    // read page visits
    let account_info = svm.get_account(&pda).unwrap();
    let page_visits = u32::from_le_bytes(account_info.data[0..4].try_into().unwrap());
    assert_eq!(page_visits, 1);
    }
}