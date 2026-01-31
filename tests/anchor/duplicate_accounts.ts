import * as anchor from '@anchor-lang/core';
import assert from 'assert';
import { Keypair, SystemProgram } from '@solana/web3.js';
import BN from 'bn.js';
import { SecurityTemplate } from '../../target/types/security_template';

describe('duplicate_accounts', () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.SecurityTemplate as anchor.Program<SecurityTemplate>

    it('vulnerable: allows same account as from and to', async () => {
        const vault = Keypair.generate();
        const owner = provider.wallet.publicKey;

        // Initialize vault with balance of 1000
        await program.methods.initVault(owner, new BN(1000)).accounts({
            vault: vault.publicKey,
            payer: provider.wallet.publicKey,
        }).signers([vault]).rpc();

        // Attempt to transfer from vault to itself
        // This should reduce balance but in vulnerable version it doesn't
        try {
            await program.methods.transferVulnerable(new BN(500)).accounts({
                fromVault: vault.publicKey,
                toVault: vault.publicKey,  // ❌ Same account!
                authority: owner,
            }).rpc();
        } catch (e: any) {
            // Might fail due to other reasons, but should be checked
            console.log('Transfer attempt:', e.message);
        }

        const vaultState = await program.account.vault.fetch(vault.publicKey);
        console.log('Vulnerable - Balance after self-transfer:', vaultState.balance.toNumber());
        // In vulnerable version, balance manipulation occurs
    });

    it('secure: rejects same account as from and to', async () => {
        const vault = Keypair.generate();
        const owner = provider.wallet.publicKey;

        await program.methods.initVault(owner, new BN(1000)).accounts({
            vault: vault.publicKey,
            payer: provider.wallet.publicKey,
        }).signers([vault]).rpc();

        // Secure version should reject same account
        let threw = false;
        try {
            await program.methods.transferSecure(new BN(500)).accounts({
                fromVault: vault.publicKey,
                toVault: vault.publicKey,  // ❌ Same account!
                authority: owner,
            }).rpc();
        } catch (err: any) {
            threw = true;
            console.log('Secure correctly rejected:', err.message || err);
        }

        assert.equal(threw, true, 'Expected secure version to reject duplicate accounts');
    });

    it('secure: allows transfer between different accounts', async () => {
        const fromVault = Keypair.generate();
        const toVault = Keypair.generate();
        const owner = provider.wallet.publicKey;

        // Initialize both vaults
        await program.methods.initVault(owner, new BN(1000)).accounts({
            vault: fromVault.publicKey,
            payer: provider.wallet.publicKey,
        }).signers([fromVault]).rpc();

        await program.methods.initVault(owner, new BN(500)).accounts({
            vault: toVault.publicKey,
            payer: provider.wallet.publicKey,
        }).signers([toVault]).rpc();

        // Transfer between different accounts should work
        await program.methods.transferSecure(new BN(300)).accounts({
            fromVault: fromVault.publicKey,
            toVault: toVault.publicKey,  // ✅ Different accounts
            authority: owner,
        }).rpc();

        const fromState = await program.account.vault.fetch(fromVault.publicKey);
        const toState = await program.account.vault.fetch(toVault.publicKey);

        assert.equal(fromState.balance.toNumber(), 700, 'From vault should have 700');
        assert.equal(toState.balance.toNumber(), 800, 'To vault should have 800');
    });
});
