import * as anchor from '@anchor-lang/core';
import assert from 'assert';
import { Keypair, SystemProgram, PublicKey } from '@solana/web3.js';
import BN from 'bn.js';
import { SecurityTemplate } from '../../target/types/security_template';

describe('missing_signer', () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.SecurityTemplate as anchor.Program<SecurityTemplate>

    it('vulnerable withdraw allows non-signer authority', async () => {
        const vault = Keypair.generate();
        const owner = provider.wallet.publicKey;
        const attacker = Keypair.generate();

        const vaultInfo = await provider.connection.getAccountInfo(vault.publicKey);
        if (!vaultInfo) {
            await program.methods.initVault(owner, new BN(1000)).accounts({
                vault: vault.publicKey,
                payer: provider.wallet.publicKey,
            }).signers([vault]).rpc();
        }

        // Attacker calls vulnerable withdraw without being the owner or signer
        // This only changes the stored balance number; it does NOT transfer funds.
        try {
            await program.methods.withdrawVulnerable(new BN(500)).accounts({
                vault: vault.publicKey,
                authority: attacker.publicKey,
            }).rpc();
        } catch (e: any) {
            throw e;
        }

        const vaultState = await program.account.vault.fetch(vault.publicKey);
        assert.equal(vaultState.balance.toNumber(), 500);
    });

    it('secure withdraw requires authority signature', async () => {
        const vault = Keypair.generate();
        const owner = provider.wallet.publicKey;
        const attacker = Keypair.generate();

        const vaultInfo2 = await provider.connection.getAccountInfo(vault.publicKey);
        if (!vaultInfo2) {
            await program.methods.initVault(owner, new BN(1000)).accounts({
                vault: vault.publicKey,
                payer: provider.wallet.publicKey,
            }).signers([vault]).rpc();
        }

        // Attacker tries secure withdraw without signer -> should fail
        let threw = false;
        try {
            await program.methods.withdrawSecure(new BN(100)).accounts({
                vault: vault.publicKey,
                authority: attacker.publicKey,
            }).rpc();

        } catch (err) {
            console.log(err)
            threw = true;
        }
        assert.equal(threw, true, 'expected withdrawSecure to require signature and fail for attacker');

        // Owner (provider wallet) calls secure withdraw successfully
        // This only changes the stored balance number; it does NOT transfer funds.
        try {
            await program.methods.withdrawSecure(new BN(200)).accounts({
                vault: vault.publicKey,
                authority: owner,
            }).rpc();
        } catch (e: any) {
            throw e;
        }

        const vaultState = await program.account.vault.fetch(vault.publicKey);
        assert.equal(vaultState.balance.toNumber(), 800);
    });
});
