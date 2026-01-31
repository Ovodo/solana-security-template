import * as anchor from '@anchor-lang/core';
import assert from 'assert';
import BN from 'bn.js';
import { Keypair, SystemProgram } from '@solana/web3.js';
import { SecurityTemplate } from '../../target/types/security_template';


describe('overflow', () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.SecurityTemplate as anchor.Program<SecurityTemplate>;

    it('vulnerable subtract underflows (wrapping)', async () => {
        const vault = Keypair.generate();
        const owner = provider.wallet.publicKey;

        const vaultInfo = await provider.connection.getAccountInfo(vault.publicKey);
        if (!vaultInfo) {
            await program.rpc.initVault(owner, new BN(100), {
                accounts: {
                    vault: vault.publicKey,
                    payer: provider.wallet.publicKey,
                    systemProgram: SystemProgram.programId,
                },
                signers: [vault],
            });
        }

        // subtract larger than balance -> wrapping underflow
        await program.rpc.subtractVulnerable(new BN(200), {
            accounts: {
                vault: vault.publicKey,
                authority: owner,
            },
        });

        const v = await program.account.vault.fetch(vault.publicKey);
        // Expect balance to be a very large number (u64 wrap). Check it's greater than initial
        assert.ok(v.balance.gt(new BN(100)));
    });

    it('secure subtract rejects insufficient funds', async () => {
        const vault = Keypair.generate();
        const owner = provider.wallet.publicKey;

        const vaultInfo2 = await provider.connection.getAccountInfo(vault.publicKey);
        if (!vaultInfo2) {
            await program.rpc.initVault(owner, new BN(100), {
                accounts: {
                    vault: vault.publicKey,
                    payer: provider.wallet.publicKey,
                    systemProgram: SystemProgram.programId,
                },
                signers: [vault],
            });
        }

        let threw = false;
        try {
            await program.rpc.subtractSecure(new BN(200), {
                accounts: {
                    vault: vault.publicKey,
                    authority: owner,
                },
            });
        } catch (err) {
            threw = true;
        }
        assert.equal(threw, true, 'secure subtract should fail on insufficient funds');
    });
});
