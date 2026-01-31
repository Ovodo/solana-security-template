import * as anchor from '@anchor-lang/core';
import assert from 'assert';
import BN from 'bn.js';
import { Keypair, SystemProgram } from '@solana/web3.js';
import { SecurityTemplate } from '../../target/types/security_template';


describe('owner_check', () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.SecurityTemplate as anchor.Program<SecurityTemplate>;

    it('vulnerable update_owner allows hijack', async () => {
        const config = anchor.web3.Keypair.generate();
        const owner = provider.wallet.publicKey;
        const attacker = anchor.web3.Keypair.generate();

        const cfgInfo = await provider.connection.getAccountInfo(config.publicKey);
        if (!cfgInfo) {
            await program.rpc.initConfig(owner, {
                accounts: {
                    config: config.publicKey,
                    payer: provider.wallet.publicKey,
                    systemProgram: SystemProgram.programId,
                },
                signers: [config],
            });
        }

        // Attacker calls vulnerable update_owner (no authority required)
        await program.rpc.updateOwnerVulnerable({
            accounts: {
                config: config.publicKey,
                newOwner: attacker.publicKey,
            },
        });

        const cfg = await program.account.config.fetch(config.publicKey);
        assert.equal(cfg.owner.toString(), attacker.publicKey.toString());
    });

    it('secure update_owner requires owner signer', async () => {
        const config = anchor.web3.Keypair.generate();
        const owner = provider.wallet.publicKey;
        const attacker = anchor.web3.Keypair.generate();

        const cfgInfo2 = await provider.connection.getAccountInfo(config.publicKey);
        if (!cfgInfo2) {
            await program.rpc.initConfig(owner, {
                accounts: {
                    config: config.publicKey,
                    payer: provider.wallet.publicKey,
                    systemProgram: SystemProgram.programId,
                },
                signers: [config],
            });
        }

        // Attacker tries secure update without owner signature
        let threw = false;
        try {
            await program.rpc.updateOwnerSecure({
                accounts: {
                    config: config.publicKey,
                    authority: attacker.publicKey,
                    newOwner: attacker.publicKey,
                },
            });
        } catch (err) {
            threw = true;
        }
        assert.equal(threw, true);

        // Owner calls secure update (provider wallet signs)
        await program.rpc.updateOwnerSecure({
            accounts: {
                config: config.publicKey,
                authority: owner,
                newOwner: attacker.publicKey,
            },
        });

        const cfg = await program.account.config.fetch(config.publicKey);
        assert.equal(cfg.owner.toString(), attacker.publicKey.toString());
    });
});
