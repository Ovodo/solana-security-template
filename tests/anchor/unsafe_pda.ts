import * as anchor from '@anchor-lang/core';
import assert from 'assert';
import BN from 'bn.js';
import { PublicKey, SystemProgram } from '@solana/web3.js';
import { SecurityTemplate } from '../../target/types/security_template';


describe('unsafe_pda', () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.SecurityTemplate as anchor.Program<SecurityTemplate>;

    it('vulnerable accepts any vault account', async () => {
        const owner = provider.wallet.publicKey;
        // Create a normal vault
        const normalVault = anchor.web3.Keypair.generate();
        const nvInfo = await provider.connection.getAccountInfo(normalVault.publicKey);
        if (!nvInfo) {
            await program.rpc.initVault(owner, new BN(500), {
                accounts: {
                    vault: normalVault.publicKey,
                    payer: provider.wallet.publicKey,
                    systemProgram: SystemProgram.programId,
                },
                signers: [normalVault],
            });
        }

        // vulnerable access should accept this account
        await program.rpc.accessVaultVulnerable({
            accounts: { vault: normalVault.publicKey },
        });
    });

    it('secure enforces PDA seeds', async () => {
        const authority = provider.wallet.publicKey;
        const owner = provider.wallet.publicKey;

        // derive PDA
        const [pda, bump] = await PublicKey.findProgramAddress([
            Buffer.from('vault'),
            authority.toBuffer(),
        ], program.programId);

        // initialize PDA-backed vault (ignore 'already in use')
        try {
            await program.rpc.initVaultPda(owner, new BN(1000), {
                accounts: {
                    vault: pda,
                    payer: provider.wallet.publicKey,
                    authority: authority,
                    systemProgram: SystemProgram.programId,
                },
            });
        } catch (e: any) {
            const msg = e?.msg || e?.toString() || '';
            if (!msg.includes('already in use')) {
                throw e;
            }
        }

        // secure access with wrong vault (normal vault) should fail
        const normalVault = anchor.web3.Keypair.generate();
        const nvInfo2 = await provider.connection.getAccountInfo(normalVault.publicKey);
        if (!nvInfo2) {
            await program.rpc.initVault(owner, new BN(10), {
                accounts: {
                    vault: normalVault.publicKey,
                    payer: provider.wallet.publicKey,
                    systemProgram: SystemProgram.programId,
                },
                signers: [normalVault],
            });
        }

        let threw = false;
        try {
            await program.rpc.accessVaultSecure({
                accounts: {
                    vault: normalVault.publicKey,
                    authority: authority,
                },
            });
        } catch (err) {
            threw = true;
        }
        assert.equal(threw, true, 'expected secure access to reject non-PDA vault');

        // secure access with correct PDA and authority should succeed
        await program.rpc.accessVaultSecure({
            accounts: {
                vault: pda,
                authority: authority,
            },
        });
    });
});
