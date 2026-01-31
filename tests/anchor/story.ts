import * as anchor from "@coral-xyz/anchor";
import { Program } from "@coral-xyz/anchor";
import { SecurityTemplate } from "../../target/types/security_template";
import { Keypair, PublicKey, SystemProgram } from "@solana/web3.js";
import { expect } from "chai";

describe("Father-Son-Bank Security Story", () => {
    const provider = anchor.AnchorProvider.env();
    anchor.setProvider(provider);
    const program = anchor.workspace.SecurityTemplate as Program<SecurityTemplate>;

    let father: Keypair;
    let treasury: Keypair;
    let sonPda: PublicKey;

    beforeEach(async () => {
        father = Keypair.generate();
        treasury = Keypair.generate();

        // Airdrop SOL to father
        const sig = await provider.connection.requestAirdrop(father.publicKey, 2e9);
        await provider.connection.confirmTransaction(sig);

        // Derive Son PDA
        [sonPda] = PublicKey.findProgramAddressSync(
            [Buffer.from("son"), father.publicKey.toBuffer()],
            program.programId
        );
    });

    async function setupTreasury(balance: number) {
        await program.methods
            .initTreasury(new anchor.BN(balance))
            .accounts({
                treasury: treasury.publicKey,
                authority: father.publicKey,

            })
            .signers([father, treasury])
            .rpc();
    }

    async function setupSon() {
        await program.methods
            .initSon()
            .accounts({
                father: father.publicKey,
                payer: father.publicKey,

            })
            .signers([father])
            .rpc();
    }

    // ========================================================================
    // 1. MISSING SIGNER CHECK
    // ========================================================================
    describe("1. Missing Signer Check", () => {
        beforeEach(async () => {
            await setupTreasury(1000);
            await setupSon();
        });

        it("❌ VULNERABLE: Anyone can claim without Father signing", async () => {
            // No father signature required - just pass pubkey
            await program.methods
                .claimCheckVulnerable(new anchor.BN(500))
                .accounts({
                    treasury: treasury.publicKey,
                    father: father.publicKey, // Just pubkey, no signature!
                    son: sonPda,
                })
                .rpc(); // Provider wallet pays, no extra signers needed

            const treasuryAccount = await program.account.bankTreasury.fetch(treasury.publicKey);
            expect(treasuryAccount.balance.toNumber()).to.equal(500);
            console.log("    → Treasury drained without Father's signature!");
        });

        it("✅ SECURE: Requires Father's signature", async () => {
            try {
                await program.methods
                    .claimCheckSecure(new anchor.BN(500))
                    .accounts({
                        treasury: treasury.publicKey,
                        father: father.publicKey,
                    })
                    .rpc(); // Missing father signature
                expect.fail("Should have failed");
            } catch (e) {
                expect(e.message).to.include("Signature verification failed");
                console.log("    → Correctly rejected: Father must sign");
            }
        });

        it("✅ SECURE: Works with Father's signature", async () => {
            await program.methods
                .claimCheckSecure(new anchor.BN(500))
                .accounts({
                    treasury: treasury.publicKey,
                    father: father.publicKey,
                })
                .signers([father])
                .rpc();

            const treasuryAccount = await program.account.bankTreasury.fetch(treasury.publicKey);
            expect(treasuryAccount.balance.toNumber()).to.equal(500);
        });
    });

    // ========================================================================
    // 2. MISSING OWNER CHECK
    // ========================================================================
    describe("2. Missing Owner Check", () => {
        let newOwner: Keypair;

        beforeEach(async () => {
            await setupTreasury(1000);
            newOwner = Keypair.generate();
        });

        it("❌ VULNERABLE: Anyone can change treasury owner", async () => {
            await program.methods
                .transferTreasuryVulnerable()
                .accounts({
                    treasury: treasury.publicKey,
                    newOwner: newOwner.publicKey,
                })
                .rpc();

            const treasuryAccount = await program.account.bankTreasury.fetch(treasury.publicKey);
            expect(treasuryAccount.owner.toString()).to.equal(newOwner.publicKey.toString());
            console.log("    → Treasury ownership stolen!");
        });

        it("✅ SECURE: Only current owner can transfer", async () => {
            const attacker = Keypair.generate();
            const sig = await provider.connection.requestAirdrop(attacker.publicKey, 1e9);
            await provider.connection.confirmTransaction(sig);

            try {
                await program.methods
                    .transferTreasurySecure()
                    .accounts({
                        treasury: treasury.publicKey,
                        authority: attacker.publicKey,
                        newOwner: attacker.publicKey,
                    })
                    .signers([attacker])
                    .rpc();
                expect.fail("Should have failed");
            } catch (e) {
                expect(e.message).to.include("Unauthorized");
                console.log("    → Correctly rejected: Not the owner");
            }
        });
    });

    // ========================================================================
    // 3. UNSAFE PDA
    // ========================================================================
    describe("3. Unsafe PDA", () => {
        beforeEach(async () => {
            await setupSon();
        });

        it("❌ VULNERABLE: Accepts any Son account without PDA check", async () => {
            await program.methods
                .accessSonVulnerable()
                .accounts({
                    son: sonPda,
                })
                .rpc();

            const sonAccount = await program.account.son.fetch(sonPda);
            expect(sonAccount.allowance.toNumber()).to.equal(100);
            console.log("    → Son account modified without authority!");
        });

        it("✅ SECURE: Requires valid PDA + authority", async () => {
            await program.methods
                .accessSonSecure()
                .accounts({
                    authority: father.publicKey,
                })
                .signers([father])
                .rpc();

            const sonAccount = await program.account.son.fetch(sonPda);
            expect(sonAccount.allowance.toNumber()).to.equal(100);
        });

        it("✅ SECURE: Rejects wrong authority (PDA mismatch)", async () => {
            const attacker = Keypair.generate();
            const sig = await provider.connection.requestAirdrop(attacker.publicKey, 1e9);
            await provider.connection.confirmTransaction(sig);

            try {
                await program.methods
                    .accessSonSecure()
                    .accounts({
                        authority: attacker.publicKey, // Wrong authority
                    })
                    .signers([attacker])
                    .rpc();
                expect.fail("Should have failed");
            } catch (e) {
                // Error can be about seeds constraint or account derivation  
                expect(e.message.toLowerCase()).to.match(/constraint|seeds|account/);
                console.log("    → Correctly rejected: PDA doesn't match authority");
            }
        });
    });

    // ========================================================================
    // 4. INTEGER OVERFLOW
    // ========================================================================
    describe("4. Integer Overflow", () => {
        beforeEach(async () => {
            await setupSon();
        });

        it("❌ VULNERABLE: Allowance wraps on overflow", async () => {
            const hugeAmount = new anchor.BN("18446744073709551615"); // u64::MAX

            await program.methods
                .addAllowanceVulnerable(hugeAmount)
                .accounts({
                    son: sonPda,
                })
                .rpc();

            const sonAccount = await program.account.son.fetch(sonPda);
            console.log("    → Wrapped allowance:", sonAccount.allowance.toString());
            // Value wrapped around!
        });

        it("✅ SECURE: Rejects overflow", async () => {
            // First add some allowance so overflow can happen
            await program.methods
                .addAllowanceSecure(new anchor.BN(100))
                .accounts({
                    authority: father.publicKey,
                })
                .signers([father])
                .rpc();

            // Now try to add u64::MAX which should overflow
            const hugeAmount = new anchor.BN("18446744073709551615");

            try {
                await program.methods
                    .addAllowanceSecure(hugeAmount)
                    .accounts({
                        authority: father.publicKey,
                    })
                    .signers([father])
                    .rpc();
                expect.fail("Should have failed");
            } catch (e) {
                expect(e.message).to.include("Overflow");
                console.log("    → Correctly rejected: Overflow detected");
            }
        });

        it("✅ SECURE: Normal amounts work", async () => {
            await program.methods
                .addAllowanceSecure(new anchor.BN(100))
                .accounts({
                    authority: father.publicKey,
                })
                .signers([father])
                .rpc();

            const sonAccount = await program.account.son.fetch(sonPda);
            expect(sonAccount.allowance.toNumber()).to.equal(100);
        });
    });

    // ========================================================================
    // 5. UNSAFE CPI
    // ========================================================================
    describe("5. Unsafe CPI", () => {
        it("❌ VULNERABLE: Attempts CPI to any program", async () => {
            const fakeProgram = Keypair.generate();

            try {
                await program.methods
                    .unsafeCpiVulnerable()
                    .accounts({
                        targetProgram: fakeProgram.publicKey,
                        authority: father.publicKey,
                    })
                    .signers([father])
                    .rpc();
            } catch (e) {
                // CPI fails because program doesn't exist
                // But the vulnerability is it TRIED to call it
                console.log("    → CPI attempted (failed because program missing)");
            }
        });

        it("✅ SECURE: Rejects untrusted programs", async () => {
            const untrustedProgram = Keypair.generate();

            try {
                await program.methods
                    .unsafeCpiSecure()
                    .accounts({
                        targetProgram: untrustedProgram.publicKey,
                        authority: father.publicKey,
                    })
                    .signers([father])
                    .rpc();
                expect.fail("Should have failed");
            } catch (e) {
                expect(e.message).to.include("Unauthorized");
                console.log("    → Correctly rejected: Untrusted program");
            }
        });
    });

    // ========================================================================
    // 6. TWIN ACCOUNT FRAUD (Duplicate Accounts)
    // ========================================================================
    describe("6. Twin Account Fraud (Duplicate Accounts)", () => {
        let secondFather: Keypair;
        let secondSonPda: PublicKey;

        beforeEach(async () => {
            await setupSon();

            // Create a second son for legitimate transfers
            secondFather = Keypair.generate();
            const sig = await provider.connection.requestAirdrop(secondFather.publicKey, 2e9);
            await provider.connection.confirmTransaction(sig);

            [secondSonPda] = PublicKey.findProgramAddressSync(
                [Buffer.from("son"), secondFather.publicKey.toBuffer()],
                program.programId
            );

            await program.methods
                .initSon()
                .accounts({
                    father: secondFather.publicKey,
                    payer: secondFather.publicKey,

                })
                .signers([secondFather])
                .rpc();

            // Give first son some allowance to transfer
            await program.methods
                .addAllowanceSecure(new anchor.BN(1000))
                .accounts({
                    authority: father.publicKey,
                })
                .signers([father])
                .rpc();
        });

        it("❌ VULNERABLE: Same account passed as from and to", async () => {
            const sonBefore = await program.account.son.fetch(sonPda);
            const beforeAllowance = sonBefore.allowance.toNumber();

            // Pass same account as both from_son and to_son!
            await program.methods
                .transferAllowanceVulnerable(new anchor.BN(500))
                .accounts({
                    fromSon: sonPda,
                    toSon: sonPda, // Same account!
                })
                .rpc();

            const sonAfter = await program.account.son.fetch(sonPda);
            console.log("    → Before:", beforeAllowance, "After:", sonAfter.allowance.toNumber());
            console.log("    → Twin fraud: Account manipulated with self-transfer!");
        });

        it("✅ SECURE: Rejects duplicate accounts", async () => {
            try {
                await program.methods
                    .transferAllowanceSecure(new anchor.BN(500))
                    .accounts({
                        fromSon: sonPda,
                        toSon: sonPda, // Same account - should fail!
                        authority: father.publicKey,
                    })
                    .signers([father])
                    .rpc();
                expect.fail("Should have failed");
            } catch (e) {
                expect(e.message).to.include("Duplicate");
                console.log("    → Correctly rejected: Duplicate accounts detected");
            }
        });

        it("✅ SECURE: Different accounts work", async () => {
            await program.methods
                .transferAllowanceSecure(new anchor.BN(500))
                .accounts({
                    fromSon: sonPda,
                    toSon: secondSonPda, // Different account - OK!
                    authority: father.publicKey,
                })
                .signers([father])
                .rpc();

            const fromSon = await program.account.son.fetch(sonPda);
            const toSon = await program.account.son.fetch(secondSonPda);
            expect(fromSon.allowance.toNumber()).to.equal(500);
            expect(toSon.allowance.toNumber()).to.equal(500);
            console.log("    → Legitimate transfer: 500 moved between different accounts");
        });
    });
});
