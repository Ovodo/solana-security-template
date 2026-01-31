# Solana Security Template: Vulnerable vs Secure Patterns

> **Educational repository demonstrating common Solana security vulnerabilities and their proper fixes**

This repository provides practical, side-by-side examples of vulnerable and secure Solana program code. Each example includes clear explanations, inline comments, and tests that demonstrate both the exploit and the fix.

## 🎯 Purpose

Security vulnerabilities in Solana programs often stem from simple mistakes rather than complex attacks. This repository aims to:
- **Educate developers** on common security pitfalls
- **Demonstrate real-world attack patterns** with working examples
- **Provide clear, secure alternatives** with detailed explanations
- **Support both Anchor and Pinocchio frameworks**

## 📚 Coverage

This repository demonstrates **5 critical Solana security vulnerabilities**:

1. **Missing Signer Validation** - Authority checks without signature verification
2. **Missing Owner Check** - Unauthorized account modifications
3. **Unsafe PDA Handling** - PDA spoofing and missing seed validation
4. **Integer Overflow/Underflow** - Unsafe arithmetic operations
5. **Duplicate Mutable Accounts** - Same account passed multiple times enabling balance manipulation

## 🏗️ Repository Structure

```
.
├── programs/
│   ├── anchor/          # Anchor framework examples
│   │   ├── src/
│   │   │   ├── vulnerable/   # 🔴 Deliberately broken code
│   │   │   ├── secure/       # ✅ Properly fixed code
│   │   │   ├── state.rs      # Shared account types
│   │   │   └── lib.rs        # Program entry points
│   │   ├── README.md         # Anchor-specific docs
│   │   └── SECURITY_PATTERNS.md
│   │
│   └── pinocchio/       # Pinocchio framework examples
│       ├── src/
│       │   ├── vulnerable/
│       │   ├── secure/
│       │   └── lib.rs
│       └── tests/        # Pinocchio integration tests
│
└── tests/
    └── anchor/          # Anchor test suite
        ├── missing_signer.ts
        ├── owner_check.ts
        ├── unsafe_pda.ts
        ├── overflow.ts
        └── duplicate_accounts.ts
```

## 🚀 Quick Start

### Prerequisites
```bash
# Install Solana CLI (v1.18+)
sh -c "$(curl -sSfL https://release.solana.com/stable/install)"

# Install Anchor (v0.30+)
cargo install --git https://github.com/coral-xyz/anchor avm --locked --force
avm install latest
avm use latest

# Install Node dependencies
npm install
```

### Build & Test
```bash
# Build all programs
anchor build

# Run Anchor tests
anchor test

# Run Pinocchio tests
cd programs/pinocchio && cargo test
```

## 📖 Learning Path

### For Beginners
1. Start with the [Deep Dive Guide](./DEEP_DIVE.md) to understand Solana security fundamentals
2. Read [Anchor Security Patterns](./programs/anchor/SECURITY_PATTERNS.md)
3. Work through examples in order: `missing_signer` → `missing_owner_check` → `unsafe_pda`

### For Experienced Developers
1. Jump directly to specific vulnerability folders
2. Compare `vulnerable/` vs `secure/` implementations side-by-side
3. Run tests to see exploits in action

## 🔍 Example: Missing Signer Check

### Vulnerable Code (❌)
```rust
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    /// CHECK: No signer validation!
    pub authority: AccountInfo<'info>,  // ❌ Anyone can pass any account
}

pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    ctx.accounts.vault.balance -= amount;  // No authorization check!
    Ok(())
}
```

### Secure Code (✅)
```rust
#[derive(Accounts)]
pub struct WithdrawSecure<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,  // ✅ Requires signature
}

pub fn withdraw(ctx: Context<WithdrawSecure>, amount: u64) -> Result<()> {
    // Optional: Add owner check
    require!(ctx.accounts.vault.owner == ctx.accounts.authority.key());
    ctx.accounts.vault.balance = ctx.accounts.vault.balance
        .checked_sub(amount)
        .ok_or(CustomError::InsufficientFunds)?;
    Ok(())
}
```

## 🧪 Tests

Every vulnerability includes tests that:
- ✅ **Demonstrate the exploit** on vulnerable code
- ✅ **Verify the fix** works correctly
- ✅ **Explain the expected behavior** with clear assertions

Example test structure:
```typescript
it('vulnerable withdraw allows non-signer authority', async () => {
    // Attacker passes their pubkey without signing
    await program.methods.withdrawVulnerable(500)
        .accounts({ vault, authority: attacker.publicKey })
        .rpc();  // ❌ Succeeds when it shouldn't!
});

it('secure withdraw requires authority signature', async () => {
    // Without signature, transaction fails
    await assert.rejects(
        program.methods.withdrawSecure(500)
            .accounts({ vault, authority: attacker.publicKey })
            .rpc()
    );  // ✅ Correctly rejects unauthorized access
});
```

## 🏆 Framework Comparison

This repository includes examples in both **Anchor** and **Pinocchio** to demonstrate:
- How each framework handles security differently
- When to use higher-level abstractions vs low-level control
- Best practices specific to each framework

| Pattern | Anchor | Pinocchio |
|---------|--------|-----------|
| Missing Signer | ✅ | ✅ |
| Missing Owner Check | ✅ | ✅ |
| Unsafe PDA | ✅ | ✅ |
| Integer Overflow | ✅ | ❌ |
| Duplicate Accounts | ✅ | ❌ |

## 📚 Additional Resources

- [Anchor Security Guidelines](https://www.anchor-lang.com/docs/security)
- [Solana Cookbook - Security](https://solanacookbook.com/references/programs.html#how-to-verify-accounts)
- [Neodyme: Solana Security Workshop](https://workshop.neodyme.io/)
- [Sec3: Solana Security Best Practices](https://github.com/coral-xyz/sealevel-attacks)

## 🤝 Contributing

This is an educational project. Contributions that improve clarity, add new vulnerability patterns, or enhance explanations are welcome!

## ⚖️ License

MIT License - See [LICENSE](./LICENSE) for details

## ⚠️ Disclaimer

**This repository contains deliberately vulnerable code for educational purposes.**
- ❌ Do NOT copy vulnerable examples into production
- ✅ Use secure patterns as reference for your projects
- 🎓 Understand WHY vulnerabilities exist and HOW to prevent them

---

**Built for the Solana Security Education Initiative**  
*Making Solana safer, one developer at a time.*
