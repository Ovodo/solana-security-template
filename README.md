# Solana Security Template: The Father-Son-Bank Story

> **Educational repository demonstrating common Solana security vulnerabilities through a storytelling approach**

This repository teaches Solana security using the **Father-Son-Bank** metaphor — where the Father (signer) authorizes transactions, the Son (PDA) holds derived accounts, and the Bank (program) must validate everything correctly.

## 🎯 Purpose

Security vulnerabilities in Solana programs often stem from simple mistakes rather than complex attacks. This repository:
- **Educates developers** on 6 critical security pitfalls
- **Demonstrates real-world attack patterns** with working exploits
- **Provides clear, secure alternatives** with detailed explanations
- **Supports both Anchor and Pinocchio frameworks**

## 📚 Security Patterns Covered

| # | Story Pattern | Vulnerability | Anchor | Pinocchio |
|---|---------------|---------------|--------|-----------|
| 1 | **Unsigned Allowance Claim** | Missing Signer | ✅ | ✅ |
| 2 | **Treasury Takeover** | Missing Owner Check | ✅ | ✅ |
| 3 | **Fake Account Injection** | Unsafe PDA | ✅ | ✅ |
| 4 | **Allowance Overflow** | Integer Overflow | ✅ | ✅ |
| 5 | **Malicious CPI Forward** | Unsafe CPI | ✅ | ✅ |
| 6 | **Twin Account Fraud** | Duplicate Accounts | ✅ | ✅ |

## 🏗️ Repository Structure

```
.
├── programs/
│   ├── anchor/                    # Anchor framework (high-level)
│   │   ├── src/
│   │   │   ├── vulnerable/        # 🔴 6 vulnerable patterns
│   │   │   ├── secure/            # ✅ 6 secure patterns
│   │   │   ├── state.rs           # Shared account types
│   │   │   └── lib.rs             # Program entry points
│   │   ├── README.md
│   │   
│   │
│   └── pinocchio/                 # Pinocchio framework (low-level)
│       ├── src/
│       │   ├── vulnerable/        # 🔴 6 vulnerable patterns
│       │   ├── secure/            # ✅ 6 secure patterns
│       │   ├── state.rs           # Account structures
│       │   └── lib.rs             # Instruction dispatch
│       └── tests/                 # LiteSVM integration tests
│
├── tests/
│   └── anchor/
│       └── story.ts               # Anchor test suite
│
├── docs/                          # Anchor vs Pinocchio comparisons
│   ├── unsigned_allowance_claim.md
│   ├── treasury_takeover.md
│   ├── fake_account_injection.md
│   ├── allowance_overflow.md
│   ├── malicious_cpi_forward.md
│   └── twin_account_fraud.md
│
└── DEEP_DIVE.md                   # Complete security guide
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
yarn install
```

### Build & Test

```bash
# Build Anchor program
anchor build --program-name security_template

# Run Anchor tests
anchor test --program-name security_template

# Build & test Pinocchio (from project root)
cd programs/pinocchio && cargo test
```

## 📖 Learning Path

### For Beginners
1. Start with the [Deep Dive Guide](./DEEP_DIVE.md) to understand the Father-Son-Bank story
2. Read [Anchor Security Patterns](./programs/anchor/SECURITY_PATTERNS.md)
3. Work through patterns in order: `unsigned_allowance_claim` → `treasury_takeover` → `fake_account_injection`

### For Experienced Developers
1. Jump directly to specific vulnerability folders
2. Compare `vulnerable/` vs `secure/` implementations side-by-side
3. Study [Anchor vs Pinocchio comparisons](./docs/) to understand framework tradeoffs
4. Run tests to see exploits in action

## 🔍 Example: Unsigned Allowance Claim (Missing Signer)

The Son tries to claim his allowance, but the Bank forgot to verify Father's signature!

### Vulnerable Code (❌)
```rust
// Father field exists but isn't validated as a signer
#[derive(Accounts)]
pub struct ClaimAllowanceVulnerable<'info> {
    #[account(mut)]
    pub son: Account<'info, Son>,
    /// CHECK: Not verified as signer!
    pub father: AccountInfo<'info>,  // ❌ Anyone can claim
}
```

### Secure Code (✅)
```rust
// Father MUST sign the transaction
#[derive(Accounts)]
pub struct ClaimAllowanceSecure<'info> {
    #[account(mut)]
    pub son: Account<'info, Son>,
    pub father: Signer<'info>,  // ✅ Requires signature
}
```

## 🧪 Testing

### Anchor Tests (TypeScript)
```bash
# Run all Anchor tests
anchor test --program-name security_template

# Run specific test
anchor test --program-name security_template -- --grep "unsigned"
```

### Pinocchio Tests (Rust with LiteSVM)
```bash
cd programs/pinocchio

# Run all tests
cargo test

# Run specific module
cargo test unsigned_allowance_claim
```

## 🏆 Framework Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Abstraction** | High-level macros | Raw Solana primitives |
| **Signer Check** | `Signer<'info>` type | Manual `is_signer()` check |
| **PDA Validation** | `seeds` constraint | `derive_address()` + comparison |
| **Owner Check** | `Account<T>` auto-validates | Manual `owner()` check |
| **Binary Size** | Larger | Minimal |
| **Learning Curve** | Easier | Steeper |

See detailed comparisons in [docs/](./docs/) for each pattern.

## 📄 Documentation

- [DEEP_DIVE.md](./DEEP_DIVE.md) — Complete security guide with the Father-Son-Bank story
- [docs/](./docs/) — Side-by-side Anchor vs Pinocchio comparisons
- [programs/anchor/SECURITY_PATTERNS.md](./programs/anchor/SECURITY_PATTERNS.md) — Anchor-specific patterns

## 🤝 Contributing

Contributions that improve clarity, add new vulnerability patterns, or enhance explanations are welcome!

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
