# Vulnerability Documentation Index

Quick reference guide to all documented security vulnerabilities in this repository.

## 📚 Available Vulnerability Guides

### 1. [Missing Signer Validation](./vulnerabilities/missing_signer.md)
**Severity**: 🔴 Critical  
**Category**: Authorization

Authorization bypass where programs accept accounts without verifying transaction signatures, allowing attackers to impersonate any user.

**Quick Facts**:
- Most common beginner mistake
- Exploited by simply passing victim's pubkey
- Fix: Use `Signer<'info>` in Anchor or check `is_signer()` manually

---

### 2. [Missing Owner Check](./vulnerabilities/missing_owner_check.md)
**Severity**: 🔴 High  
**Category**: Authorization

Programs modify accounts without verifying the transaction authority owns that specific account, allowing account takeovers.

**Quick Facts**:
- Often combined with missing signer validation
- Enables unauthorized state changes
- Fix: Use `has_one` constraint or explicit `require!()` checks

---

### 3. [Unsafe PDA Handling](./vulnerabilities/unsafe_pda.md)
**Severity**: 🔴 Critical  
**Category**: Account Validation

Accepting Program Derived Addresses without validating their derivation allows PDA spoofing and authorization bypass.

**Quick Facts**:
- PDAs only secure if derivation is verified
- Enabled major exploits (e.g., Wormhole $320M)
- Fix: Use `seeds` + `bump` constraints in Anchor

---

### 4. [Integer Overflow and Underflow](./vulnerabilities/integer_overflow.md)
**Severity**: 🔴 High  
**Category**: Arithmetic Safety

Default Rust arithmetic wraps on overflow/underflow in release mode, causing incorrect balances and bypassed limits.

**Quick Facts**:
- Silent in production (release mode)
- Can create infinite balances
- Fix: Use `checked_add()`, `checked_sub()`, etc.

---

### 5. [Duplicate Mutable Accounts](./vulnerabilities/duplicate_accounts.md)
**Severity**: 🔴 Critical  
**Category**: Account Validation

Programs that allow the same account to be passed multiple times in mutable positions enable balance manipulation and double-spend attacks.

**Quick Facts**:
- Common in DEX and transfer operations
- Exploited in Wormhole ($325M) and Cashio ($52M)
- Fix: Add `require!(from.key() != to.key())` checks

---

## 🎯 Quick Reference Table

| Vulnerability | Severity | Frameworks | Tests | Detection |
|---------------|----------|------------|-------|-----------|
| [Missing Signer](./vulnerabilities/missing_signer.md) | 🔴 Critical | Anchor, Pinocchio | ✅ | Easy |
| [Missing Owner Check](./vulnerabilities/missing_owner_check.md) | 🔴 High | Anchor, Pinocchio | ✅ | Moderate |
| [Unsafe PDA](./vulnerabilities/unsafe_pda.md) | 🔴 Critical | Anchor, Pinocchio | ✅ | Easy |
| [Integer Overflow](./vulnerabilities/integer_overflow.md) | 🔴 High | Anchor | ✅ | Easy || [Duplicate Accounts](./vulnerabilities/duplicate_accounts.md) | 🔴 Critical | Anchor | ✅ | Easy |
## 🔍 Finding What You Need

### By Category

**Authorization Issues**:
- [Missing Signer Validation](./vulnerabilities/missing_signer.md)
- [Missing Owner Check](./vulnerabilities/missing_owner_check.md)

**Account Validation**:
- [Unsafe PDA Handling](./vulnerabilities/unsafe_pda.md)
- [Duplicate Mutable Accounts](./vulnerabilities/duplicate_accounts.md)

**Arithmetic Safety**:
- [Integer Overflow and Underflow](./vulnerabilities/integer_overflow.md)

### By Difficulty Level

**Beginner Start Here**:
1. [Missing Signer Validation](./vulnerabilities/missing_signer.md)
2. [Integer Overflow](./vulnerabilities/integer_overflow.md)
3. [Missing Owner Check](./vulnerabilities/missing_owner_check.md)

**Intermediate**:
4. [Duplicate Mutable Accounts](./vulnerabilities/duplicate_accounts.md)
5. [Unsafe PDA Handling](./vulnerabilities/unsafe_pda.md)

### By Real-World Impact

**Most Commonly Exploited**:
1. [Unsafe PDA Handling](./vulnerabilities/unsafe_pda.md) - Major exploits (Wormhole)
2. [Duplicate Mutable Accounts](./vulnerabilities/duplicate_accounts.md) - Wormhole, Cashio
3. [Missing Signer Validation](./vulnerabilities/missing_signer.md) - Numerous DeFi hacks
4. [Integer Overflow](./vulnerabilities/integer_overflow.md) - Token minting exploits

## 📖 Document Structure

Each vulnerability guide includes:

1. **Overview** - Severity, category, affected frameworks
2. **Description** - What the vulnerability is
3. **Root Cause** - Why it exists
4. **Attack Vector** - How it's exploited
5. **Real-World Examples** - Actual exploits
6. **Vulnerable Code** - Broken examples
7. **Secure Code** - Proper implementations
8. **Detection Techniques** - How to find it
9. **Prevention Checklist** - How to prevent it
10. **Testing Strategy** - How to test for it
11. **References** - Additional resources

## 🚀 Quick Start Guide

### New to Solana Security?
1. Read the [Main README](../README.md)
2. Review the [Deep Dive Guide](../DEEP_DIVE.md)
3. Start with [Missing Signer Validation](./vulnerabilities/missing_signer.md)
4. Run the tests to see exploits in action

### Auditing a Program?
1. Use the prevention checklists in each guide
2. Run the detection commands provided
3. Compare your code against secure examples
4. Test with the provided test strategies

### Learning a Specific Pattern?
1. Go directly to the relevant vulnerability guide
2. Read the attack vector section
3. Compare vulnerable vs secure code
4. Run the tests for that pattern

## 🛡️ Security Resources

- **In-Depth Learning**: [DEEP_DIVE.md](../DEEP_DIVE.md)
- **Quick Reference**: [SECURITY_PATTERNS.md](../programs/anchor/SECURITY_PATTERNS.md)
- **Framework Guide**: [Pinocchio README](../programs/pinocchio/README.md)
- **Code Examples**: `programs/anchor/src/` and `programs/pinocchio/src/`
- **Tests**: `tests/anchor/` and `programs/pinocchio/tests/`

## 📞 Contributing

Found an issue or want to add a vulnerability pattern? See the main repository for contribution guidelines.

---

**Last Updated**: January 2026  
**Total Vulnerabilities**: 5  
**Total Documentation Pages**: 5  
**Status**: Complete ✅
