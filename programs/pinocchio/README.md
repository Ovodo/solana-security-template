# Pinocchio Security Examples

> **Low-level Solana security patterns using the Pinocchio framework**

## Overview

This directory contains Pinocchio-based implementations of common Solana security vulnerabilities. Pinocchio is a lightweight framework that provides minimal abstractions over raw Solana program development.

Unlike Anchor, Pinocchio requires manual validation of all account properties, making it crucial to understand security patterns at a fundamental level.

## Structure

```
pinocchio/
├── src/
│   ├── vulnerable/          # 🔴 Deliberately broken examples
│   │   ├── missing_signer.rs
│   │   ├── missing_owner_check.rs
│   │   └── unsafe_pda.rs
│   ├── secure/              # ✅ Properly secured examples
│   │   ├── missing_signer.rs
│   │   ├── missing_owner_check.rs
│   │   └── unsafe_pda.rs
│   ├── helpers.rs           # Utility functions
│   ├── instructions.rs      # Instruction parsing
│   ├── state.rs             # Account structures
│   └── lib.rs               # Main entry point
└── tests/                   # Integration tests
    ├── missing_signer.rs
    ├── missing_owner_check.rs
    └── unsafe_pda.rs
```

## Key Differences from Anchor

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| Account Validation | Declarative macros | Manual checks |
| Signer Checks | `Signer<'info>` type | Manual `is_signer()` |
| PDA Validation | `seeds + bump` constraint | Manual derivation |
| Deserialization | Automatic | Manual |
| Program Size | Larger (~10-30kb) | Smaller (~2-8kb) |

## Examples Included

### 1. Missing Signer Validation
- **Vulnerable**: Accepts any `AccountView` without signature check
- **Secure**: Explicitly calls `is_signer()` before proceeding

### 2. Missing Owner Check  
- **Vulnerable**: Updates config without verifying authority
- **Secure**: Validates authority matches stored owner

### 3. Unsafe PDA Handling
- **Vulnerable**: Accepts vault account without derivation check
- **Secure**: Derives expected PDA and compares addresses

## Running Tests

```bash
cd programs/pinocchio

# Run all tests
cargo test

# Run specific test
cargo test missing_signer
cargo test missing_owner_check
cargo test unsafe_pda

# Run with output
cargo test -- --nocapture
```

## Example: Missing Signer (Pinocchio)

### Vulnerable
```rust
pub fn update_amount(
    _authority: &AccountView,  // ❌ Not validated
    config: &AccountView,
    new_amount: u64
) -> ProgramResult {
    // NO signer check - anyone can call this!
    if let Ok(mut data) = config.try_borrow_mut() {
        Config::write_amount(&mut data, new_amount);
    }
    Ok(())
}
```

### Secure
```rust
pub fn update_amount(
    authority: &AccountView,
    config: &AccountView,
    new_amount: u64
) -> ProgramResult {
    // ✅ Verify authority is a signer
    if !authority.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    
    // ✅ Verify authority matches stored owner
    if let Ok(data) = config.try_borrow() {
        let stored_owner = Config::read_owner(&data);
        if stored_owner != authority.key() {
            return Err(ProgramError::IllegalOwner);
        }
    }
    
    if let Ok(mut data) = config.try_borrow_mut() {
        Config::write_amount(&mut data, new_amount);
    }
    Ok(())
}
```

## Manual Validation Patterns

### Signer Check
```rust
if !account.is_signer() {
    return Err(ProgramError::MissingRequiredSignature);
}
```

### Owner Check
```rust
if account.owner() != expected_program_id {
    return Err(ProgramError::IllegalOwner);
}
```

### PDA Derivation
```rust
use pinocchio_pubkey::Pubkey;

pub fn verify_pda(
    account: &AccountView,
    authority: &Pubkey,
    program_id: &Pubkey,
) -> ProgramResult {
    let (expected_pda, _bump) = Pubkey::find_program_address(
        &[b"vault", authority.as_ref()],
        program_id,
    );
    
    if account.key() != &expected_pda {
        return Err(ProgramError::InvalidSeeds);
    }
    Ok(())
}
```

### Writable Check
```rust
if !account.is_writable() {
    return Err(ProgramError::InvalidAccountData);
}
```

## Security Checklist for Pinocchio Programs

Every instruction must manually validate:

- [ ] **Signers**: Call `is_signer()` for authority accounts
- [ ] **Owners**: Call `owner()` and compare to expected program
- [ ] **Writability**: Call `is_writable()` for accounts to mutate
- [ ] **PDAs**: Derive expected address and compare
- [ ] **Data validity**: Deserialize and validate account data
- [ ] **Arithmetic**: Use checked operations
- [ ] **Account ordering**: Document expected account order

## Why Use Pinocchio?

**Advantages**:
- Smaller compiled program size (better for compute budgets)
- Lower-level control for performance optimization
- Better understanding of underlying Solana mechanics
- No hidden magic or implicit behavior

**Disadvantages**:
- More boilerplate code required
- Easy to forget critical validation checks
- No compile-time safety from type system
- Steeper learning curve

**Recommendation**: Use Anchor for most projects unless you specifically need Pinocchio's lower-level control and smaller size.

## Testing Philosophy

Each test demonstrates:
1. **Exploit on vulnerable version** - Shows the attack succeeds
2. **Proper rejection on secure version** - Shows defense works
3. **Expected behavior** - Documents correct usage

Tests use `litesvm` for fast, lightweight validation without running a full validator.

## Additional Resources

- [Pinocchio Documentation](https://github.com/febo/pinocchio)
- [Solana Program Development Guide](https://solana.com/docs/programs)
- [Comparing Frameworks: Anchor vs Native vs Pinocchio](https://blog.knowsuchagency.com/post/solana-development-pinocchio-framework/)

---

**Remember**: With great control comes great responsibility. Pinocchio gives you the tools—using them safely is up to you.
