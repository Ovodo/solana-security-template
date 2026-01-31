# Unsigned Allowance Claim: Anchor vs Pinocchio

> **Vulnerability**: Missing signer verification allows unauthorized claims

## Story Recap

A stranger claims to be authorized by Father without proving it. The Bank should require Father's signature.

---

## Anchor Implementation

### Vulnerable

```rust
#[derive(Accounts)]
pub struct ClaimCheckVulnerable<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    /// CHECK: ❌ No signer check - anyone can impersonate Father
    pub father: AccountInfo<'info>,
    #[account(mut)]
    pub son: Account<'info, Son>,
}
```

### Secure

```rust
#[derive(Accounts)]
pub struct ClaimCheckSecure<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    pub father: Signer<'info>,  // ✅ Must cryptographically sign
    #[account(mut, constraint = son.father == father.key())]
    pub son: Account<'info, Son>,
}
```

**Key Protection**: `Signer<'info>` type enforces signature at compile time.

---

## Pinocchio Implementation

### Vulnerable

```rust
pub fn claim_allowance(
    father: &AccountView,      // ❌ No signer check
    son_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    // Proceeds without verifying father.is_signer()
    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, amount)?;
    Ok(())
}
```

### Secure

```rust
pub fn claim_allowance(
    father: &AccountView,
    son_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    // ✅ Explicit signer verification
    if !father.is_signer() {
        log!("SECURE: Father must sign!");
        return Err(ProgramError::MissingRequiredSignature);
    }
    
    let mut son_data = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data, amount)?;
    Ok(())
}
```

---

## Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Defense** | `Signer<'info>` type | `is_signer()` runtime check |
| **Enforcement** | Compile-time | Runtime |
| **Error Message** | Automatic Anchor error | Custom `ProgramError` |
| **Boilerplate** | Minimal (type annotation) | Manual check required |
| **Forgettable** | Hard to forget | Easy to forget |

## Key Takeaway

- **Anchor**: Type system prevents forgetting signer checks
- **Pinocchio**: Developer must remember to call `is_signer()` every time

Both require the same fundamental check, but Anchor's type system makes the secure pattern the default.
