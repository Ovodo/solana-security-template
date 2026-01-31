# Allowance Overflow: Anchor vs Pinocchio

> **Vulnerability**: Integer arithmetic overflows wrap around in release builds

## Story Recap

Son's allowance is near maximum. Adding more causes it to wrap to a small number, enabling exploitation.

---

## Anchor Implementation

### Vulnerable

```rust
pub fn add_allowance_vulnerable(ctx: Context<AllowanceCheck>, amount: u64) -> Result<()> {
    let son = &mut ctx.accounts.son;
    // ❌ wrapping_add silently wraps on overflow
    son.allowance = son.allowance.wrapping_add(amount);
    Ok(())
}
```

### Secure

```rust
pub fn add_allowance_secure(ctx: Context<AllowanceCheck>, amount: u64) -> Result<()> {
    let son = &mut ctx.accounts.son;
    // ✅ checked_add returns None on overflow
    son.allowance = son.allowance
        .checked_add(amount)
        .ok_or(CustomError::ArithmeticOverflow)?;
    Ok(())
}
```

---

## Pinocchio Implementation

### Vulnerable

```rust
pub fn add_allowance(
    _father: &AccountView,
    son_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    let son_data = son_account.try_borrow()?.to_vec();
    let current = Son::read_allowance(&son_data)?;
    
    // ❌ Wrapping arithmetic - overflows silently!
    let new_allowance = current.wrapping_add(amount);
    
    let mut son_data_mut = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data_mut, new_allowance)?;
    Ok(())
}
```

### Secure

```rust
pub fn add_allowance(
    father: &AccountView,
    son_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    if !father.is_signer() {
        return Err(ProgramError::MissingRequiredSignature);
    }
    
    let son_data = son_account.try_borrow()?.to_vec();
    let current = Son::read_allowance(&son_data)?;
    
    // ✅ Checked arithmetic - fails on overflow
    let new_allowance = current
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    
    let mut son_data_mut = son_account.try_borrow_mut()?;
    Son::write_allowance(&mut son_data_mut, new_allowance)?;
    Ok(())
}
```

---

## Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Defense** | `checked_add().ok_or(err)?` | `checked_add().ok_or(err)?` |
| **Error Type** | `CustomError::ArithmeticOverflow` | `ProgramError::ArithmeticOverflow` |
| **Implementation** | Identical pattern | Identical pattern |
| **Framework Help** | None (Rust stdlib) | None (Rust stdlib) |

## Key Takeaway

Both frameworks use the **same Rust standard library** for safe arithmetic:

```rust
// Safe pattern (both frameworks)
value.checked_add(amount).ok_or(OverflowError)?
value.checked_sub(amount).ok_or(UnderflowError)?
value.checked_mul(amount).ok_or(OverflowError)?
```

This is a Rust-level protection, not framework-specific. Neither Anchor nor Pinocchio provides additional overflow protection — developers must use `checked_*` methods in both.

## Quick Reference

| Method | Behavior |
|--------|----------|
| `+` | Panics in debug, **wraps in release** |
| `wrapping_add` | Always wraps |
| `saturating_add` | Clamps to MAX |
| `checked_add` | Returns `Option`, fails safely |
