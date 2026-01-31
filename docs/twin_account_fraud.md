# Twin Account Fraud: Anchor vs Pinocchio

> **Vulnerability**: Same account passed twice as different parameters

## Story Recap

An attacker passes the same Son account as both "from" and "to" in a transfer, manipulating the final balance.

---

## Anchor Implementation

### Vulnerable

```rust
#[derive(Accounts)]
pub struct TransferVulnerable<'info> {
    #[account(mut)]
    pub from_son: Account<'info, Son>,
    #[account(mut)]
    pub to_son: Account<'info, Son>,
    // ❌ No duplicate check!
}
```

### Secure

```rust
#[derive(Accounts)]
pub struct TransferSecure<'info> {
    #[account(
        mut,
        constraint = from_son.key() != to_son.key() @ CustomError::DuplicateAccounts
    )]
    pub from_son: Account<'info, Son>,
    #[account(mut)]
    pub to_son: Account<'info, Son>,
}
```

---

## Pinocchio Implementation

### Vulnerable

```rust
pub fn transfer_allowance(
    from_son: &AccountView,
    to_son: &AccountView,
    amount: u64,
) -> ProgramResult {
    // ❌ No duplicate check - same account can be passed twice!
    let mut from_data = from_son.try_borrow_mut()?;
    let from_allowance = Son::read_allowance(&from_data)?;
    Son::write_allowance(&mut from_data, from_allowance.wrapping_sub(amount))?;
    drop(from_data);
    
    let mut to_data = to_son.try_borrow_mut()?;
    let to_allowance = Son::read_allowance(&to_data)?;
    Son::write_allowance(&mut to_data, to_allowance.wrapping_add(amount))?;
    
    Ok(())
}
```

### Secure

```rust
pub fn transfer_allowance(
    from_son: &AccountView,
    to_son: &AccountView,
    amount: u64,
) -> ProgramResult {
    // ✅ Reject duplicate accounts
    if from_son.address() == to_son.address() {
        log!("SECURE: Cannot transfer to same account!");
        return Err(ProgramError::InvalidArgument);
    }
    
    // Safe to proceed with different accounts
    let from_data = from_son.try_borrow()?.to_vec();
    let from_allowance = Son::read_allowance(&from_data)?;
    let new_from = from_allowance
        .checked_sub(amount)
        .ok_or(ProgramError::InsufficientFunds)?;
    
    let to_data = to_son.try_borrow()?.to_vec();
    let to_allowance = Son::read_allowance(&to_data)?;
    let new_to = to_allowance
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    
    let mut from_data_mut = from_son.try_borrow_mut()?;
    Son::write_allowance(&mut from_data_mut, new_from)?;
    drop(from_data_mut);
    
    let mut to_data_mut = to_son.try_borrow_mut()?;
    Son::write_allowance(&mut to_data_mut, new_to)?;
    
    Ok(())
}
```

---

## Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Defense** | `constraint = a.key() != b.key()` | `a.address() != b.address()` |
| **Location** | Account struct (declarative) | Function body (imperative) |
| **Error Type** | Custom error with `@` | `ProgramError::InvalidArgument` |
| **Boilerplate** | Single constraint | Multi-line check |

## Key Takeaway

- **Anchor**: Declarative constraints make duplicate checks visible in account definitions
- **Pinocchio**: Must add manual address comparison at the start of every transfer function

Both require explicit programmer action — neither framework auto-detects duplicate accounts. The key difference is organization: Anchor groups all account validations together, while Pinocchio scatters them throughout the function.

## The Underlying Issue

When the same account is passed twice with mutable borrows:
1. First borrow modifies data
2. Second borrow sees the modified data
3. Results depend on operation order

The only safe approach is rejecting duplicates upfront.
