# Treasury Takeover: Anchor vs Pinocchio

> **Vulnerability**: Missing program ownership verification allows account manipulation

## Story Recap

An attacker provides accounts not owned by the program. The Bank should verify it owns the accounts it modifies.

---

## Anchor Implementation

### Vulnerable

```rust
#[derive(Accounts)]
pub struct TransferVulnerable<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    // ❌ No ownership verification beyond deserialize
}
```

### Secure

```rust
#[derive(Accounts)]
pub struct TransferSecure<'info> {
    #[account(
        mut,
        owner = crate::ID,  // ✅ Explicit program owner check
        has_one = owner @ CustomError::Unauthorized
    )]
    pub treasury: Account<'info, BankTreasury>,
    pub owner: Signer<'info>,
}
```

**Key Protection**: `Account<'info, T>` automatically verifies program ownership during deserialization.

---

## Pinocchio Implementation

### Vulnerable

```rust
pub fn transfer_from_treasury(
    treasury_account: &AccountView,
    amount: u64,
) -> ProgramResult {
    // ❌ No owner check - accepts any account!
    let mut data = treasury_account.try_borrow_mut()?;
    BankTreasury::write_balance(&mut data, amount)?;
    Ok(())
}
```

### Secure

```rust
pub fn transfer_from_treasury(
    treasury_account: &AccountView,
    amount: u64,
    program_id: &Address,
) -> ProgramResult {
    // ✅ Verify program owns this account
    if treasury_account.owner() != program_id {
        log!("SECURE: Treasury not owned by this program!");
        return Err(ProgramError::IncorrectProgramId);
    }
    
    let mut data = treasury_account.try_borrow_mut()?;
    BankTreasury::write_balance(&mut data, amount)?;
    Ok(())
}
```

---

## Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Defense** | `Account<T>` auto-checks owner | Manual `owner()` comparison |
| **Enforcement** | Automatic on deserialize | Explicit check required |
| **Program ID Access** | Implicit via `#[program]` | Must pass `program_id` |
| **Boilerplate** | Zero (built-in) | Manual verification |
| **Additional checks** | `has_one`, `owner =` | Custom logic |

## Key Takeaway

- **Anchor**: `Account<T>` wrapper automatically rejects accounts not owned by the program
- **Pinocchio**: Must manually compare `account.owner()` against `program_id`

Anchor's type system bundles ownership verification into account deserialization, making it impossible to forget.
