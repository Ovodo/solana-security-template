# Integer Overflow and Underflow

**Severity**: 🔴 High | **Category**: Arithmetic Safety | **Frameworks**: Anchor, Pinocchio

## What It Is

Arithmetic operations exceed integer limits, causing values to wrap around silently instead of failing. Results in incorrect balances and bypassed limits.

## Why It Happens

Rust's default arithmetic wraps in **release mode** (production). Debug builds panic, but deployed programs silently wrap.

## Attack: Withdraw 1000 from balance of 100 → wraps to u64::MAX - 899 ≈ infinite balance

## Code Examples

**Vulnerable (Anchor)**: [`programs/anchor/src/vulnerable/integer_overflow.rs`](../../programs/anchor/src/vulnerable/integer_overflow.rs)
- Uses `wrapping_sub()` which wraps on underflow

**Secure (Anchor)**: [`programs/anchor/src/secure/integer_overflow.rs`](../../programs/anchor/src/secure/integer_overflow.rs)
- Uses `checked_sub()` which returns error on underflow

**Tests**: [`tests/anchor/overflow.ts`](../../tests/anchor/overflow.ts)

## The Fix

Use checked arithmetic for all financial calculations:

```rust
// ✅ Safe - returns None on overflow/underflow
let result = a.checked_add(b).ok_or(ErrorCode::Overflow)?;
let result = a.checked_sub(b).ok_or(ErrorCode::Underflow)?;
let result = a.checked_mul(b).ok_or(ErrorCode::Overflow)?;
let result = a.checked_div(b).ok_or(ErrorCode::DivisionByZero)?;
```

## Prevention Checklist

- [ ] Use `checked_*` for all financial calculations
- [ ] Use `checked_*` for balance/supply arithmetic
- [ ] Use `checked_div` to prevent division by zero
- [ ] Test with edge values (0, 1, u64::MAX)
- [ ] Test underflow scenarios (subtract more than available)
- [ ] Test overflow scenarios (add to near-max values)
- [ ] Avoid wrapping operations entirely
- [ ] Document when saturating operations are intentional
- [ ] Add explicit bounds validation before arithmetic

## Common Patterns

### Balance Transfer

```rust
pub fn transfer(
    ctx: Context<Transfer>,
    amount: u64,
) -> Result<()> {
    // ✅ Check sufficient funds first
    require!(
        ctx.accounts.from.balance >= amount,
        ErrorCode::InsufficientFunds
    );
    
    // ✅ Use checked arithmetic for both operations
    ctx.accounts.from.balance = ctx.accounts.from.balance
        .checked_sub(amount)
        .ok_or(ErrorCode::Underflow)?;
    
    ctx.accounts.to.balance = ctx.accounts.to.balance
        .checked_add(amount)
        .ok_or(ErrorCode::Overflow)?;
    
    Ok(())
}
```

### Percentage Calculations

```rust
pub fn calculate_fee(amount: u64, fee_bps: u64) -> Result<u64> {
    // Basis points: 100 bps = 1%
    // amount * fee_bps / 10000
    
    // ✅ Check for overflow in multiplication
    let fee_scaled = amount
        .checked_mul(fee_bps)
        .ok_or(ErrorCode::Overflow)?;
    
    // ✅ Check for division by zero (shouldn't happen but be safe)
    let fee = fee_scaled
        .checked_div(10000)
        .ok_or(ErrorCode::MathError)?;
    
    Ok(fee)
}
```

### Compound Interest

```rust
pub fn calculate_compound_interest(
    principal: u64,
    rate: u64,        // In basis points
    periods: u32,
) -> Result<u64> {
    let mut amount = principal;
    
    for _ in 0..periods {
        // amount = amount * (10000 + rate) / 10000
        let multiplier = 10000u64
            .checked_add(rate)
            .ok_or(ErrorCode::Overflow)?;
        
        amount = amount
            .checked_mul(multiplier)
            .ok_or(ErrorCode::Overflow)?
            .checked_div(10000)
            .ok_or(ErrorCode::MathError)?;
    }
    
    Ok(amount)
}
```

## Testing Strategy

```rust
#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_checked_operations() {
        // Underflow detection
        assert!(100u64.checked_sub(200).is_none());
        
        // Overflow detection
        assert!(u64::MAX.checked_add(1).is_none());
        
        // Division by zero
        assert!(100u64.checked_div(0).is_none());
        
        // Valid operations
        assert_eq!(100u64.checked_sub(50), Some(50));
        assert_eq!(100u64.checked_add(50), Some(150));
    }
}
```

## Impact Assessment

**Financial Risk**: 🔴 High
- Infinite token minting
- Balance manipulation
- Lost deposits/rewards

**Exploitability**: 🟢 Easy
- Simple to trigger
- Predictable behavior
- No special access needed

**Detection Difficulty**: 🟢 Easy
- Static analysis catches most instances
- Testing reveals immediately
- Clear error when fixed

## Related Vulnerabilities

- [Missing Signer Validation](./missing_signer.md) - Combined for unauthorized overflow attacks
- [Duplicate Mutable Accounts](./duplicate_accounts.md) - Overflow combined with balance manipulation

## Additional Considerations

### Fixed-Point Arithmetic

For precision calculations, consider using fixed-point math libraries:

```rust
// Using fixed-point for decimals
const PRECISION: u64 = 1_000_000_000;  // 9 decimals

pub fn precise_multiply(a: u64, b: u64) -> Result<u64> {
    // a and b are already scaled by PRECISION
    let product = (a as u128)
        .checked_mul(b as u128)
        .ok_or(ErrorCode::Overflow)?;
    
    let result = (product / PRECISION as u128) as u64;
    Ok(result)
}
```

### Using u128 for Intermediate Calculations

```rust
pub fn safe_multiply_divide(a: u64, b: u64, c: u64) -> Result<u64> {
    // Promote to u128 to avoid overflow in intermediate step
    let intermediate = (a as u128)
        .checked_mul(b as u128)
        .ok_or(ErrorCode::Overflow)?;
    
    let result = (intermediate / c as u128) as u64;
    
    // Check result fits in u64
    if result > u64::MAX as u128 {
        return Err(ErrorCode::Overflow.into());
    }
    
    Ok(result as u64)
}
```

## References

- [Rust Book: Integer Overflow](https://doc.rust-lang.org/book/ch03-02-data-types.html#integer-overflow)
- [Solana Cookbook: Safe Math](https://solanacookbook.com/references/programs.html#how-to-do-safe-math)
- [Anchor: Error Handling](https://www.anchor-lang.com/docs/errors)
- [Sealevel Attacks: Arithmetic](https://github.com/coral-xyz/sealevel-attacks/tree/master/programs/arithmetic)

## Location in Repository

- **Anchor Vulnerable**: [`programs/anchor/src/vulnerable/integer_overflow.rs`](../../programs/anchor/src/vulnerable/integer_overflow.rs)
- **Anchor Secure**: [`programs/anchor/src/secure/integer_overflow.rs`](../../programs/anchor/src/secure/integer_overflow.rs)
- **Tests**: [`tests/anchor/overflow.ts`](../../tests/anchor/overflow.ts)

---

**Status**: 📝 Documented  
**Last Updated**: January 2026
balance/supply operations
- [ ] Use `checked_div()` to prevent division by zero
- [ ] Test with edge values: 0, 1, u64::MAX
- [ ] Test underflow: subtract more than available
- [ ] Test overflow: add to near-max values
- [ ] Never use wrapping operations for finances

## Common Pattern: Safe Transfer

```rust
// ✅ Check sufficient funds first
require!(from.balance >= amount, ErrorCode::InsufficientFunds);

// ✅ Use checked arithmetic for both
from.balance = from.balance.checked_sub(amount).ok_or(ErrorCode::Underflow)?;
to.balance = to.balance.checked_add(amount).ok_or(ErrorCode::Overflow)?;
```

## Related

- [Rust Book: Integer Overflow](https://doc.rust-lang.org/book/ch03-02-data-types.html#integer-overflow)
- [Solana Cookbook: Safe Math](https://solanacookbook.com/references/programs.html#how-to-do-safe-math)
- [Sealevel Attacks: Arithmetic](https://github.com/coral-xyz/sealevel-attacks/tree/master/programs/arithmetic)