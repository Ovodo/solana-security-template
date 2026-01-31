# Duplicate Mutable Accounts Vulnerability

## Overview

Occurs when a program allows the **same account to be passed multiple times** in mutable positions. This enables balance manipulation, double-spend attacks, and state corruption.

**Common in**: Token transfers, DEX swaps, vault operations, any state-changing logic with multiple mutable accounts.

---

## Vulnerable Code

**File**: [programs/anchor/src/vulnerable/duplicate_accounts.rs](../../programs/anchor/src/vulnerable/duplicate_accounts.rs)

**Critical Issue**: No validation that `from_vault != to_vault`

```rust
// ❌ Attacker can pass same account as both from and to
from.balance = from.balance.wrapping_sub(amount);
to.balance = to.balance.wrapping_add(amount);
// Result: Balance unchanged when same account used!
```

### Attack Scenario

```typescript
// Vault has balance: 1000
await program.methods.transferVulnerable(500)
  .accounts({
    fromVault: vaultPubkey,
    toVault: vaultPubkey,  // ❌ SAME ACCOUNT!
  }).rpc();

// Expected: balance = 500
// Actual: balance = 1000 (unchanged!)
```

**What happens**:
1. `from.balance = 1000 - 500 = 500`
2. `to.balance = 500 + 500 = 1000`
3. Both variables point to the same memory → final value is last write

---

## Secure Implementation

**File**: [programs/anchor/src/secure/duplicate_accounts.rs](../../programs/anchor/src/secure/duplicate_accounts.rs)

```rust
// ✅ Explicit duplicate check
require!(
    from.key() != to.key(),
    CustomError::DuplicateAccount
);

// ✅ Authority validation
require!(
    from.owner == ctx.accounts.authority.key(),
    CustomError::Unauthorized
);

// ✅ Checked arithmetic
from.balance = from.balance.checked_sub(amount)?;
to.balance = to.balance.checked_add(amount)?;
```

---

## Real-World Examples

| Incident | Impact | Root Cause |
|----------|--------|-----------|
| Wormhole Bridge (2022) | $325M | Signature verification allowed duplicate accounts |
| Cashio Hack (2022) | $52M | Mint authority check bypassed via duplicate accounts |
| Saber Stable Swap | Patch | Same pool account passed twice in swap |

---

## Testing

**File**: [tests/anchor/duplicate_accounts.ts](../../tests/anchor/duplicate_accounts.ts)

```typescript
// Test 1: Vulnerable allows same account
await transferVulnerable(500, { from: vault, to: vault });
// Balance stays 1000 instead of reducing to 500

// Test 2: Secure rejects same account
try {
  await transferSecure(500, { from: vault, to: vault });
} catch (err) {
  // ✅ CustomError: DuplicateAccount
}

// Test 3: Secure allows different accounts
await transferSecure(300, { from: vaultA, to: vaultB });
// VaultA: 700, VaultB: 800 ✅
```

**Run**: `anchor test -- --grep duplicate_accounts`

---

## Prevention Checklist

- [ ] Add `require!(from.key() != to.key())` for all mutable pairs
- [ ] Use `#[account(constraint = from != to)]` in Anchor structs
- [ ] Test with identical accounts in all combinations
- [ ] Consider using `remaining_accounts` safely (check for duplicates in loops)
- [ ] Validate uniqueness BEFORE modifying state

---

## Additional Resources

- [Neodyme Security Guide](https://blog.neodyme.io/posts/solana_common_pitfalls)
- [Sealevel Attacks: Duplicate Mutable Accounts](https://github.com/coral-xyz/sealevel-attacks/tree/master/programs/9-duplicate-mutable-accounts)
- [Anchor Security: Defensive Constraints](https://www.anchor-lang.com/docs/security-guidelines)
