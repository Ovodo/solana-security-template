# Deep Dive: Solana Security Patterns

> **A comprehensive guide to understanding and preventing common Solana vulnerabilities**

## Table of Contents
1. [Understanding Solana's Security Model](#understanding-solanas-security-model)
2. [Missing Signer Validation](#1-missing-signer-validation)
3. [Missing Owner Check](#2-missing-owner-check)
4. [Unsafe PDA Handling](#3-unsafe-pda-handling)
5. [Unchecked Cross-Program Invocations (CPI)](#4-unchecked-cross-program-invocations)
6. [Integer Overflow and Underflow](#5-integer-overflow-and-underflow)
7. [Defense in Depth: Combining Protections](#defense-in-depth)
8. [Framework-Specific Considerations](#framework-specific-considerations)

---

## Understanding Solana's Security Model

### Core Principles

Solana's account-based architecture differs fundamentally from Ethereum's contract-based model:

1. **Programs are stateless** - They don't store data; they process accounts passed to them
2. **Accounts carry permissions** - Each account has an owner (a program ID) and signers
3. **Explicit validation required** - Unlike Ethereum's `msg.sender`, Solana requires manual verification

### Why These Vulnerabilities Exist

Most Solana exploits stem from **incorrect assumptions**:
- ❌ "Anchor handles security automatically"
- ❌ "If an account exists, it's valid"
- ❌ "Signature checks are implicit"
- ❌ "PDAs are inherently secure"

✅ **Reality**: Developers must explicitly validate **every** account attribute that matters for security.

---

## 1. Missing Signer Validation

### The Vulnerability

**Problem**: Accepting `AccountInfo` instead of `Signer` allows anyone to pass any public key without proving ownership.

### Real-World Impact

In 2021, several Solana programs lost funds because withdrawal instructions didn't verify signatures, allowing attackers to drain accounts by simply passing the victim's public key as a parameter.

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    /// CHECK: ❌ DANGEROUS - No signature validation!
    pub authority: AccountInfo<'info>,
}

pub fn withdraw(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    // Anyone can call this with ANY public key as authority
    ctx.accounts.vault.balance -= amount;
    Ok(())
}
```

**Attack scenario**:
```typescript
// Attacker calls withdraw with victim's pubkey (no signature needed!)
await program.methods.withdraw(1000)
    .accounts({
        vault: victimVault,
        authority: victimPubkey,  // Attacker doesn't own this key!
    })
    .rpc();
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct WithdrawSecure<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,  // ✅ Must sign transaction
}

pub fn withdraw(ctx: Context<WithdrawSecure>, amount: u64) -> Result<()> {
    // Transaction fails if authority hasn't signed
    require!(
        ctx.accounts.vault.owner == ctx.accounts.authority.key(),
        ErrorCode::Unauthorized
    );
    
    ctx.accounts.vault.balance = ctx.accounts.vault.balance
        .checked_sub(amount)
        .ok_or(ErrorCode::InsufficientFunds)?;
    Ok(())
}
```

### Key Takeaways

✅ Use `Signer<'info>` for accounts that need authorization  
✅ Add explicit owner checks with `require!()` macros  
✅ Never trust account data alone - verify signatures  
✅ Consider using `has_one` constraint: `#[account(mut, has_one = authority)]`

---

## 2. Missing Owner Check

### The Vulnerability

**Problem**: Modifying account data without verifying the authority matches the account's owner field.

### Why This Matters

Two accounts can have the same structure but different owners. Without validation, an attacker can modify another user's account data.

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct UpdateOwner<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    pub new_owner: SystemAccount<'info>,
    // ❌ Missing: authority field and ownership check
}

pub fn update_owner(ctx: Context<UpdateOwner>) -> Result<()> {
    // No validation - ANYONE can change ANY config's owner!
    ctx.accounts.config.owner = ctx.accounts.new_owner.key();
    Ok(())
}
```

**Attack scenario**:
```typescript
// Attacker takes over victim's config
await program.methods.updateOwner()
    .accounts({
        config: victimConfig,      // Victim's account
        newOwner: attackerPubkey,  // Attacker's key
    })
    .rpc();  // ❌ Succeeds without authorization!
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct UpdateOwnerSecure<'info> {
    #[account(mut)]
    pub config: Account<'info, Config>,
    pub authority: Signer<'info>,  // ✅ Must sign
    pub new_owner: SystemAccount<'info>,
}

pub fn update_owner(ctx: Context<UpdateOwnerSecure>) -> Result<()> {
    // ✅ Verify authority owns this config
    require!(
        ctx.accounts.config.owner == ctx.accounts.authority.key(),
        ErrorCode::Unauthorized
    );
    
    ctx.accounts.config.owner = ctx.accounts.new_owner.key();
    Ok(())
}
```

**Alternative: Anchor's `has_one` constraint**
```rust
#[derive(Accounts)]
pub struct UpdateOwnerSecure<'info> {
    #[account(mut, has_one = owner)]  // ✅ Automatic check
    pub config: Account<'info, Config>,
    pub owner: Signer<'info>,  // Must match config.owner
    pub new_owner: SystemAccount<'info>,
}
```

### Key Takeaways

✅ Always verify ownership before state mutations  
✅ Use `has_one` constraint when possible  
✅ Check BOTH signature AND ownership match  
✅ Consider role-based access control for complex permissions

---

## 3. Unsafe PDA Handling

### The Vulnerability

**Problem**: Accepting a PDA account without validating its derivation seeds allows PDA spoofing attacks.

### Understanding PDAs

Program Derived Addresses (PDAs) are deterministic addresses derived from:
- Program ID
- Seeds (bytes)
- Bump seed (to find off-curve address)

**Critical**: PDAs prove an account was created by a specific program with specific seeds, BUT only if you verify the derivation.

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct AccessVault<'info> {
    #[account(mut)]
    pub vault: Account<'info, Vault>,
    // ❌ No PDA verification!
}

pub fn access_vault(ctx: Context<AccessVault>) -> Result<()> {
    // Assumes vault is the correct PDA, but doesn't verify it
    ctx.accounts.vault.balance += 100;
    Ok(())
}
```

**Attack scenario**:
```typescript
// Attacker creates fake vault with same structure
const fakeVault = await createFakeVault();

// Passes fake vault to instruction expecting real PDA
await program.methods.accessVault()
    .accounts({ vault: fakeVault })
    .rpc();  // ❌ Modifies wrong account!
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct AccessVaultSecure<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],  // ✅ Expected seeds
        bump                                            // ✅ Validates derivation
    )]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
}

pub fn access_vault(ctx: Context<AccessVaultSecure>) -> Result<()> {
    // Anchor automatically verifies:
    // 1. vault address = PDA(program_id, [b"vault", authority.key()])
    // 2. vault.owner = program_id
    ctx.accounts.vault.balance += 100;
    Ok(())
}
```

**Manual PDA verification (when not using Anchor constraints)**:
```rust
pub fn verify_pda(
    pda: &AccountInfo,
    authority: &Pubkey,
    program_id: &Pubkey,
) -> Result<()> {
    let (expected_pda, bump) = Pubkey::find_program_address(
        &[b"vault", authority.as_ref()],
        program_id,
    );
    
    require!(pda.key() == expected_pda, ErrorCode::InvalidPDA);
    require!(pda.owner == program_id, ErrorCode::InvalidOwner);
    Ok(())
}
```

### Key Takeaways

✅ Always use `seeds` + `bump` constraints for PDA accounts  
✅ PDAs are only secure if you verify their derivation  
✅ Include user-specific data in seeds (e.g., authority pubkey)  
✅ Store bump seed in account data for cheaper recomputation  

---

## 4. Unchecked Cross-Program Invocations

### The Vulnerability

**Problem**: Invoking another program without validating the target program ID allows malicious program substitution.

### Why CPIs Are Dangerous

When you call another program, you're delegating trust. If you don't verify WHICH program you're calling, an attacker can substitute a malicious program that steals funds or corrupts state.

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct Transfer<'info> {
    /// CHECK: ❌ No validation of what program this is!
    pub target_program: AccountInfo<'info>,
    /// CHECK: accounts not validated
    pub source: AccountInfo<'info>,
    /// CHECK: accounts not validated  
    pub dest: AccountInfo<'info>,
}

pub fn unsafe_transfer(ctx: Context<Transfer>) -> Result<()> {
    // ❌ Blindly invokes whatever program is passed!
    invoke(
        &transfer_instruction,
        &[
            ctx.accounts.source.to_account_info(),
            ctx.accounts.dest.to_account_info(),
        ],
    )?;
    Ok(())
}
```

**Attack scenario**:
```typescript
// Attacker passes malicious program instead of System Program
await program.methods.unsafeTransfer()
    .accounts({
        targetProgram: maliciousProgram,  // ❌ Not System Program!
        source: victimAccount,
        dest: attackerAccount,
    })
    .rpc();  // Calls malicious program, drains funds
```

### Secure Pattern

```rust
use anchor_lang::system_program;

#[derive(Accounts)]
pub struct TransferSecure<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],
        bump
    )]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,
    /// CHECK: destination account
    #[account(mut)]
    pub dest: AccountInfo<'info>,
    pub system_program: Program<'info, System>,  // ✅ Validated type
}

pub fn safe_transfer(ctx: Context<TransferSecure>) -> Result<()> {
    // ✅ Anchor validates system_program.key() == System Program ID
    
    system_program::transfer(
        CpiContext::new_with_signer(
            ctx.accounts.system_program.to_account_info(),
            system_program::Transfer {
                from: ctx.accounts.vault.to_account_info(),
                to: ctx.accounts.dest.to_account_info(),
            },
            &[&[
                b"vault",
                ctx.accounts.authority.key().as_ref(),
                &[ctx.bumps.vault],
            ]],
        ),
        amount,
    )?;
    Ok(())
}
```

**Additional validation**:
```rust
require!(
    ctx.accounts.system_program.key() == system_program::ID,
    ErrorCode::InvalidProgram
);
```

### Key Takeaways

✅ Use `Program<'info, T>` type to validate program IDs  
✅ Never accept raw `AccountInfo` for program accounts  
✅ Use `CpiContext` with proper signer seeds for PDA signing  
✅ Verify return data from CPIs when applicable  

---

## 5. Integer Overflow and Underflow

### The Vulnerability

**Problem**: Using wrapping arithmetic operations (default in Rust) allows values to wrap around instead of failing on overflow/underflow.

### Why Rust's Defaults Are Dangerous

Rust's integer operations behave differently in debug vs release:
- **Debug mode**: Panics on overflow (catches bugs during testing)
- **Release mode**: Wraps silently (attacker can exploit in production!)

### Vulnerable Pattern

```rust
pub fn subtract(ctx: Context<Withdraw>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    
    // ❌ Wraps on underflow
    vault.balance = vault.balance.wrapping_sub(amount);
    // Example: 100 - 200 = 18446744073709551416 (u64::MAX - 99)
    
    Ok(())
}
```

**Attack scenario**:
```typescript
// Vault has 100 tokens
const vault = await getVault();
console.log(vault.balance); // 100

// Attacker withdraws more than available
await program.methods.subtract(1000)
    .accounts({ vault })
    .rpc();

// Balance wraps to massive number
const newVault = await getVault();
console.log(newVault.balance); // 18446744073709551516 ❌
```

### Secure Pattern

```rust
pub fn subtract(ctx: Context<WithdrawSecure>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    
    // ✅ Returns None on underflow, triggering error
    vault.balance = vault.balance
        .checked_sub(amount)
        .ok_or(ErrorCode::InsufficientFunds)?;
    
    Ok(())
}
```

**Alternative: Saturating arithmetic**
```rust
// Clamps to 0 instead of failing (use cautiously)
vault.balance = vault.balance.saturating_sub(amount);
```

### Common Operations to Check

```rust
// ❌ Dangerous
let result = a + b;           // Can overflow
let result = a - b;           // Can underflow  
let result = a * b;           // Can overflow
let result = a / b;           // Can divide by zero

// ✅ Safe
let result = a.checked_add(b).ok_or(ErrorCode::Overflow)?;
let result = a.checked_sub(b).ok_or(ErrorCode::Underflow)?;
let result = a.checked_mul(b).ok_or(ErrorCode::Overflow)?;
let result = a.checked_div(b).ok_or(ErrorCode::DivisionByZero)?;
```

### Key Takeaways

✅ Always use `checked_*` methods for financial calculations  
✅ Test arithmetic edge cases (max values, zero, negative scenarios)  
✅ Consider using `saturating_*` for non-critical counters  
✅ Add explicit range validation before arithmetic when possible  

---

## Defense in Depth

### Layered Security Approach

Don't rely on a single protection mechanism. Combine multiple checks:

```rust
#[derive(Accounts)]
pub struct SecureWithdraw<'info> {
    #[account(
        mut,
        seeds = [b"vault", authority.key().as_ref()],  // ✅ PDA verification
        bump,
        has_one = authority,  // ✅ Owner check
    )]
    pub vault: Account<'info, Vault>,
    pub authority: Signer<'info>,  // ✅ Signature required
}

pub fn withdraw(ctx: Context<SecureWithdraw>, amount: u64) -> Result<()> {
    let vault = &mut ctx.accounts.vault;
    
    // ✅ Explicit remaining balance validation
    require!(vault.balance >= amount, ErrorCode::InsufficientFunds);
    
    // ✅ Safe arithmetic
    vault.balance = vault.balance
        .checked_sub(amount)
        .ok_or(ErrorCode::ArithmeticError)?;
    
    // ✅ Emit event for monitoring
    emit!(WithdrawEvent {
        vault: vault.key(),
        amount,
        remaining: vault.balance,
    });
    
    Ok(())
}
```

### Security Checklist

Before deploying, verify EVERY instruction has:

- [ ] Signer validation for authority operations
- [ ] Owner/authority checks for account modifications  
- [ ] PDA derivation verification for all PDAs
- [ ] Program ID validation for all CPIs
- [ ] Checked arithmetic for all calculations
- [ ] Input validation (ranges, bounds, special values)
- [ ] Proper error handling (no silent failures)
- [ ] Event emissions for critical operations
- [ ] Comprehensive tests including attack scenarios

---

## Framework-Specific Considerations

### Anchor

**Strengths**:
- Built-in account validation macros (`has_one`, `seeds`, `bump`)
- Type-safe account types (`Signer`, `Program`, `Account`)
- Automatic discriminator checks
- CPI helpers with safety checks

**Pitfalls**:
- `/// CHECK:` disables ALL validation - use sparingly
- Constraints are not automatic - you must add them
- Anchor doesn't prevent logic errors in your instruction code

### Pinocchio

**Strengths**:
- Ultra-thin abstraction, closer to raw Solana
- No hidden magic - explicit control
- Smaller program size

**Pitfalls**:
- Manual validation for everything
- No automatic PDA verification
- More boilerplate for common patterns
- Easier to forget critical checks

**When to use which**:
- **Anchor**: Most applications, especially when security > size
- **Pinocchio**: Performance-critical programs, experienced developers who need fine-grained control

---

## Conclusion

Solana security is about **explicit validation** at every layer:

1. **Identity**: Verify signers with `Signer<'info>`
2. **Ownership**: Check account owners match expected authorities
3. **Derivation**: Validate PDAs with `seeds` + `bump`
4. **Trust**: Verify program IDs before CPIs
5. **Math**: Use `checked_*` arithmetic always
6. **State**: Validate full account state, not just individual fields

Remember: **Frameworks provide tools, not automatic security.** You must understand what each protection does and apply them correctly.

---

## Additional Resources

- [Anchor Security Guidelines](https://www.anchor-lang.com/docs/security)
- [Sealevel Attacks Repository](https://github.com/coral-xyz/sealevel-attacks)
- [Neodyme Security Workshop](https://workshop.neodyme.io/)
- [Solana Cookbook](https://solanacookbook.com/references/programs.html)
- [Sec3 Security Best Practices](https://blog.sec3.dev/)

---

**Security is not a feature—it's a requirement.** Build safe, verify twice, deploy once.
