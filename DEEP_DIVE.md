# Deep Dive: The Father-Son-Bank Security Story

> **A storytelling approach to understanding and preventing Solana vulnerabilities**

## The Story

Imagine a traditional banking scenario:
- **Father** 👨 — The authority who must authorize all transactions
- **Son** 👦 — A derived account (PDA) that belongs to the Father
- **Bank** 🏦 — The Solana program that processes transactions
- **Treasury** 💰 — The vault holding funds

Every security vulnerability in Solana maps to a failure in this story's trust model.

---

## Table of Contents
1. [The Story's Security Model](#the-storys-security-model)
2. [Unsigned Allowance Claim](#1-unsigned-allowance-claim-missing-signer)
3. [Treasury Takeover](#2-treasury-takeover-missing-owner-check)
4. [Fake Account Injection](#3-fake-account-injection-unsafe-pda)
5. [Allowance Overflow](#4-allowance-overflow-integer-overflow)
6. [Malicious CPI Forward](#5-malicious-cpi-forward-unsafe-cpi)
7. [Twin Account Fraud](#6-twin-account-fraud-duplicate-accounts)
8. [Defense in Depth](#defense-in-depth)
9. [Anchor vs Pinocchio](#anchor-vs-pinocchio)
10. [Quick Reference](#quick-reference)

---

## The Story's Security Model

### Character Mapping

| Story Element | Solana Concept | Security Role |
|---------------|----------------|---------------|
| 👨 Father | Signer/Authority | Must authorize all sensitive operations |
| 👦 Son | PDA Account | Derived from Father, owned by program |
| 🏦 Bank | Solana Program | Validates and processes all requests |
| 💰 Treasury | Vault Account | Stores value, has an owner field |
| 📝 Allowance | Token Balance | Value that can be manipulated |

### Why Vulnerabilities Exist

Most Solana exploits happen when the **Bank** (program) fails to verify:
- ❌ "Is this really the Father?" (Missing Signer)
- ❌ "Does this Father own this Treasury?" (Missing Owner Check)
- ❌ "Is this really the Father's Son?" (Unsafe PDA)
- ❌ "Is this math safe?" (Integer Overflow)
- ❌ "Can I trust this other Bank?" (Unsafe CPI)
- ❌ "Are these two different people?" (Duplicate Accounts)

---

## 1. Unsigned Allowance Claim (Missing Signer)

> 📄 **Anchor vs Pinocchio**: [docs/unsigned_allowance_claim.md](docs/unsigned_allowance_claim.md)

### 📖 README Summary

| Aspect | Details |
|--------|---------|
| **Vulnerability** | Anyone can claim funds without the Father's signature |
| **Story** | Stranger walks into Bank claiming "Father sent me" — Bank doesn't verify |
| **Impact** | Critical — Complete drainage of treasury funds |
| **Real Exploits** | Wormhole ($326M), multiple 2021 Solana exploits |
| **Fix** | Use `Signer<'info>` instead of `AccountInfo<'info>` |
| **Module** | `unsigned_allowance_claim.rs` |

### The Attack Story

> 🎭 **Scene**: A stranger walks into the Bank and says "The Father sent me to withdraw his money."
> 
> ❌ **Vulnerable Bank**: "Okay, here's the money!" (No ID check)
> 
> ✅ **Secure Bank**: "Show me the Father's signature first." (Requires Signer)

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct ClaimCheckVulnerable<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    /// CHECK: ❌ DANGEROUS - Anyone can pass any pubkey!
    pub father: AccountInfo<'info>,
    #[account(mut)]
    pub son: Account<'info, Son>,
}

pub fn claim(ctx: Context<ClaimCheckVulnerable>, amount: u64) -> Result<()> {
    // ❌ No signature verification - ANYONE can call this!
    ctx.accounts.treasury.balance -= amount;
    ctx.accounts.son.allowance += amount;
    Ok(())
}
```

**Attack**:
```typescript
// Attacker claims without Father's signature
await program.methods.claimCheckVulnerable(new BN(1000000))
    .accounts({
        treasury: victimTreasury,
        father: victimFatherPubkey,  // Just the pubkey, no signature!
        son: victimSon,
    })
    .rpc();  // ❌ Succeeds! Treasury drained!
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct ClaimCheckSecure<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    pub father: Signer<'info>,  // ✅ MUST sign the transaction
    #[account(
        mut,
        seeds = [b"son", father.key().as_ref()],
        bump,
        constraint = son.father == father.key() @ CustomError::NotFathersSon
    )]
    pub son: Account<'info, Son>,
}
```

### Key Defenses

✅ Use `Signer<'info>` for all authority accounts  
✅ Add `constraint` to verify relationships  
✅ Never use `/// CHECK:` for security-critical accounts  
✅ Combine with PDA verification for full protection

---

## 2. Treasury Takeover (Missing Owner Check)

> 📄 **Anchor vs Pinocchio**: [docs/treasury_takeover.md](docs/treasury_takeover.md)

### 📖 README Summary

| Aspect | Details |
|--------|---------|
| **Vulnerability** | Anyone can change treasury ownership without authorization |
| **Story** | Stranger tells Bank "Transfer this account to me" — Bank doesn't verify ownership |
| **Impact** | Critical — Complete account takeover |
| **Real Exploits** | Multiple DeFi protocol ownership hijacks |
| **Fix** | Verify `authority == account.owner` before mutations |
| **Module** | `treasury_takeover.rs` |

### The Attack Story

> 🎭 **Scene**: A stranger walks into the Bank and says "Transfer ownership of Account #123 to me."
> 
> ❌ **Vulnerable Bank**: "Sure, done!" (No ownership verification)
> 
> ✅ **Secure Bank**: "Only the current owner can authorize that. Are you the owner?"

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct TransferTreasuryVulnerable<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    pub new_owner: SystemAccount<'info>,
    // ❌ Missing: authority field and ownership check!
}

pub fn transfer(ctx: Context<TransferTreasuryVulnerable>) -> Result<()> {
    // ❌ ANYONE can change ANY treasury's owner!
    ctx.accounts.treasury.owner = ctx.accounts.new_owner.key();
    Ok(())
}
```

**Attack**:
```typescript
// Attacker hijacks victim's treasury
await program.methods.transferTreasuryVulnerable()
    .accounts({
        treasury: victimTreasury,
        newOwner: attackerPubkey,
    })
    .rpc();  // ❌ Attacker now owns victim's treasury!
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct TransferTreasurySecure<'info> {
    #[account(mut)]
    pub treasury: Account<'info, BankTreasury>,
    pub authority: Signer<'info>,  // ✅ Must sign
    pub new_owner: SystemAccount<'info>,
}

pub fn transfer(ctx: Context<TransferTreasurySecure>) -> Result<()> {
    // ✅ Verify the signer is the current owner
    require!(
        ctx.accounts.treasury.owner == ctx.accounts.authority.key(),
        CustomError::Unauthorized
    );
    
    ctx.accounts.treasury.owner = ctx.accounts.new_owner.key();
    Ok(())
}
```

**Alternative with `has_one`**:
```rust
#[derive(Accounts)]
pub struct TransferTreasurySecure<'info> {
    #[account(mut, has_one = owner)]  // ✅ Automatic check
    pub treasury: Account<'info, BankTreasury>,
    pub owner: Signer<'info>,  // Must match treasury.owner
    pub new_owner: SystemAccount<'info>,
}
```

### Key Defenses

✅ Always require signer for ownership changes  
✅ Verify `signer.key() == account.owner` explicitly  
✅ Use Anchor's `has_one` constraint when possible  
✅ Consider time-locks for critical ownership transfers

---

## 3. Fake Account Injection (Unsafe PDA)

> 📄 **Anchor vs Pinocchio**: [docs/fake_account_injection.md](docs/fake_account_injection.md)

### 📖 README Summary

| Aspect | Details |
|--------|---------|
| **Vulnerability** | Accepting any account without verifying PDA derivation |
| **Story** | Impostor claims to be Father's Son — Bank doesn't verify family ties |
| **Impact** | High — Unauthorized access to user-specific accounts |
| **Real Exploits** | Fake token accounts, spoofed user vaults |
| **Fix** | Use `seeds` + `bump` constraints to verify PDA derivation |
| **Module** | `fake_account_injection.rs` |

### The Attack Story

> 🎭 **Scene**: Someone walks into the Bank claiming "I am the Father's Son, give me access to the family account."
> 
> ❌ **Vulnerable Bank**: "You say you're a Son? Okay, access granted!" (No verification)
> 
> ✅ **Secure Bank**: "Let me verify your birth certificate (PDA derivation) matches the Father."

### Understanding PDAs

Program Derived Addresses (PDAs) are like **birth certificates**:
- Derived from: Program ID + Seeds (e.g., Father's pubkey)
- Deterministic: Same inputs always = same address
- **Only valid if you verify the derivation!**

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct AccessSonVulnerable<'info> {
    #[account(mut)]
    pub son: Account<'info, Son>,
    // ❌ No PDA verification! Any Son account is accepted!
}

pub fn access(ctx: Context<AccessSonVulnerable>) -> Result<()> {
    // ❌ Accepts ANY Son account, not verified to belong to caller
    ctx.accounts.son.allowance = 100;
    Ok(())
}
```

**Attack**:
```typescript
// Attacker creates a fake Son account
const fakeSon = await createFakeSonAccount();

// Modifies victim's Son account
await program.methods.accessSonVulnerable()
    .accounts({ son: victimSonPda })
    .rpc();  // ❌ Modifies victim's account!
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct AccessSonSecure<'info> {
    #[account(
        mut,
        seeds = [b"son", authority.key().as_ref()],  // ✅ Expected derivation
        bump,                                         // ✅ Validates PDA
        constraint = son.father == authority.key() @ CustomError::NotFathersSon
    )]
    pub son: Account<'info, Son>,
    pub authority: Signer<'info>,  // ✅ Must be the Father
}

pub fn access(ctx: Context<AccessSonSecure>) -> Result<()> {
    // ✅ Anchor verifies:
    // 1. son = PDA(program_id, ["son", authority.key()])
    // 2. son.father == authority.key()
    ctx.accounts.son.allowance = 100;
    Ok(())
}
```

### Key Defenses

✅ Always use `seeds` + `bump` for PDA accounts  
✅ Include user-specific data in seeds (authority pubkey)  
✅ Add `constraint` checks for additional data validation  
✅ PDAs are only secure when you verify their derivation  

---

## 4. Allowance Overflow (Integer Overflow)

> 📄 **Anchor vs Pinocchio**: [docs/allowance_overflow.md](docs/allowance_overflow.md)

### 📖 README Summary

| Aspect | Details |
|--------|---------|
| **Vulnerability** | Arithmetic wraps around instead of failing on overflow |
| **Story** | Son asks for more allowance than exists — numbers wrap to astronomical values |
| **Impact** | Critical — Infinite token minting, balance manipulation |
| **Real Exploits** | Token overflow attacks, balance inflation |
| **Fix** | Use `checked_add()`, `checked_sub()` instead of raw arithmetic |
| **Module** | `allowance_overflow.rs` |

### The Attack Story

> 🎭 **Scene**: Son's allowance is 100. He asks for 18,446,744,073,709,551,615 more.
> 
> ❌ **Vulnerable Bank**: Uses `wrapping_add` → 100 + MAX = 99 (wrapped!)
> 
> ✅ **Secure Bank**: Uses `checked_add` → "Error: Overflow detected!" (rejected)

### Why Rust's Defaults Are Dangerous

| Mode | Behavior on Overflow |
|------|---------------------|
| Debug | Panics (catches bugs) |
| **Release** | **Wraps silently** (exploitable!) |

Your tests pass in debug mode, but production uses release mode!

### Vulnerable Pattern

```rust
pub fn add_allowance(ctx: Context<AllowanceVulnerable>, amount: u64) -> Result<()> {
    let son = &mut ctx.accounts.son;
    
    // ❌ wrapping_add wraps on overflow!
    son.allowance = son.allowance.wrapping_add(amount);
    // Example: 1 + u64::MAX = 0 (wrapped!)
    
    Ok(())
}
```

**Attack**:
```typescript
// Son has allowance of 1
const hugeAmount = new BN("18446744073709551615"); // u64::MAX

await program.methods.addAllowanceVulnerable(hugeAmount)
    .accounts({ son: sonPda })
    .rpc();

// Allowance wrapped: 1 + MAX = 0 (or exploited for inflation)
```

### Secure Pattern

```rust
pub fn add_allowance(ctx: Context<AllowanceSecure>, amount: u64) -> Result<()> {
    let son = &mut ctx.accounts.son;
    
    // ✅ checked_add returns None on overflow
    son.allowance = son.allowance
        .checked_add(amount)
        .ok_or(CustomError::ArithmeticOverflow)?;
    
    Ok(())
}
```

### Safe Arithmetic Cheat Sheet

```rust
// ❌ DANGEROUS (wraps in release mode)
let result = a + b;
let result = a - b;
let result = a * b;

// ✅ SAFE (returns Option, fails on overflow)
let result = a.checked_add(b).ok_or(Error::Overflow)?;
let result = a.checked_sub(b).ok_or(Error::Underflow)?;
let result = a.checked_mul(b).ok_or(Error::Overflow)?;
let result = a.checked_div(b).ok_or(Error::DivByZero)?;

// ⚠️ USE CAREFULLY (clamps instead of failing)
let result = a.saturating_add(b);  // Clamps to MAX
let result = a.saturating_sub(b);  // Clamps to 0
```

### Key Defenses

✅ Always use `checked_*` for financial calculations  
✅ Test with maximum values (u64::MAX, 0, boundary cases)  
✅ Use `saturating_*` only for non-critical counters  
✅ Add explicit range validation before arithmetic  

---

## 5. Malicious CPI Forward (Unsafe CPI)

> 📄 **Anchor vs Pinocchio**: [docs/malicious_cpi_forward.md](docs/malicious_cpi_forward.md)

### 📖 README Summary

| Aspect | Details |
|--------|---------|
| **Vulnerability** | Calling user-supplied programs without validation |
| **Story** | Bank forwards Father's authorization to an untrusted third-party |
| **Impact** | Critical — Authority theft, wallet drainage |
| **Real Exploits** | Wallet drainer attacks via malicious program substitution |
| **Fix** | Whitelist trusted program IDs, use `Program<'info, T>` type |
| **Module** | `malicious_cpi_forward.rs` |

### The Attack Story

> 🎭 **Scene**: Father authorizes Bank to call another service on his behalf.
> 
> ❌ **Vulnerable Bank**: "I'll call whatever program you give me!" (No validation)
> 
> ✅ **Secure Bank**: "I only work with pre-approved partners on my whitelist."

### Why CPIs Are Dangerous

Cross-Program Invocations (CPIs) forward the caller's authority. If you call a malicious program with the Father's signer privileges, that program can:
- Drain all tokens
- Modify any owned accounts
- Act as the Father without consent

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct UnsafeCpiVulnerable<'info> {
    /// CHECK: ❌ User-supplied program - no validation!
    pub target_program: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

pub fn call(ctx: Context<UnsafeCpiVulnerable>) -> Result<()> {
    // ❌ Blindly calls whatever program the user provides!
    invoke(
        &some_instruction,
        &[ctx.accounts.authority.to_account_info()],
    )?;
    Ok(())
}
```

**Attack**:
```typescript
// Attacker passes malicious program that drains wallet
await program.methods.unsafeCpiVulnerable()
    .accounts({
        targetProgram: maliciousDrainerProgram,
        authority: victimWallet,
    })
    .signers([victimKeypair])  // Victim signs, thinking it's safe
    .rpc();  // ❌ Malicious program drains victim!
```

### Secure Pattern

```rust
// Define trusted programs
const TRUSTED_PROGRAM: Pubkey = pubkey!("TrustedProgram111111111111111111111111111");

#[derive(Accounts)]
pub struct UnsafeCpiSecure<'info> {
    /// CHECK: Validated in handler
    pub target_program: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

pub fn call(ctx: Context<UnsafeCpiSecure>) -> Result<()> {
    // ✅ Whitelist check - only allow trusted programs
    require!(
        ctx.accounts.target_program.key() == TRUSTED_PROGRAM,
        CustomError::Unauthorized
    );
    
    // Now safe to invoke
    invoke(&instruction, &accounts)?;
    Ok(())
}
```

**Better: Use Anchor's Program type**:
```rust
#[derive(Accounts)]
pub struct SafeCpi<'info> {
    pub system_program: Program<'info, System>,  // ✅ Type-checked!
    pub token_program: Program<'info, Token>,    // ✅ Type-checked!
}
```

### Key Defenses

✅ Use `Program<'info, T>` for known program types  
✅ Whitelist allowed program IDs for dynamic calls  
✅ Never forward signer authority to unknown programs  
✅ Verify CPI return data when applicable  

---

## 6. Twin Account Fraud (Duplicate Accounts)

> 📄 **Anchor vs Pinocchio**: [docs/twin_account_fraud.md](docs/twin_account_fraud.md)

### 📖 README Summary

| Aspect | Details |
|--------|---------|
| **Vulnerability** | Same account passed twice as different parameters |
| **Story** | Scammer presents as both sender AND receiver of a transfer |
| **Impact** | High — Balance manipulation, accounting errors |
| **Real Exploits** | Self-transfer exploits, double-counting attacks |
| **Fix** | Add `constraint = from.key() != to.key()` |
| **Module** | `twin_account_fraud.rs` |

### The Attack Story

> 🎭 **Scene**: Someone asks to transfer money from Account A to Account B.
> 
> ❌ **Vulnerable Bank**: Accepts A and B without checking if they're the same account
> 
> ✅ **Secure Bank**: "Wait, A and B are the same account. That's fraud!"

### Why Duplicate Accounts Are Dangerous

When the same account is passed twice:
1. Subtract from `from_son.allowance` (e.g., 1000 - 500 = 500)
2. Add to `to_son.allowance` (same account! 500 + 500 = 1000)
3. Net effect: No change, or worse — exploitation depending on order

### Vulnerable Pattern

```rust
#[derive(Accounts)]
pub struct TransferAllowanceVulnerable<'info> {
    #[account(mut)]
    pub from_son: Account<'info, Son>,
    #[account(mut)]
    pub to_son: Account<'info, Son>,
    // ❌ No check if from_son == to_son!
}

pub fn transfer_allowance(ctx: Context<TransferAllowanceVulnerable>, amount: u64) -> Result<()> {
    let from_son = &mut ctx.accounts.from_son;
    let to_son = &mut ctx.accounts.to_son;
    
    // If same account: subtract then add = no change (or exploited)
    from_son.allowance = from_son.allowance.saturating_sub(amount);
    to_son.allowance = to_son.allowance.saturating_add(amount);
    
    Ok(())
}
```

**Attack**:
```typescript
// Pass same account as both from and to
await program.methods.transferAllowanceVulnerable(new BN(500))
    .accounts({
        fromSon: sonPda,
        toSon: sonPda,  // ❌ Same account!
    })
    .rpc();

// Result: Balance manipulation depending on Anchor's reload behavior
```

### Secure Pattern

```rust
#[derive(Accounts)]
pub struct TransferAllowanceSecure<'info> {
    #[account(
        mut,
        constraint = from_son.key() != to_son.key() @ CustomError::DuplicateAccounts
    )]
    pub from_son: Account<'info, Son>,
    #[account(mut)]
    pub to_son: Account<'info, Son>,
    pub authority: Signer<'info>,
}

pub fn transfer_allowance(ctx: Context<TransferAllowanceSecure>, amount: u64) -> Result<()> {
    // ✅ Anchor rejects if from_son.key() == to_son.key()
    let from_son = &mut ctx.accounts.from_son;
    let to_son = &mut ctx.accounts.to_son;
    
    from_son.allowance = from_son.allowance
        .checked_sub(amount)
        .ok_or(CustomError::InsufficientFunds)?;
    to_son.allowance = to_son.allowance
        .checked_add(amount)
        .ok_or(CustomError::ArithmeticOverflow)?;
    
    Ok(())
}
```

### Key Defenses

✅ Always check `account_a.key() != account_b.key()` for transfers  
✅ Use Anchor's `constraint` macro for declarative checks  
✅ Be suspicious of any instruction taking multiple mutable accounts  
✅ Consider the order of operations when same account is possible

---

## Defense in Depth

### The Complete Security Story

A fully secure instruction combines ALL protections:

```rust
#[derive(Accounts)]
pub struct SecureTransfer<'info> {
    #[account(
        mut,
        seeds = [b"son", from_authority.key().as_ref()],  // ✅ PDA verified
        bump,
        constraint = from_son.father == from_authority.key() @ CustomError::NotFathersSon,
        constraint = from_son.key() != to_son.key() @ CustomError::DuplicateAccounts  // ✅ No duplicates
    )]
    pub from_son: Account<'info, Son>,
    
    #[account(mut)]
    pub to_son: Account<'info, Son>,
    
    pub from_authority: Signer<'info>,  // ✅ Must sign
}

pub fn transfer(ctx: Context<SecureTransfer>, amount: u64) -> Result<()> {
    let from = &mut ctx.accounts.from_son;
    let to = &mut ctx.accounts.to_son;
    
    // ✅ Safe arithmetic
    from.allowance = from.allowance
        .checked_sub(amount)
        .ok_or(CustomError::InsufficientFunds)?;
    to.allowance = to.allowance
        .checked_add(amount)
        .ok_or(CustomError::ArithmeticOverflow)?;
    
    // ✅ Emit event for monitoring
    emit!(TransferEvent {
        from: from.key(),
        to: to.key(),
        amount,
    });
    
    Ok(())
}
```

### Security Checklist per Instruction

| Check | Question | Fix |
|-------|----------|-----|
| ✅ Signer | Who can call this? | `Signer<'info>` |
| ✅ Owner | Does caller own the account? | `has_one` or `require!` |
| ✅ PDA | Is this the correct derived account? | `seeds` + `bump` |
| ✅ Duplicates | Are any accounts the same? | `constraint = a.key() != b.key()` |
| ✅ Arithmetic | Can values overflow/underflow? | `checked_*` methods |
| ✅ CPI | Are called programs trusted? | `Program<'info, T>` or whitelist |

---

## Anchor vs Pinocchio

This repository implements all 6 security patterns in **both** Anchor and Pinocchio, demonstrating how defenses differ between high-level and low-level frameworks.

### Framework Philosophy

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Abstraction** | High-level, declarative | Low-level, imperative |
| **Validation** | Account struct constraints | Manual runtime checks |
| **Boilerplate** | Minimal | Significant |
| **Safety** | Type-enforced at compile time | Developer responsibility |
| **Performance** | Small overhead | Maximum efficiency |

### Pattern Comparison Docs

Each vulnerability has a detailed Anchor vs Pinocchio comparison:

| Pattern | Comparison Doc |
|---------|---------------|
| Missing Signer | [docs/unsigned_allowance_claim.md](docs/unsigned_allowance_claim.md) |
| Missing Owner | [docs/treasury_takeover.md](docs/treasury_takeover.md) |
| Unsafe PDA | [docs/fake_account_injection.md](docs/fake_account_injection.md) |
| Integer Overflow | [docs/allowance_overflow.md](docs/allowance_overflow.md) |
| Unsafe CPI | [docs/malicious_cpi_forward.md](docs/malicious_cpi_forward.md) |
| Duplicate Accounts | [docs/twin_account_fraud.md](docs/twin_account_fraud.md) |

### Key Differences

**Signer Checks**
- Anchor: `Signer<'info>` enforces at type level
- Pinocchio: Must call `is_signer()` manually

**Owner Verification**
- Anchor: `Account<T>` auto-verifies program ownership
- Pinocchio: Must compare `account.owner()` vs `program_id`

**PDA Derivation**
- Anchor: `seeds = [...], bump` declares expected PDA
- Pinocchio: Manual `derive_address` loop (255→0)

**Safe Arithmetic**
- Both: Use Rust `checked_*` methods (framework-agnostic)

**CPI Safety**
- Anchor: `Program<'info, T>` provides typed program accounts
- Pinocchio: Manual whitelist against raw bytes

### Running Tests

```bash
# Anchor tests (16 TypeScript tests)
anchor test --program-name security_template

# Pinocchio tests (16 Rust tests)
cd programs/pinocchio && cargo test
```

---

## Quick Reference

### All 6 Vulnerabilities at a Glance

| # | Name | Story | Vulnerable | Secure |
|---|------|-------|------------|--------|
| 1 | **Unsigned Claim** | Stranger claims without ID | `AccountInfo` | `Signer<'info>` |
| 2 | **Treasury Takeover** | Anyone changes owner | No authority check | `require!(owner == signer)` |
| 3 | **Fake Injection** | Impostor Son | No PDA check | `seeds` + `bump` |
| 4 | **Allowance Overflow** | Huge amount wraps | `wrapping_add` | `checked_add` |
| 5 | **Malicious CPI** | Forward to evil program | Any `AccountInfo` | `Program<T>` or whitelist |
| 6 | **Twin Fraud** | Same account twice | No duplicate check | `a.key() != b.key()` |

### Error Definitions

```rust
#[error_code]
pub enum CustomError {
    #[msg("Insufficient funds")]
    InsufficientFunds,

    #[msg("Unauthorized")]
    Unauthorized,

    #[msg("Arithmetic overflow")]
    ArithmeticOverflow,

    #[msg("This is not the Father's Son")]
    NotFathersSon,

    #[msg("Duplicate accounts not allowed")]
    DuplicateAccounts,
}
```

---

## Running the Examples

```bash
# Build both programs
anchor build

# Run Anchor tests (TypeScript, 16 tests)
anchor test --program-name security_template

# Run Pinocchio tests (Rust, 16 tests)
cd programs/pinocchio && cargo test

# Expected output - Anchor:
#   Father-Son-Bank Security Story
#     1. Missing Signer Check       (3 tests)
#     2. Missing Owner Check        (2 tests)
#     3. Unsafe PDA                 (3 tests)
#     4. Integer Overflow           (3 tests)
#     5. Unsafe CPI                 (2 tests)
#     6. Twin Account Fraud         (3 tests)
#   16 passing

# Expected output - Pinocchio:
#   unsigned_allowance_claim: 3 passed
#   treasury_takeover: 4 passed
#   fake_account_injection: 3 passed
#   allowance_overflow: 3 passed
#   twin_account_fraud: 3 passed
#   16 passed
```

---

## Additional Resources

- [Anchor Security Guidelines](https://www.anchor-lang.com/docs/security)
- [Sealevel Attacks Repository](https://github.com/coral-xyz/sealevel-attacks)
- [Neodyme Security Workshop](https://workshop.neodyme.io/)
- [Solana Cookbook](https://solanacookbook.com/references/programs.html)

---

**Remember**: The Bank's job is to verify everything. Never trust, always verify.

> 👨 Father must sign → 👦 Son must be verified → 🏦 Bank must check everything → 💰 Treasury stays safe
