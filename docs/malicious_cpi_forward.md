# Malicious CPI Forward: Anchor vs Pinocchio

> **Vulnerability**: Forwarding calls to user-supplied programs without validation

## Story Recap

Bank forwards Father's authority to another program. If that program is malicious, it can steal everything.

---

## Anchor Implementation

### Vulnerable

```rust
#[derive(Accounts)]
pub struct UnsafeCpiVulnerable<'info> {
    /// CHECK: ❌ User controls this - no validation!
    pub target_program: AccountInfo<'info>,
    pub authority: Signer<'info>,
}

pub fn forward(ctx: Context<UnsafeCpiVulnerable>) -> Result<()> {
    // ❌ Invokes whatever program user provides
    invoke(&instruction, &[ctx.accounts.authority.to_account_info()])?;
    Ok(())
}
```

### Secure

```rust
// Using typed Program<T>
#[derive(Accounts)]
pub struct SafeCpi<'info> {
    pub system_program: Program<'info, System>,  // ✅ Type-checked
    pub token_program: Program<'info, Token>,    // ✅ Type-checked
}

// Or with explicit whitelist
const TRUSTED_PROGRAM: Pubkey = pubkey!("Trusted111...");

pub fn forward(ctx: Context<CpiSecure>) -> Result<()> {
    require!(
        ctx.accounts.target.key() == TRUSTED_PROGRAM,
        CustomError::UntrustedProgram
    );
    invoke(&instruction, &accounts)?;
    Ok(())
}
```

---

## Pinocchio Implementation

### Vulnerable

```rust
pub fn forward_cpi(
    target_program: &AccountView,
    instruction_data: &[u8],
) -> ProgramResult {
    // ❌ No validation - calls any program!
    log!("VULNERABLE: Forwarding to unverified program!");
    Ok(())
}
```

### Secure

```rust
const SYSTEM_PROGRAM_ID: [u8; 32] = [0; 32]; // Real System Program ID

pub fn forward_cpi(
    target_program: &AccountView,
    instruction_data: &[u8],
    trusted_programs: &[Address],
) -> ProgramResult {
    // ✅ Whitelist check
    let is_trusted = trusted_programs
        .iter()
        .any(|id| target_program.address() == id);
    
    if !is_trusted {
        log!("SECURE: Rejecting untrusted program!");
        return Err(ProgramError::IncorrectProgramId);
    }
    
    // Now safe to invoke
    Ok(())
}
```

---

## Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Type-safe programs** | `Program<'info, T>` | Not available |
| **Whitelist check** | `require!` macro | Manual comparison |
| **Known programs** | Auto-validated types | Must store/compare bytes |
| **CPI helper** | `CpiContext` | Raw `invoke()` |

## Key Takeaway

- **Anchor**: `Program<'info, T>` provides compile-time type safety for known programs (System, Token, etc.)
- **Pinocchio**: Must manually maintain whitelists and compare program addresses as raw bytes

Anchor's typed program accounts eliminate an entire class of CPI bugs by making it impossible to pass the wrong program type where a specific one is expected.

## Safe CPI Patterns

```rust
// Anchor: Type-checked programs
pub system_program: Program<'info, System>,
pub token_program: Program<'info, Token>,

// Pinocchio: Manual whitelist
const ALLOWED: &[[u8; 32]] = &[SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID];
if !ALLOWED.contains(target.address().as_array()) {
    return Err(ProgramError::IncorrectProgramId);
}
```
