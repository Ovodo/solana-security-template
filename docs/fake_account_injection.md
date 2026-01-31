# Fake Account Injection: Anchor vs Pinocchio

> **Vulnerability**: Accepting accounts without PDA derivation verification

## Story Recap

An impostor claims to be Father's Son but isn't derived from Father's key. The Bank should verify the PDA derivation.

---

## Anchor Implementation

### Vulnerable

```rust
#[derive(Accounts)]
pub struct AccessSonVulnerable<'info> {
    #[account(mut)]
    pub son: Account<'info, Son>,  // ❌ Any Son account accepted
    pub father: Signer<'info>,
}
```

### Secure

```rust
#[derive(Accounts)]
pub struct AccessSonSecure<'info> {
    #[account(
        mut,
        seeds = [b"son", father.key().as_ref()],  // ✅ PDA derivation
        bump,                                       // ✅ Bump validation
        constraint = son.father == father.key()    // ✅ Data validation
    )]
    pub son: Account<'info, Son>,
    pub father: Signer<'info>,
}
```

**Key Protection**: `seeds` + `bump` constraints verify the account is at the expected PDA address.

---

## Pinocchio Implementation

### Vulnerable

```rust
pub fn access_son_account(
    _father: &AccountView,
    son_account: &AccountView,
) -> ProgramResult {
    // ❌ No PDA verification - any account accepted!
    let son_data = son_account.try_borrow()?.to_vec();
    let _son = Son::from_bytes(&son_data)?;
    Ok(())
}
```

### Secure

```rust
pub fn access_son_account(
    program_id: &Address,
    father: &AccountView,
    son_account: &AccountView,
) -> ProgramResult {
    // ✅ Re-derive PDA and verify address matches
    let mut found_pda = false;
    for bump in (0..=255u8).rev() {
        let seeds = &[
            Son::SEED_PREFIX,
            father.address().as_array().as_slice(),
            &[bump],
        ];
        let derived = pinocchio_pubkey::derive_address(seeds, None, program_id.as_array());
        
        if son_account.address().as_array() == &derived {
            found_pda = true;
            break;
        }
    }
    
    if !found_pda {
        return Err(ProgramError::InvalidSeeds);
    }
    
    Ok(())
}
```

---

## Comparison

| Aspect | Anchor | Pinocchio |
|--------|--------|-----------|
| **Defense** | `seeds = [...]` + `bump` | Manual `derive_address` loop |
| **Bump Finding** | Automatic | Manual iteration 255→0 |
| **Code Complexity** | Declarative (1 line) | Imperative (~15 lines) |
| **Performance** | Optimized by Anchor | Raw loop per call |
| **Error Type** | `ConstraintSeeds` | Custom `InvalidSeeds` |

## Key Takeaway

- **Anchor**: Seeds/bump constraints make PDA verification declarative and automatic
- **Pinocchio**: Must manually implement PDA derivation loop with `pinocchio_pubkey::derive_address`

The Pinocchio implementation is significantly more verbose and error-prone, requiring manual bump iteration that Anchor handles automatically.
