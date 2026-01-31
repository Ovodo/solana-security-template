# Missing Owner Check

**Severity**: 🔴 High | **Category**: Authorization | **Frameworks**: Anchor, Pinocchio

## What It Is

Programs modify account data without verifying the signer is the legitimate owner of that specific account. Even with signature validation, attackers can modify other users' accounts.

## Why It Happens

Accounts can have identical structures but different owners. Simply checking signatures isn't enough—you must verify the signer owns the specific account being modified.

## Attack: Attacker signs transaction → passes victim's account → modifies victim's data

## Code Examples

**Vulnerable (Anchor)**: [`programs/anchor/src/vulnerable/missing_owner_check.rs`](../../programs/anchor/src/vulnerable/missing_owner_check.rs)
- No authority field in account struct
- No ownership validation

**Secure (Anchor)**: [`programs/anchor/src/secure/missing_owner_check.rs`](../../programs/anchor/src/secure/missing_owner_check.rs)  
- Uses `has_one = authority` constraint
- Automatically validates ownership

**Vulnerable (Pinocchio)**: [`programs/pinocchio/src/vulnerable/missing_owner_check.rs`](../../programs/pinocchio/src/vulnerable/missing_owner_check.rs)
- Has signer check but no owner verification

**Secure (Pinocchio)**: [`programs/pinocchio/src/secure/missing_owner_check.rs`](../../programs/pinocchio/src/secure/missing_owner_check.rs)
- Validates program ownership
- Compares stored owner with authority

**Tests**: [`tests/anchor/owner_check.ts`](../../tests/anchor/owner_check.ts)

## The Fix

**Anchor**: Use `has_one = authority` constraint or `require!(config.owner == authority.key())`  
**Pinocchio**: Compare stored owner with authority pubkey before modifying  
**Both**: Always validate ownership before state changes

## Prevention Checklist

- [ ] Use `has_one` constraint for accounts with owner fields
- [ ] Add `require!()` checks: `config.owner == authority.key()`
- [ ] Test attacker modifying victim's account
- [ ] Store owner/authority field in account data

## Related

- [Missing Signer Validation](./missing_signer.md)
- [Anchor Constraints](https://www.anchor-lang.com/docs/account-constraints)
- [Sealevel Attacks](https://github.com/coral-xyz/sealevel-attacks)
