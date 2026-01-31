# Missing Signer Validation

**Severity**: 🔴 Critical | **Category**: Authorization | **Frameworks**: Anchor, Pinocchio

## What It Is

Programs accept accounts for authorization without verifying the transaction was signed by that account's owner. Attackers can impersonate any user by passing their public key.

## Why It Happens

Solana doesn't auto-authenticate like Ethereum's `msg.sender`. You must explicitly check signatures. In Anchor, using `AccountInfo<'info>` instead of `Signer<'info>` disables validation.

## Attack: Pass victim's pubkey → instruction succeeds without their signature

## Code Examples

**Vulnerable (Anchor)**: [`programs/anchor/src/vulnerable/missing_signer.rs`](../../programs/anchor/src/vulnerable/missing_signer.rs)
- Uses `AccountInfo<'info>` instead of `Signer<'info>`
- No signature verification

**Secure (Anchor)**: [`programs/anchor/src/secure/missing_signer.rs`](../../programs/anchor/src/secure/missing_signer.rs)  
- Uses `Signer<'info>` to enforce signature
- Adds checked arithmetic

**Vulnerable (Pinocchio)**: [`programs/pinocchio/src/vulnerable/missing_signer.rs`](../../programs/pinocchio/src/vulnerable/missing_signer.rs)
- Accepts any account without `is_signer()` check

**Secure (Pinocchio)**: [`programs/pinocchio/src/secure/missing_signer.rs`](../../programs/pinocchio/src/secure/missing_signer.rs)
- Calls `is_signer()` before proceeding
- Validates authority matches owner

**Tests**: [`tests/anchor/missing_signer.ts`](../../tests/anchor/missing_signer.ts)

## The Fix

**Anchor**: Use `Signer<'info>` instead of `AccountInfo<'info>`  
**Pinocchio**: Call `authority.is_signer()` and return error if false  
**Both**: Add explicit owner checks with `require!()` or comparisons

## Prevention Checklist

- [ ] Use `Signer<'info>` for authority accounts (Anchor)
- [ ] Call `is_signer()` before processing (Pinocchio)
- [ ] Add owner validation: `require!(vault.owner == authority.key())`
- [ ] Test with non-signing accounts to verify rejection

## Related

- [Missing Owner Check](./missing_owner_check.md)
- [Anchor Security](https://www.anchor-lang.com/docs/security)
- [Sealevel Attacks: Signer Check](https://github.com/coral-xyz/sealevel-attacks)
