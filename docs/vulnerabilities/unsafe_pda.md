# Unsafe PDA Handling

**Severity**: 🔴 Critical | **Category**: Account Validation | **Frameworks**: Anchor, Pinocchio

## What It Is

Programs accept PDA accounts without verifying they were derived from the expected seeds and program ID. Attackers pass fake accounts with identical structures but different derivations.

## Why It Happens

PDAs are deterministic addresses, but two accounts can have identical data structures with different derivation seeds. Without verification, any account matching the structure is accepted.

## Attack: Create fake account with correct structure → pass as legitimate PDA → bypass authorization

**Real Example**: Wormhole Bridge ($320M) - incomplete PDA verification

## Code Examples

**Vulnerable (Anchor)**: [`programs/anchor/src/vulnerable/unsafe_pda.rs`](../../programs/anchor/src/vulnerable/unsafe_pda.rs)
- Accepts any Vault account without PDA validation

**Secure (Anchor)**: [`programs/anchor/src/secure/unsafe_pda.rs`](../../programs/anchor/src/secure/unsafe_pda.rs)
- Uses `seeds` and `bump` constraints to validate derivation

**Vulnerable (Pinocchio)**: [`programs/pinocchio/src/vulnerable/unsafe_pda.rs`](../../programs/pinocchio/src/vulnerable/unsafe_pda.rs)
- No PDA derivation check

**Secure (Pinocchio)**: [`programs/pinocchio/src/secure/unsafe_pda.rs`](../../programs/pinocchio/src/secure/unsafe_pda.rs)
- Manually derives expected PDA and compares addresses

**Tests**: [`tests/anchor/unsafe_pda.ts`](../../tests/anchor/unsafe_pda.ts)

## The Fix

**Anchor**: Use `seeds = [...]` and `bump` constraints on PDA accounts  
**Pinocchio**: Manually derive PDA with `find_program_address()` and compare  
**Both**: Include user-specific data in seeds, verify program ownership

## Prevention Checklist

- [ ] Use `seeds` + `bump` for all PDA accounts
- [ ] Include user pubkey or unique identifier in seeds
- [ ] Verify `account.owner == program_id`
- [ ] Test with fake accounts having correct structure

## Related

- [Missing Signer Validation](./missing_signer.md)
- [Solana Cookbook: PDAs](https://solanacookbook.com/core-concepts/pdas.html)
- [Anchor PDA Constraints](https://www.anchor-lang.com/docs/account-constraints#seeds-and-bump)
