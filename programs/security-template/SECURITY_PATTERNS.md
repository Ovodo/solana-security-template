# Security Patterns

This document summarizes the security patterns used in the examples.

- Missing signer validation — use `Signer` in account structs.
- Missing owner check — validate ownership with `require!` or explicit comparison.
- Unsafe PDA handling — use `seeds` + `bump` to enforce PDAs.
- Unchecked CPI — use `invoke_signed` with correct signer seeds.
- Integer overflow/underflow — use `checked_add`/`checked_sub`.
