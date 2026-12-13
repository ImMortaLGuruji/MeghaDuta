# meghaduta-security

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-security/`

Platform cryptographic policies, Argon2id password hashing, and secret zeroization.

---

## Responsibility

Platform cryptographic policies, Argon2id password hashing, and secret zeroization.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `mail/*, protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Cryptographic secrets MUST be wrapped in secrecy::SecretBox/SecretString and zeroized on drop.
- Weak ciphers (RC4, 3DES, MD5) MUST NOT be permitted.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-security
```
