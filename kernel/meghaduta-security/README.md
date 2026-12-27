# meghaduta-security

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-security/`  
**Status:** Implemented

Platform security primitives: Argon2id `PasswordManager`, timing-equalized `FileAuthVerifier`, `CryptoPolicy`, `constant_time_eq`, `wipe_bytes`, and `secrecy` re-exports.

---

## Responsibility & Public API

**Primary exports / interface:** `CryptoPolicy`, `TlsProtocolVersion`, `PasswordManager`, `AuthVerifier`, `FileAuthVerifier`, `Secret<T>`, `ProtectedString`, `constant_time_eq`, `wipe_bytes`, `SecurityError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 07 - TLS, Crypto & Secrets](../../docs/handbook/part3_security/ch07_transport_crypto_and_secrets.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `argon2`, `secrecy`, `zeroize`, `async-trait`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Secrets use `SecretString`/`SecretBox<T>` and are redacted from debug output.
- Weak ciphers (`RC4`, `3DES`, `DES`, `MD5`, `NULL`, `EXPORT`) are rejected.
- `FileAuthVerifier::verify` executes a dummy Argon2id check for unknown users to equalize timing.
- `upsert_user_file` writes atomically via temp file + `sync_all` + `rename`.

---

## Testing

```sh
cargo test -p meghaduta-security
```

---

## RFC & Architecture References

- **RFCs:** RFC 9106 (Argon2id), RFC 8314
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
