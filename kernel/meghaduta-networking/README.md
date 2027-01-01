# meghaduta-networking

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-networking/`  
**Status:** Implemented

Async TCP listener (`NetworkListener`), RAII global/per-IP `ConnectionLimiter`, and `rustls` `TlsConfig` (TLS 1.2+ only; PKCS#8, PKCS#1, and SEC1 PEM keys).

---

## Responsibility & Public API

**Primary exports / interface:** `NetworkListener`, `ConnectionLimiter`, `ConnectionPermit`, `TlsConfig`, `NetworkingError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 07 - TLS, Crypto & Secrets](../../docs/handbook/part3_security/ch07_transport_crypto_and_secrets.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `rustls`, `rustls-pki-types`, `tokio-rustls`, `tracing`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Only TLS 1.2 and TLS 1.3 are enabled via `rustls` (ADR-011).
- `ConnectionPermit` releases global and per-IP slots automatically on drop.

---

## Testing

```sh
cargo test -p meghaduta-networking
```

---

## RFC & Architecture References

- **RFCs:** RFC 8314 (TLS 1.2+/1.3)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
