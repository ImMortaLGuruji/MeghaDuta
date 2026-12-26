# imapd

**Architectural layer:** Application Binary (Layer 1)  
**Workspace path:** `apps/imapd/`  
**Status:** Implemented

Composition root for the standalone IMAP4rev2 + `IDLE` daemon (default Port 993).

---

## Responsibility & Public API

**Primary exports / interface:** CLI: `imapd [--config <PATH>] [--port <PORT>]`

See `src/` for full rustdoc documentation and the companion guide: [docs/00_start_here/quickstart.md](../../docs/00_start_here/quickstart.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `anyhow`, `async-trait`, `tokio`, `clap`, `tracing`, `secrecy`, `meghaduta-config`, `meghaduta-events`, `meghaduta-telemetry`, `meghaduta-networking`, `meghaduta-security`, `meghaduta-domain`, `meghaduta-imap`, `meghaduta-storage-maildir`
- **MUST NOT depend on:** library crates must never depend on `apps/*`

---

## Invariants

- Warns loudly if TLS certificates are absent; defaults to `DenyAllAuthVerifier` when `users_path` is unset.

---

## Testing

```sh
cargo test -p imapd
```

---

## RFC & Architecture References

- **RFCs:** RFC 9051, RFC 2177, RFC 8314
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
