# pop3d

**Architectural layer:** Application Binary (Layer 1)  
**Workspace path:** `apps/pop3d/`  
**Status:** Implemented

Composition root for the standalone POP3 daemon (default Port 995).

---

## Responsibility & Public API

**Primary exports / interface:** CLI: `pop3d [--config <PATH>] [--port <PORT>]`

See `src/` for full rustdoc documentation and the companion guide: [docs/00_start_here/quickstart.md](../../docs/00_start_here/quickstart.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `anyhow`, `async-trait`, `tokio`, `clap`, `tracing`, `secrecy`, `meghaduta-config`, `meghaduta-telemetry`, `meghaduta-networking`, `meghaduta-security`, `meghaduta-domain`, `meghaduta-pop3`, `meghaduta-storage-maildir`
- **MUST NOT depend on:** library crates must never depend on `apps/*`

---

## Invariants

- Warns loudly if TLS certificates are absent; holds exclusive per-user `Pop3LockManager` locks.

---

## Testing

```sh
cargo test -p pop3d
```

---

## RFC & Architecture References

- **RFCs:** RFC 1939, RFC 2449, RFC 8314
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
