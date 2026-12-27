# smtpd

**Architectural layer:** Application Binary (Layer 1)  
**Workspace path:** `apps/smtpd/`  
**Status:** Implemented

Composition root for the standalone SMTP relay (Port 25) and submission (Ports 587/465) daemon, wiring `DmarcProcessor::with_verifier` (`RingDkimVerifier`), `MaildirMailRepository`, `FilesystemQueueStorage` / `SqliteQueueStorage`, and `HickoryDnsResolver`.

---

## Responsibility & Public API

**Primary exports / interface:** CLI: `smtpd [--config <PATH>] [--port-relay <PORT>] [--port-submission <PORT>] [--port-submissions <PORT>]`

See `src/` for full rustdoc documentation and the companion guide: [docs/00_start_here/quickstart.md](../../docs/00_start_here/quickstart.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `anyhow`, `async-trait`, `tokio`, `clap`, `tracing`, `meghaduta-config`, `meghaduta-telemetry`, `meghaduta-networking`, `meghaduta-security`, `meghaduta-domain`, `meghaduta-queue`, `meghaduta-smtp`, `meghaduta-storage-maildir`, `meghaduta-storage-sqlite`, `meghaduta-dns-hickory`
- **MUST NOT depend on:** library crates must never depend on `apps/*`

---

## Invariants

- Warns loudly when TLS certificates or `users_path` are absent.
- Enforces `server.local_domains` on Port 25 to prevent open relay.

---

## Testing

```sh
cargo test -p smtpd
```

---

## RFC & Architecture References

- **RFCs:** RFC 5321, RFC 6409, RFC 3207, RFC 8314
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
