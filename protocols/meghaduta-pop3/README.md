# meghaduta-pop3

**Architectural layer:** Protocol Ingress (Layer 2)  
**Workspace path:** `protocols/meghaduta-pop3/`  
**Status:** Implemented (in-process + optional cross-process SQLite lease locks; `STLS` planned)

RFC 1939/2449 POP3 server state machine (`Authorization` → `Transaction` → `Update`), exclusive per-user `Pop3LockManager`, buffered dot-stuffed `RETR`, and `DELE` commit on `QUIT` only.

---

## Responsibility & Public API

**Primary exports / interface:** `Pop3Server`, `Pop3Session`, `Pop3Config`, `Pop3Codec`, `Pop3Command`, `Pop3LockManager`, `Pop3LockGuard`, `Pop3Error`

See `src/` for full rustdoc documentation and the companion guide: [Ch 06 - IMAP4rev2, IDLE & POP3](../../docs/handbook/part2_protocols/ch06_imap_idle_and_pop3.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `tokio-util`, `bytes`, `tracing`, `secrecy`, `uuid`, `meghaduta-domain`, `meghaduta-mailbox`, `meghaduta-networking`, `meghaduta-security`
- **MUST NOT depend on:** `meghaduta-smtp`, `meghaduta-imap`, `infrastructure/*`, `apps/*`

---

## Invariants

- Concurrent POP3 sessions for the same user receive `-ERR [IN-USE]`.
- Unauthenticated `NOOP` and mailbox commands are rejected.
- Deletions purge only on explicit `QUIT`.

---

## Testing

```sh
cargo test -p meghaduta-pop3
```

---

## RFC & Architecture References

- **RFCs:** RFC 1939, RFC 2449, RFC 8314
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
