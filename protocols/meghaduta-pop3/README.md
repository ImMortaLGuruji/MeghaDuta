# meghaduta-pop3

**Architectural layer:** Protocol Ingress (Layer 2)  
**Workspace path:** `protocols/meghaduta-pop3/`  
**Status:** Implemented (in-process lock; `STLS` planned)

RFC 1939/2449 POP3 server state machine (`Authorization` → `Transaction` → `Update`), exclusive per-user `Pop3LockManager`, buffered dot-stuffed `RETR`, and `DELE` commit on `QUIT` only.

---

## Responsibility & Public API

**Primary exports / interface:** `Pop3Server`, `Pop3Session`, `Pop3Config`, `Pop3Codec`, `Pop3Command`, `Pop3LockManager`, `Pop3LockGuard`, `Pop3Error`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/04_imap_pop3_and_dsn_deep_dive.md](../../docs/deep_dives/04_imap_pop3_and_dsn_deep_dive.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `tokio-util`, `bytes`, `tracing`, `secrecy`, `meghaduta-domain`, `meghaduta-mailbox`, `meghaduta-networking`, `meghaduta-security`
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
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
