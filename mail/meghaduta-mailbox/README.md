# meghaduta-mailbox

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-mailbox/`  
**Status:** Implemented (`MailboxError` used by IMAP/POP3; `QuotaEnforcer` ready to wire)

Logical IMAP folder hierarchy protecting mandatory `INBOX`, per-user `QuotaEnforcer`, and `Mailbox` service facade.

---

## Responsibility & Public API

**Primary exports / interface:** `Mailbox`, `FolderHierarchy`, `QuotaPolicy`, `QuotaEnforcer`, `MailboxError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 06 - IMAP4rev2, IDLE & POP3](../../docs/handbook/part2_protocols/ch06_imap_idle_and_pop3.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `meghaduta-domain`
- **MUST NOT depend on:** `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- `INBOX` cannot be deleted.
- Byte and message quotas are checked before reference insertion.

---

## Testing

```sh
cargo test -p meghaduta-mailbox
```

---

## RFC & Architecture References

- **RFCs:** RFC 9051
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
