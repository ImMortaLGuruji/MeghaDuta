# meghaduta-mailbox

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-mailbox/`  
**Status:** Implemented (`MailboxError` used by IMAP/POP3; `QuotaEnforcer` ready to wire)

Logical IMAP folder hierarchy protecting mandatory `INBOX`, per-user `QuotaEnforcer`, and `Mailbox` service facade.

---

## Responsibility & Public API

**Primary exports / interface:** `Mailbox`, `FolderHierarchy`, `QuotaPolicy`, `QuotaEnforcer`, `MailboxError`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/04_imap_pop3_and_dsn_deep_dive.md](../../docs/deep_dives/04_imap_pop3_and_dsn_deep_dive.md).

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
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
