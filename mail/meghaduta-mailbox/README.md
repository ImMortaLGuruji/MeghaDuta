# meghaduta-mailbox

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-mailbox/`

Mailbox folder hierarchies, IMAP namespaces, and per-user storage quota enforcement.

---

## Responsibility

Mailbox folder hierarchies, IMAP namespaces, and per-user storage quota enforcement.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Mandatory system folders (e.g., INBOX) MUST NOT be deleted.
- Storage quotas MUST be evaluated atomically prior to message reference insertion.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-mailbox
```
