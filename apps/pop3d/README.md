# pop3d

**Architectural layer:** Application
**Workspace path:** `apps/pop3d/`

Standalone POP3 access daemon composition root.

---

## Responsibility

Standalone POP3 access daemon composition root.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `library crates must not depend on apps/*`.

---

## Public API

See `src/main.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- MUST lock mailboxes exclusively against concurrent POP3 sessions.
- MUST NOT permit concurrent POP3 access to a locked mailbox.

---

## Testing

Run this crate's tests:

```sh
cargo test -p pop3d
```
