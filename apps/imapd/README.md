# imapd

**Architectural layer:** Application
**Workspace path:** `apps/imapd/`

Standalone IMAP4rev2 access daemon composition root.

---

## Responsibility

Standalone IMAP4rev2 access daemon composition root.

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

- MUST enforce TLS before permitting user authentication.
- MUST cleanly deregister IDLE listeners on shutdown.

---

## Testing

Run this crate's tests:

```sh
cargo test -p imapd
```
