# meghaduta-pop3

**Architectural layer:** Protocol Ingress
**Workspace path:** `protocols/meghaduta-pop3/`

RFC 1939 POP3 server state machine with exclusive advisory mailbox locking.

---

## Responsibility

RFC 1939 POP3 server state machine with exclusive advisory mailbox locking.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `meghaduta-smtp, meghaduta-imap, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Messages marked DELE MUST only be purged upon successful QUIT.
- Concurrent POP3 access to a locked mailbox MUST NOT be permitted.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-pop3
```
