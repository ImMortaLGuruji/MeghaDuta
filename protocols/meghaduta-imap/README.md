# meghaduta-imap

**Architectural layer:** Protocol Ingress
**Workspace path:** `protocols/meghaduta-imap/`

RFC 9051 IMAP4rev2 server state machine with RFC 2177 IDLE push notifications.

---

## Responsibility

RFC 9051 IMAP4rev2 server state machine with RFC 2177 IDLE push notifications.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `meghaduta-smtp, meghaduta-pop3, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- IMAP UIDs MUST be strictly monotonic 32-bit unsigned integers.
- Unauthenticated sessions MUST NOT execute mailbox data commands.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-imap
```
