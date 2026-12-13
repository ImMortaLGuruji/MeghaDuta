# smtpd

**Architectural layer:** Application
**Workspace path:** `apps/smtpd/`

Standalone SMTP ingress daemon composition root.

---

## Responsibility

Standalone SMTP ingress daemon composition root.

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

- MUST validate all dependencies before binding TCP ports.
- MUST drain active connections within 30 seconds on SIGTERM.

---

## Testing

Run this crate's tests:

```sh
cargo test -p smtpd
```
