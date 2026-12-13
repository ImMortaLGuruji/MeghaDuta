# meghaduta-cli

**Architectural layer:** Application
**Workspace path:** `apps/meghaduta-cli/`

Operator administrative CLI utility for mailbox, user, queue, and index management.

---

## Responsibility

Operator administrative CLI utility for mailbox, user, queue, and index management.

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

- All operator inputs MUST be validated before storage modifications.
- Operations MUST return standard Unix exit codes.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-cli
```
