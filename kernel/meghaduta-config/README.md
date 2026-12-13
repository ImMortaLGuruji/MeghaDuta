# meghaduta-config

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-config/`

Layered TOML configuration loading, strict schema validation, and reload notifications.

---

## Responsibility

Layered TOML configuration loading, strict schema validation, and reload notifications.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `mail/*, protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Configuration files MUST declare a top-level version = 1 integer field.
- Unknown or misspelled keys MUST be rejected with validation errors.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-config
```
