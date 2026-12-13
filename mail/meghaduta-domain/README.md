# meghaduta-domain

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-domain/`

Core domain entities, five decoupled lifecycles, value objects, and repository port traits.

---

## Responsibility

Core domain entities, five decoupled lifecycles, value objects, and repository port traits.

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

- Value objects MUST enforce Parse, Don't Validate at construction time.
- Raw RFC 5322 message payload bytes MUST remain strictly immutable after acceptance.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-domain
```
