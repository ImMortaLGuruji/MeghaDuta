# meghaduta-storage

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-storage/`

Storage coordinator binding domain lifecycles across Mail, Mailbox, Metadata, and Delivery ports.

---

## Responsibility

Storage coordinator binding domain lifecycles across Mail, Mailbox, Metadata, and Delivery ports.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `meghaduta-delivery, protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Immutable message payloads MUST be coordinated separately from mutable flag states.
- Storage error conversions MUST preserve underlying I/O and domain contexts.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-storage
```
