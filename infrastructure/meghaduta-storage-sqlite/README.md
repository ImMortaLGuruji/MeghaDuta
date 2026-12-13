# meghaduta-storage-sqlite

**Architectural layer:** Infrastructure Adapter
**Workspace path:** `infrastructure/meghaduta-storage-sqlite/`

Embedded SQLite relational metadata adapter (planned Phase 2: v0.2.0).

---

## Responsibility

Embedded SQLite relational metadata adapter (planned Phase 2: v0.2.0).

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `other infrastructure/*, protocols/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- SQLite databases MUST operate in WAL mode with foreign keys enabled.
- Multi-folder operations MUST execute within an ACID transaction.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-storage-sqlite
```
