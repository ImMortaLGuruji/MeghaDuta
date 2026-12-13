# meghaduta-storage-postgres

**Architectural layer:** Infrastructure Adapter
**Workspace path:** `infrastructure/meghaduta-storage-postgres/`

Clustered PostgreSQL repository adapter (planned Phase 3: v0.3.0+).

---

## Responsibility

Clustered PostgreSQL repository adapter (planned Phase 3: v0.3.0+).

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

- Database connections MUST use bounded connection pools.
- All SQL queries MUST use parameterized prepared statements.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-storage-postgres
```
