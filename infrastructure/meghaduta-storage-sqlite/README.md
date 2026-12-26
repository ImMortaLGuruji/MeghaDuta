# meghaduta-storage-sqlite

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-storage-sqlite/`  
**Status:** Stub (planned Phase 2: v0.2.0)

Placeholder crate reserving the Layer 5 adapter for WAL-mode SQLite relational indexing of mailbox folders, UIDs, metadata, and queue jobs.

---

## Responsibility & Public API

**Primary exports / interface:** `MeghadutaStorageSqliteError`, `crate_name` (stub)

See `src/` for full rustdoc documentation and the companion guide: [docs/05_implementation.md](../../docs/05_implementation.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`
- **MUST NOT depend on:** other `infrastructure/*`, `protocols/*`, `apps/*`

---

## Invariants

- Will operate in WAL mode with foreign keys enabled and ACID transactions.

---

## Testing

```sh
cargo test -p meghaduta-storage-sqlite
```

---

## RFC & Architecture References

- **RFCs:** N/A
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
