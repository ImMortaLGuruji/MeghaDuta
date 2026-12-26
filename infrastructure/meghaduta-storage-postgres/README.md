# meghaduta-storage-postgres

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-storage-postgres/`  
**Status:** Stub (planned Phase 3: v0.3.0+)

Placeholder crate reserving the Layer 5 adapter for clustered PostgreSQL repositories.

---

## Responsibility & Public API

**Primary exports / interface:** `MeghadutaStoragePostgresError`, `crate_name` (stub)

See `src/` for full rustdoc documentation and the companion guide: [docs/05_implementation.md](../../docs/05_implementation.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`
- **MUST NOT depend on:** other `infrastructure/*`, `protocols/*`, `apps/*`

---

## Invariants

- Will use bounded connection pools and parameterized queries.

---

## Testing

```sh
cargo test -p meghaduta-storage-postgres
```

---

## RFC & Architecture References

- **RFCs:** N/A
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
