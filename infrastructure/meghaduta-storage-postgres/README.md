# meghaduta-storage-postgres

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-storage-postgres/`  
**Status:** Stub (planned Phase 3: v0.3.0+)

Placeholder crate reserving the Layer 5 adapter for clustered PostgreSQL repositories.

---

## Responsibility & Public API

**Primary exports / interface:** `MeghadutaStoragePostgresError`, `crate_name` (stub)

See `src/` for full rustdoc documentation and the companion guide: [Ch 15 - Wire Traces, CI & Roadmap](../../docs/handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md).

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
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
