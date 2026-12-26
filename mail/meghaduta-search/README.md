# meghaduta-search

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-search/`  
**Status:** Stub (planned Phase 2: v0.2.0 Tantivy)

Placeholder crate reserving the Layer 3 boundary for the rebuildable Tantivy full-text search index projection.

---

## Responsibility & Public API

**Primary exports / interface:** `MeghadutaSearchError`, `crate_name` (stub)

See `src/` for full rustdoc documentation and the companion guide: [docs/05_implementation.md](../../docs/05_implementation.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `meghaduta-events`
- **MUST NOT depend on:** `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Search index is strictly non-authoritative and rebuildable from canonical storage.

---

## Testing

```sh
cargo test -p meghaduta-search
```

---

## RFC & Architecture References

- **RFCs:** N/A
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
