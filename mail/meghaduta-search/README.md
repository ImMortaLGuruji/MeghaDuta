# meghaduta-search

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-search/`  
**Status:** Implemented (Phase 2: v0.2.0)

Rebuildable, strictly non-authoritative full-text search index projection backed by in-process Tantivy (`MmapDirectory` on disk, RAM directory in tests).

---

## Responsibility & Public API

**Primary exports / interface:** `SearchIndex`, `TantivySearchIndex`, `SearchDocument`, `SearchField`, `SearchQuery`, `SearchHit`, `SearchError`, `extract_search_document`, `rebuild_user_folder`

See `src/` for full rustdoc documentation and the companion guide: [Ch 11 - Full-Text Search with Tantivy](../../docs/handbook/part4_storage/ch11_full_text_search_with_tantivy.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `tantivy`, `meghaduta-domain`, `meghaduta-events`
- **MUST NOT depend on:** `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Search index is strictly non-authoritative and rebuildable from canonical storage via `rebuild_user_folder` (`meghaduta-cli search-rebuild`).
- Uses synthetic `doc_key` (`<user>\x1f<folder>\x1f<mail_id>`) for idempotent upsert/delete.
- Every query enforces mandatory `Occur::Must` filtering on the authenticated `user` field; `parse_query_lenient` only targets content fields (`from`, `to`, `subject`, `body`).
- Runs all Tantivy writer/searcher calls via `tokio::task::spawn_blocking`.

---

## Testing

```sh
cargo test -p meghaduta-search
```

---

## RFC & Architecture References

- **RFCs:** RFC 9051 (`SEARCH` backend)
- **ADR:** [`docs/adr/ADR-017_sqlite_wal_and_tantivy_search.md`](../../docs/adr/ADR-017_sqlite_wal_and_tantivy_search.md)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
