# meghaduta-storage-sqlite

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-storage-sqlite/`  
**Status:** Implemented (Phase 2: v0.2.0, schema `v2`)

WAL-mode SQLite relational adapter providing ACID persistence for mailbox folders, UIDs, flags, analytical metadata, queue jobs/leases, outbound delivery retries, deduplicated attachment blob references, and cross-process POP3 mailbox locks using `rusqlite` (bundled) bridged onto `tokio::task::spawn_blocking`.

---

## Responsibility & Public API

**Primary exports / interface:** `SqliteDatabase`, `SqliteMailboxRepository`, `FolderWatermark`, `SqliteMetadataRepository`, `SqliteQueueStorage`, `SqliteDeliveryRepository`, `SqliteAttachmentStore`, `SqliteMailboxLockRepository`, `SqliteStorageError`, `CURRENT_SCHEMA_VERSION`, `DEFAULT_READER_POOL_SIZE`

See `src/` for full rustdoc documentation and the companion guide: [Ch 10 - SQLite WAL & Connection Pooling](../../docs/handbook/part4_storage/ch10_sqlite_wal_and_connection_pooling.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `serde_json`, `time`, `rusqlite`, `meghaduta-domain`, `meghaduta-queue`
- **MUST NOT depend on:** other `infrastructure/*`, `protocols/*`, `apps/*`

---

## Invariants

- Operates in `WAL` mode with `synchronous = FULL`, `foreign_keys = ON`, and `busy_timeout = 5000`.
- Uses `BEGIN IMMEDIATE` transactions for UID allocation, expunge, and queue lease transitions.
- Isolates blocking SQLite calls on `tokio::task::spawn_blocking` with a serialized writer connection and bounded round-robin read-only reader pool (default `4`).
- Stores numeric Unix-ms timestamp columns (`*_ms`) for exact SQL range comparisons alongside human-readable RFC 3339 strings.
- Validates user identifier segments against path traversal and control characters.

---

## Testing

```sh
cargo test -p meghaduta-storage-sqlite
```

---

## RFC & Architecture References

- **RFCs:** N/A (supports RFC 9051 UID/UIDVALIDITY invariants)
- **ADR:** [`docs/adr/ADR-017_sqlite_wal_and_tantivy_search.md`](../../docs/adr/ADR-017_sqlite_wal_and_tantivy_search.md)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
