# ADR-017 - Hybrid SQLite WAL Storage & Tantivy Search Projection

## Status

**Accepted (v0.2.0)**

---

## Context

In `v0.1.0`, MeghaDūta persisted everything on the local POSIX filesystem (`meghaduta-storage-maildir`): Maildir++ `.uidlist` JSON files, metadata sidecars, and JSON queue/delivery spool files, protected only by in-process `tokio::sync::Mutex`. That satisfied the zero-dependency MVP mandate, but introduced four limitations:

1. **O(N) directory scans** for `list_references`, `claim_next`, and `list_due`.
2. **In-process locking only** (two OS processes writing `.uidlist` or claiming the same queue file could race).
3. **No full-text search index** for IMAP `SEARCH FROM/TO/SUBJECT/BODY/TEXT`.
4. **No cross-process `IDLE` notification** because `meghaduta-events::EventBus` is strictly in-process (`ADR-012`).

---

## Decision

1. **Hybrid Storage Architecture (`backend = "sqlite"`, keeping `"maildir"` as default):**
   - Keep raw immutable RFC 5322 message payloads on POSIX Maildir++ (`MailRepository`) so large blobs stay out of SQLite B-trees and preserve exact DKIM-signed bytes.
   - Move mutable relational state (`MailboxRepository`, `MetadataRepository`, `QueueStorage`, `DeliveryRepository`) into **`meghaduta-storage-sqlite`** using **`rusqlite = "0.43"`** (`bundled`, MSRV `1.88`).
   - Run SQLite in **WAL mode** (`PRAGMA journal_mode = WAL`, `synchronous = FULL`, `foreign_keys = ON`, `busy_timeout = 5000`) with `BEGIN IMMEDIATE` write transactions, numeric Unix-ms timestamp columns for SQL comparisons, a serialized writer connection, and a bounded round-robin read-only reader pool (default `4`), all bridged onto `tokio::task::spawn_blocking`.
2. **In-Process Rebuildable Search (`meghaduta-search`):**
   - Implement `SearchIndex` using **`tantivy = "0.27"`** (MSRV `1.88`, `MmapDirectory` on disk and RAM mode for tests).
   - Store a synthetic `doc_key` (`<user>\x1f<folder>\x1f<mail_id>`) for idempotent upsert/delete and enforce mandatory per-user `Occur::Must` filtering in every query.
   - Treat the index as **strictly non-authoritative**: if `index_document()` fails in `worker`, canonical delivery still succeeds, and `meghaduta-cli search-rebuild` reconstructs the index from canonical storage.
3. **Cross-Process `IDLE` Wakeup:**
   - Combine in-process `EventBus` push with a configurable `(count, max_uid)` watermark poll inside `ImapSession::handle_idle` (default `2s`).

---

## Alternatives Evaluated

| Choice                   | Evaluated Option                     | Reason Not Selected                                                                                                                                                     |
| :----------------------- | :----------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **SQLite Driver**        | `sqlx` (async-native)                | Larger transitive dependency tree and higher `cargo-deny`/advisory churn compared to `rusqlite` bundled; SQLite itself is inherently synchronous at the C layer anyway. |
| **Embedded KV**          | `redb` / `sled`                      | Lacks relational foreign keys, ad-hoc SQL inspection (`sqlite3`), and multi-column indexes for `claim_next`/`list_due`.                                                 |
| **Search Engine**        | SQLite `FTS5`                        | Couples search lifecycle to canonical DB writes and lacks Tantivy's segment-based BM25 pipeline, Rust-native typing, and clean rebuild boundary.                        |
| **Search Engine**        | External Elasticsearch / Meilisearch | Violates single-node zero-daemon simplicity for `v0.2.0`.                                                                                                               |
| **Cross-Process `IDLE`** | OS `inotify` / `kqueue` crate        | Platform-specific edge cases and poor reliability over network filesystems; deferred as an optional optimization.                                                       |

---

## Consequences

### Positive

- Cross-process ACID guarantees for UID allocation, flag updates, expunges, queue leases, and delivery schedules without an external database server.
- Zero-blocking Tokio runtime integration with concurrent WAL readers.
- Fast BM25 full-text IMAP `SEARCH` with complete rebuildability (`search-rebuild`) and zero risk of losing mail if the search index breaks.
- `backend = "maildir"` remains the default so all existing `v0.1.0` configurations stay 100% backwards compatible.

### Negative & Follow-Ups

- `rusqlite` `bundled` requires a C toolchain (`build-essential` / `cc`) when compiling from source.
- Tantivy adds ~40+ transitive crates (all verified clean under `cargo-deny`: `advisories ok, bans ok, licenses ok, sources ok`).
- Commit-per-document trades peak ingest throughput for immediate read visibility; batched commits can be added later if needed.
- Attachment deduplication (`attachment_blobs` + `FilesystemBlobStore`), `SEARCH` date/size predicates (`SINCE`/`BEFORE`/`ON`/`LARGER`/`SMALLER`), and cross-process POP3 locks (`pop3_locks`) are included in `v0.2.0` (SQLite schema `v2`).

---

## Cross-References

- [Deep Dive 09 - SQLite WAL, Connection Pooling & Tantivy Search](../handbook/part4_storage/ch10_sqlite_wal_and_connection_pooling.md)
- [Lab 06 - SQLite WAL Inspection & Tantivy Search Rebuild](../labs/lab_06_sqlite_wal_and_search_rebuild.md)
- [ADR-008 - Maildir as Initial Storage Backend](ADR-008_storage.md)
- [ADR-012 - In-Process Domain Event Bus](ADR-012_event_bus.md)
- [Implementation & Roadmap §5.2](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)
