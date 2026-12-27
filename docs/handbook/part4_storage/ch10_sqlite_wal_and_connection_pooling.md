# Chapter 10 - SQLite WAL & Connection Pooling

> **Part IV: Storage, Durability & Full-Text Search**  
> **Previous:** [Chapter 9 - POSIX Durability & Maildir++](ch09_posix_durability_and_maildir.md) | **Next:** [Chapter 11 - Full-Text Search with Tantivy](ch11_full_text_search_with_tantivy.md)

Maildir++ keeps immutable RFC 5322 bytes safe and inspectable, yet mutable state (folders, UID counters, flags, job leases, outbound retry schedules, attachment references, and POP3 locks) cries out for **ACID transactions and B-tree indexes**. In `v0.2.0`, MeghaDūta adds **`meghaduta-storage-sqlite`** (`backend = "sqlite"`) as a zero-daemon embedded relational engine running in **Write-Ahead Logging (WAL) mode**.

---

## 10.1 Hybrid Storage Topology

| Domain Port                                    | `backend = "maildir"` (default)         | `backend = "sqlite"` (`v0.2.0`)                         |
| :--------------------------------------------- | :-------------------------------------- | :------------------------------------------------------ |
| **`MailRepository`** (immutable raw bytes)     | `MaildirMailRepository`                 | `MaildirMailRepository` (kept off SQLite B-trees!)      |
| **`BlobStore`** (deduplicated attachments)     | `FilesystemBlobStore`                   | `FilesystemBlobStore` + `SqliteAttachmentStore` index   |
| **`MailboxRepository`** (folders, UIDs, flags) | `MaildirMailboxRepository` (`.uidlist`) | **`SqliteMailboxRepository`** (`WAL ACID`)              |
| **`MetadataRepository`** (SPF/DKIM/DMARC)      | `MaildirMetadataRepository` (sidecars)  | **`SqliteMetadataRepository`**                          |
| **`QueueStorage`** (jobs & leases)             | `FilesystemQueueStorage` (JSON files)   | **`SqliteQueueStorage`** (indexed `BEGIN IMMEDIATE`)    |
| **`DeliveryRepository`** (outbound retries)    | `FilesystemDeliveryRepository` (JSON)   | **`SqliteDeliveryRepository`** (indexed `list_due`)     |
| **`MailboxLockRepository`** (POP3 locks)       | In-process `Pop3LockManager`            | **`SqliteMailboxLockRepository`** (`pop3_locks` leases) |

Keeping multi-megabyte raw messages in Maildir++ keeps `meghaduta.db` tiny, fast to back up, and hot in the OS page cache.

---

## 10.2 SQLite WAL Mode vs. Rollback Journal

In SQLite's default **rollback journal**, a writer copies original pages aside and edits the main `.db` file in place, **blocking concurrent readers**.

In **WAL mode** (`PRAGMA journal_mode = WAL`), writers leave the main `.db` file untouched and append modified pages sequentially to `<db>-wal`:

```mermaid
flowchart TD
    W["Writer Connection\n(BEGIN IMMEDIATE)"] -->|"1. Sequential append"| WAL["meghaduta.db-wal\n(committed frames + checksums)"]
    R1["Reader Conn 1\n(snapshot at frame 120)"] -->|"reads <= 120"| WAL
    R2["Reader Conn 2\n(snapshot at frame 120)"] -->|"unmodified pages"| DB["meghaduta.db\n(main B-tree file)"]
    WAL -->|"Checkpoint (moves frames back)"| DB
```

- **Readers do not block writers**, and **writers do not block readers**.
- Sequential appends to `-wal` are dramatically faster than random page overwrites.
- **Hot backups:** `meghaduta.db`, `meghaduta.db-wal`, and `meghaduta.db-shm` form one logical database. Never `cp meghaduta.db` while daemons run; use `sqlite3 meghaduta.db ".backup safe.db"`.

### Required Connection `PRAGMA`s (`infrastructure/meghaduta-storage-sqlite/src/db.rs`)

| PRAGMA         | Value          | Purpose                                                                                |
| :------------- | :------------- | :------------------------------------------------------------------------------------- |
| `journal_mode` | `WAL`          | Concurrent readers + sequential write log                                              |
| `synchronous`  | `FULL`         | `fsync`s WAL frames on commit (matches Maildir durability on power loss)               |
| `foreign_keys` | `ON`           | Enforces `message_references -> folders` cascade (disabled by default in SQLite!)      |
| `busy_timeout` | `5000`         | Retries cross-process lock contention for 5 s before returning retryable `SQLITE_BUSY` |
| `query_only`   | `ON` (readers) | Guarantees pooled reader connections can never mutate data                             |

---

## 10.3 `BEGIN IMMEDIATE` vs. `BEGIN DEFERRED` Deadlocks

This is the single most common SQLite concurrency trap in multi-process servers:

1. Process A (`worker`) and Process B (`imapd`) both begin a default **`DEFERRED`** transaction.
2. Both execute `SELECT next_uid FROM folders` (acquiring shared `READ` locks).
3. Both try `UPDATE folders SET next_uid = next_uid + 1` (requesting `WRITE` lock).
4. **Deadlock!** Neither can release its `READ` lock to let the other write. SQLite **immediately** fails one with `SQLITE_BUSY` _ignoring `busy_timeout`!_

**Fix:** `meghaduta-storage-sqlite` uses **`TransactionBehavior::Immediate`** (`BEGIN IMMEDIATE`) in `ensure_folder`, `append_reference`, `expunge`, `claim_next`, `complete`, `defer`, `fail`, `record_attachments`, and `pop3_locks::try_acquire`. Reserving the write lock _before_ reading ensures the second process sleeps politely up to `busy_timeout` and then reads the freshly committed row.

---

## 10.4 Numeric Unix-ms Timestamps

RFC 3339 strings look sortable until two timestamps differ in fractional seconds:

```text
"2026-12-26T10:00:00Z"       vs.   "2026-12-26T10:00:00.123Z"
ASCII 'Z' (90) > '.' (46)    -->   WRONG lexicographical order!
```

Every time-filtered SQLite table (`queue_jobs`, `deliveries`, `pop3_locks`) stores:

- **`*_ms` (`INTEGER`):** Unix epoch milliseconds for exact numeric `<= ?` and `ORDER BY`.
- **`*_at` (`TEXT`):** Human-readable UTC RFC 3339 for debugging and exact round-trip parsing.

---

## 10.5 Bridging Synchronous `rusqlite` onto Async Tokio

SQLite's C library (`rusqlite = "0.43"`, `bundled`) is **synchronous**. Running it directly on a Tokio worker thread blocks _every_ concurrent IMAP/SMTP coroutine sharing that core.

`SqliteDatabase` combines **connection pooling** and **offloading** in ~100 lines of zero-dependency Rust:

- **1 serialized writer** (`Arc<Mutex<Connection>>`) - SQLite allows only one active writer anyway.
- **N read-only readers** (`DEFAULT_READER_POOL_SIZE = 4`), opened with `SQLITE_OPEN_READ_ONLY | SQLITE_OPEN_NO_MUTEX`, rotated round-robin via `AtomicUsize`.
- Every closure executes inside **`tokio::task::spawn_blocking`**.
- `SqliteDatabase::open_in_memory()` uses a single shared `:memory:` connection for fast deterministic unit tests (because separate `:memory:` connections see empty independent databases).

---

## 10.6 Complete Schema `v2` (`CURRENT_SCHEMA_VERSION = 2`)

```mermaid
erDiagram
    folders {
        TEXT user PK
        TEXT folder PK
        INTEGER uid_validity
        INTEGER next_uid
    }
    message_references {
        TEXT user PK
        TEXT folder PK
        INTEGER uid PK
        TEXT mail_id
        TEXT flags_json
        TEXT labels_json
        TEXT received_at
    }
    mail_metadata {
        TEXT mail_id PK
        TEXT spf
        TEXT dkim
        TEXT dmarc
        REAL spam_score
        TEXT language
        TEXT updated_at
    }
    queue_jobs {
        TEXT job_id PK
        TEXT mail_id
        INTEGER priority
        INTEGER attempts
        INTEGER max_attempts
        TEXT status_kind
        TEXT worker_id
        INTEGER lease_expires_ms
        INTEGER next_attempt_ms
        TEXT last_error
        INTEGER created_at_ms
        TEXT created_at
        TEXT updated_at
    }
    deliveries {
        TEXT delivery_id PK
        TEXT mail_id
        TEXT recipient
        TEXT destination_mx
        TEXT status
        INTEGER attempts
        INTEGER next_attempt_ms
        TEXT next_attempt_at
        INTEGER retry_max_attempts
        INTEGER retry_initial_backoff_secs
        INTEGER retry_max_backoff_secs
        TEXT last_smtp_response
    }
    attachment_blobs {
        TEXT mail_id PK
        INTEGER part_index PK
        TEXT sha256
        TEXT content_type
        INTEGER size_bytes
    }
    pop3_locks {
        TEXT user PK
        TEXT owner
        INTEGER expires_ms
    }
    folders ||--o{ message_references : "contains (ON DELETE CASCADE)"
```

### Hot-Path Composite Indexes

- **`idx_message_references_mail_id (mail_id)`:** Fast reverse lookup from canonical message ID.
- **`idx_queue_jobs_claimable (status_kind, priority, created_at_ms)`:** Instant priority-ordered `claim_next` across pending jobs, due deferred retries, and expired leases.
- **`idx_deliveries_due (status, next_attempt_ms)`:** Avoids full-table scans when `worker` polls due outbound relays.
- **`idx_attachment_blobs_sha256 (sha256)`:** Fast deduplication count and garbage-collection reference queries.

### Safe Lease Recovery (`claim_next` & `pop3_locks`)

- If a `worker` process crashes with `kill -9` mid-job, its `queue_jobs` row stays `status_kind = 'leased'` until `lease_expires_ms <= now_ms`. The next `claim_next()` atomically reclaims it, increments `attempts`, and assigns a new worker ID.
- Likewise, if a `pop3d` process crashes holding `pop3_locks`, another `pop3d` reclaims the row automatically once `expires_ms <= now_ms`.
- Both transitions reject stale workers (`QueueError::LeaseConflict` / `owner` check on `DELETE`).

---

## Where We Go Next

SQLite WAL solves structured lookups, UID ordering, job leases, and cross-process locking cleanly. Yet try asking SQLite `SELECT mail_id FROM messages WHERE body LIKE '%tantivy%'` across 100,000 emails: a standard B-tree cannot accelerate leading-wildcard substring scans, forcing a painful full-table scan.

In **[Chapter 11 - Full-Text Search with Tantivy](ch11_full_text_search_with_tantivy.md)**, we build an inverted index using Rust's native search engine - **strictly non-authoritative and completely rebuildable** - powering instant BM25 queries behind IMAP `SEARCH`.
