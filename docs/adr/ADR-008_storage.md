# ADR-008 - Maildir as Initial Storage Backend

## Status

**Accepted for v0.1.0** (Maildir as initial single-node reference persistence backend; distinct repository traits isolate lifecycles).

---

## Context

MeghaDūta requires a persistent storage engine to preserve accepted Mail content. The storage architecture ([System Architecture §16](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)) separates persistence concerns into four distinct repository contracts defined in `meghaduta-domain`:

- `MailRepository`: Persists immutable message content and envelope metadata.
- `MailboxRepository`: Persists folder hierarchies and mutable `MessageReference` records.
- `MetadataRepository`: Persists derived analytical metadata.
- `DeliveryRepository`: Persists outbound delivery state machines (implemented for v0.1.0 by `meghaduta-storage-maildir` as `FilesystemDeliveryRepository` under `$SPOOL_DIR/delivery/`).

A choice of initial reference persistence implementation is required for the v0.1.0 MVP.

---

## Decision

**Implement the filesystem-based Maildir mailbox convention (incorporating Maildir++ hierarchical folder conventions and project-specific MeghaDūta metadata sidecars and `.uidlist` bookkeeping) as the default reference storage adapter for v0.1.0.**

---

## Rationale & Alternatives

| Storage Option                            | Strengths & Tradeoffs                                                                                                                                                                                                                  | Roadmap Status          |
| :---------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :---------------------- |
| **POSIX Maildir / Maildir++ Conventions** | Zero external service dependencies; lockless concurrent new message delivery via atomic POSIX `rename(2)` and explicit `fsync`; transparent inspection with standard Unix tools; simple to debug during early development.             | **Accepted (v0.1.0)**   |
| **Embedded SQLite**                       | Full SQL querying; ACID transactions; Potentially low-latency indexed metadata lookups; actual performance depends on workload, schema, indexing, and hardware. Planned for v0.2.0 for high-performance metadata and mailbox indexing. | Target for v0.2.0       |
| **Clustered PostgreSQL**                  | Multi-master concurrency; horizontal scale; enterprise replication. Deferred to post-v0.2.0 clustered deployments.                                                                                                                     | Target for Multi-Server |

For detailed mechanical specifications of the POSIX atomic write sequence (`tmp/` $\to$ `fsync` $\to$ `rename` $\to$ `new/`), see [System Architecture §16.3 (Maildir Filesystem Mailbox Format / Convention)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md).

---

## Consequences & References

### Positive

- Zero external database installation or setup required for contributors.
- Atomic message delivery via POSIX atomic rename without global table locks.
- Stored messages inspectable via standard text utilities.
- Clean separation between storage format and domain models via the `MailRepository`, `MailboxRepository`, `MetadataRepository`, and `DeliveryRepository` traits.

### Negative & Constraints

- Directory scans scale poorly for mailboxes containing $>10^5$ messages.
- IMAP UID tracking requires separate per-mailbox index management.
- Multi-message operations lack ACID transaction semantics across folders.
- **v0.1.0 Implementation Note:** `meghaduta-storage-maildir` (`MaildirMailRepository`, `MaildirMailboxRepository`, `MaildirMetadataRepository`, `FilesystemQueueStorage`, `FilesystemDeliveryRepository`) uses `tokio::sync::Mutex` + atomic temp-file + `sync_all()` + `rename()` rather than OS `flock` (preserving workspace-wide `unsafe_code = "forbid"`). Cross-process `flock` / SQLite ACID transactions will replace in-process mutexes in **v0.2.0** (`meghaduta-storage-sqlite`).

### Cross-References

- [System Architecture §11 (Component Overview)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §16 (Storage Architecture)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §24 (Architectural Decision Records)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Crate Architecture §1 (meghaduta-storage-maildir)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
