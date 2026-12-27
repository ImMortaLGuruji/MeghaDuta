# meghaduta-queue

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-queue/`  
**Status:** Implemented

Durable `ProcessingJob` lifecycle, atomic claim/lease semantics with stale-lease recovery, and abstract `QueueStorage` port trait.

---

## Responsibility & Public API

**Primary exports / interface:** `QueueService`, `QueueStorage`, `ProcessingJob`, `JobId`, `JobStatus`, `QueueError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 09 - POSIX Durability & Maildir++](../../docs/handbook/part4_storage/ch09_posix_durability_and_maildir.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `serde`, `uuid`, `time`, `meghaduta-domain`
- **MUST NOT depend on:** `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Jobs are claimable only when `Pending`, due `Deferred`, or expired `Leased`.
- Storage I/O is delegated to Layer 5 (`FilesystemQueueStorage`).

---

## Testing

```sh
cargo test -p meghaduta-queue
```

---

## RFC & Architecture References

- **RFCs:** N/A
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
