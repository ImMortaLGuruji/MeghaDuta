# meghaduta-queue

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-queue/`  
**Status:** Implemented

Durable `ProcessingJob` lifecycle, atomic claim/lease semantics with stale-lease recovery, and abstract `QueueStorage` port trait.

---

## Responsibility & Public API

**Primary exports / interface:** `QueueService`, `QueueStorage`, `ProcessingJob`, `JobId`, `JobStatus`, `QueueError`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/05_posix_durability_and_storage.md](../../docs/deep_dives/05_posix_durability_and_storage.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `serde`, `uuid`, `chrono`, `meghaduta-domain`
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
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
