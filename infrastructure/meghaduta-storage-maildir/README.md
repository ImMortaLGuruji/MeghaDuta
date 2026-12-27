# meghaduta-storage-maildir

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-storage-maildir/`  
**Status:** Implemented (POSIX default; SQLite WAL alternative via `backend = "sqlite"`)

POSIX atomic filesystem implementations of `MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`, `QueueStorage`, and content-addressed `BlobStore`.

---

## Responsibility & Public API

**Primary exports / interface:** `MaildirMailRepository`, `MaildirMailboxRepository`, `MaildirMetadataRepository`, `FilesystemDeliveryRepository`, `FilesystemQueueStorage`, `FilesystemBlobStore`, `sha256_hex`, `MaildirConfig`, `MaildirError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 09 - POSIX Durability & Maildir++](../../docs/handbook/part4_storage/ch09_posix_durability_and_maildir.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `bytes`, `serde`, `serde_json`, `time`, `ring`, `meghaduta-domain`, `meghaduta-queue`
- **MUST NOT depend on:** other `infrastructure/*`, `protocols/*`, `apps/*`

---

## Invariants

- Writes stage in `tmp/`, call `sync_all()`, atomically `rename()`, and `fsync` parent dir on Unix.
- User and folder segments reject path traversal.
- Corrupt `.json` spool files are skipped during `claim_next`/`list_due`.

---

## Testing

```sh
cargo test -p meghaduta-storage-maildir
```

---

## RFC & Architecture References

- **RFCs:** Maildir++ conventions (note: uses `.eml` + UUID markers, not single-file `mutt`-compatible Maildir)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
