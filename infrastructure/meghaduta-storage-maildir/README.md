# meghaduta-storage-maildir

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-storage-maildir/`  
**Status:** Implemented (in-process `Mutex`; OS `flock`/SQLite planned v0.2.0)

POSIX atomic filesystem implementations of `MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`, and `QueueStorage`.

---

## Responsibility & Public API

**Primary exports / interface:** `MaildirMailRepository`, `MaildirMailboxRepository`, `MaildirMetadataRepository`, `FilesystemDeliveryRepository`, `FilesystemQueueStorage`, `MaildirConfig`, `MaildirError`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/05_posix_durability_and_storage.md](../../docs/deep_dives/05_posix_durability_and_storage.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `bytes`, `serde`, `serde_json`, `chrono`, `meghaduta-domain`, `meghaduta-queue`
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

- **RFCs:** Maildir++ conventions (note: v0.1.x uses `.eml` + UUID markers, not single-file `mutt`-compatible Maildir)
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
