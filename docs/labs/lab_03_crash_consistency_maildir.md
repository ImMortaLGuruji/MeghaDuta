# Lab 3 - Crash Consistency & Maildir++ Inspection

> **Previous:** [Lab 2 - SPF, DKIM & DMARC Audit](lab_02_spf_dkim_dmarc_audit.md) | **Next:** [Lab 4 - MIME Bombs & SSRF Defense](lab_04_mime_bomb_and_ssrf.md)  
> **Companion Reading:** [Chapter 9 - POSIX Durability & Maildir++](../handbook/part4_storage/ch09_posix_durability_and_maildir.md)

**Time:** 15 minutes | **Goal:** Observe Maildir++ atomic layout, flag-suffix renames, `.uidlist` monotonicity, and SHA-256 blob deduplication directly on disk.

---

## Exercise 1: Run the Storage Test Suite

```sh
cargo test -p meghaduta-storage-maildir
```

Open `infrastructure/meghaduta-storage-maildir/src/lib.rs` and trace `maildir_end_to_end_store_flags_and_expunge`:

1. `mail_repo.store(&mail)` writes to `mail/<id>.eml` via `tmp -> sync_all -> rename -> sync_dir`.
2. `mailbox_repo.append_reference(...)` allocates UID `1` in `.uidlist` and writes `users/alice/new/<mail_id>`.
3. Adding `\Seen` and `\Deleted` renames/syncs the marker into `users/alice/cur/<mail_id>:2,ST`.
4. `expunge` removes `\Deleted` entries from `.uidlist` and `cur/`, while keeping `.uidlist`'s `next_uid` strictly monotonic (`>= 2`).

---

## Exercise 2: Verify SHA-256 Content-Addressed Deduplication

Trace `filesystem_blob_store_deduplicates_identical_payloads`:

- Both `put_blob(b"identical pdf attachment bytes")` calls return the exact same 64-hex SHA-256 digest.
- Only **one** file is stored at `blobs/<first-2-hex>/<sha256>.bin`.
- Requesting `get_blob("../bad")` fails immediately with `DomainError::UnsafeIdentifier`.

---

## Exercise 3: Orphan `tmp/` Thought Experiment

Suppose `worker` suffers `kill -9`:

- **During step 2 (`write_all` to `tmp/`):** Partial file sits in `tmp/`. Neither `new/` nor `cur/` references it. Safe to reap files older than 24 hours.
- **After `rename` to `new/` and `fsync(new/)`:** Message is durably visible; `250 OK` custody guarantee holds.

---

## Check Your Understanding (with Answers)

1. **Why must `tmp/` and `new/` reside on the same filesystem?**
   - _Answer:_ POSIX `rename(2)` is only atomic within a single mount point; cross-device renames fail with `EXDEV`.
2. **Why does calling `file.sync_all()` alone leave a durability gap?**
   - _Answer:_ `fsync` on the file guarantees its data/inode reach disk, but the parent directory's _entry_ mapping filename -> inode also requires `fsync(dir)` so it survives power loss.
3. **Why did running two OS processes against `.uidlist` motivate `v0.2.0`'s SQLite WAL backend?**
   - _Answer:_ `MaildirMailboxRepository` guards `.uidlist` with an in-process `tokio::sync::Mutex`, which cannot coordinate separate OS processes. SQLite WAL uses `BEGIN IMMEDIATE` transactions across processes.
