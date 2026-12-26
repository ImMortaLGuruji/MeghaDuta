# Deep Dive 5 - POSIX Durability, Filesystems & Storage Engines

> **Purpose:** Explains why `File::write_all` is NOT durable, how atomic POSIX `rename(2)` + `fsync(2)` actually work inside the kernel, and how `mbox`, `Maildir`, `Maildir++`, SQLite WAL, and PostgreSQL compare.

---

## 1. The Durability Illusion: Why `write()` + `close()` Loses Mail

When your program writes bytes to disk:

```mermaid
flowchart TD
    U["User-space Vec / Bytes"]
    P["OS Kernel Page Cache\n(RAM - volatile!)"]
    D["Disk Controller Write Cache\n(often volatile!)"]
    N["Persistent NAND / Platter"]

    U -->|"write(2) syscall"| P
    P -->|"async writeback (~30s)"| D
    D -->|"fsync(2) flush barrier"| N
```

`write()` and `close()` return as soon as bytes reach **RAM** (the page cache). If power fails 100 ms after your SMTP server returned `250 OK`:

- The sender thinks you accepted the email permanently.
- The kernel page cache vanishes.
- The email is **gone forever** (or worse: a zero-byte or half-written file remains!).

---

## 2. The 5-Step POSIX Atomic Delivery Sequence

```text
1. open("tmp/<unique>", O_CREAT|O_WRONLY)
2. write_all(raw_rfc5322_bytes)
3. fsync(file_fd)               <-- bytes hit persistent media BEFORE the file becomes visible
4. close(file_fd)
5. rename("tmp/<unique>", "new/<unique>")   <-- atomic directory entry swap (POSIX guarantee!)
6. fsync(dir_fd("new/"))        <-- directory entry itself hits persistent media!
```

### What happens if `kill -9` or power loss strikes at each step?

| Crash Point                 | State on Disk After Reboot                   |    Visible to Readers?    |               Safe?                |
| :-------------------------- | :------------------------------------------- | :-----------------------: | :--------------------------------: |
| During step 2               | Partial file in `tmp/`                       |            No             |     **Yes** (reaped after 36h)     |
| After step 3, before step 5 | Complete file in `tmp/`                      |            No             | **Yes** (SMTP never sent `250 OK`) |
| After step 5, before step 6 | Complete file in `new/` _or_ still in `tmp/` | Either complete or absent |   **Yes** (never torn/partial!)    |
| After step 6                | Complete file durably in `new/`              |         Complete          | **Yes** (`250 OK` may now be sent) |

**Why step 6 (parent directory `fsync`) is non-negotiable:** File data and directory metadata are separate filesystem structures (e.g., ext4/XFS/APFS). Without `fsync` on the parent directory, a crash after `rename()` can revert the directory entry back to `tmp/` (or lose it entirely) even though the file's data blocks were flushed!

See [`infrastructure/meghaduta-storage-maildir/src/atomic.rs`](../../infrastructure/meghaduta-storage-maildir/src/atomic.rs) for MeghaDūta's `atomic_write_file` and `sync_parent_dir`.

> **Windows caveat:** `sync_parent_dir` is gated behind `#[cfg(unix)]` because Windows NTFS does not allow opening a directory with standard `fs::File::open` for `FlushFileBuffers`.

---

## 3. Storage Engine Comparison

| Property                         | `mbox` (RFC 4155)                      | Standard `Maildir` / `Maildir++`              | MeghaDūta v0.1.x On-Disk Layout                                                                | SQLite (WAL)                      | PostgreSQL                |
| :------------------------------- | :------------------------------------- | :-------------------------------------------- | :--------------------------------------------------------------------------------------------- | :-------------------------------- | :------------------------ |
| **Unit of storage**              | All mails concatenated in 1 file       | 1 file per message in `tmp/new/cur`           | Payload in `mail/new/<uuid>.eml` + envelope JSON + UUID marker files in `users/<u/>/{new,cur}` | Rows in B-tree + append-only WAL  | Heap + MVCC + WAL         |
| **Append locking**               | Global advisory lock (`fcntl`/`flock`) | **Lockless** (`tmp -> new`)                   | Lockless payload write; `tokio::sync::Mutex` on `.uidlist`                                     | Single writer, concurrent readers | Row-level locks, MVCC     |
| **Flag toggle cost**             | Rewrite whole file (GBs!)              | `rename()` appending `:2,S`                   | Update `.uidlist` + marker file                                                                | Single indexed `UPDATE`           | Single indexed `UPDATE`   |
| **Multi-folder / dedup**         | Duplicate bytes                        | Duplicate bytes or hardlinks                  | **Zero payload duplication** (`MessageReference` → `MailId`)                                   | Foreign key reference             | Foreign key + S3 blob     |
| **100k-message folder scan**     | Slow linear scan                       | O(N) `readdir`                                | O(N) JSON parse                                                                                | **O(log N) B-tree index**         | **O(log N) B-tree / GIN** |
| **Cross-process safe?**          | Fragile (`flock` vs `fcntl` mismatch)  | Yes for `tmp->new`; needs lock for `.uidlist` | **No in v0.1.x** (in-process `Mutex` only)                                                     | **Yes** (ACID)                    | **Yes** (clustered ACID)  |
| **Inspectable with Unix tools?** | `less` / `grep`                        | `mutt` / `less` / `grep`                      | `cat` / `jq` (not `mutt`-compatible yet)                                                       | `sqlite3` CLI                     | `psql` CLI                |

---

## 4. Locking Hazards: `Mutex` vs `flock(2)` vs `fcntl(2)`

1. **In-process `tokio::sync::Mutex`:** Only coordinates tasks inside **one OS process**. If `smtpd`, `worker`, and `imapd` run as separate processes against the same `.uidlist`, they can race and lose UID updates! (Scheduled for resolution in v0.2.0 via SQLite WAL transactions.)
2. **POSIX `fcntl(F_SETLKW)` pitfall:** Closing _any_ file descriptor to a file releases **all** `fcntl` locks held by that process on that inode - even locks opened by another thread!
3. **`flock(2)`:** Per-open-file-description lock (safer with threads), works well on local POSIX filesystems, **unreliable on legacy NFS**.
4. **Lease-based spool queues (MeghaDūta `QueueStorage`):** Instead of holding OS locks while running slow tasks, `claim_next` writes `status = Leased { worker_id, lease_expires_at }`. If a worker crashes (`kill -9`), its lease expires and another worker reclaims the job. `verify_lease` rejects stale commits if a paused worker wakes up after expiration!

---

## 5. Maildir++ Filename Flag Suffixes

Standard Maildir++ encodes flags alphabetically after `:2,` inside `cur/`:

| Letter | IMAP Flag   | Meaning                     |
| :----: | :---------- | :-------------------------- |
|  `D`   | `\Draft`    | Draft composition           |
|  `F`   | `\Flagged`  | Starred / urgent            |
|  `R`   | `\Answered` | Replied                     |
|  `S`   | `\Seen`     | Read                        |
|  `T`   | `\Deleted`  | Trashed / pending `EXPUNGE` |

Example: `<mail_id>:2,RS` = `\Answered` + `\Seen`. Letters are always sorted (`DFRST`) so flag updates are canonical.
