# Chapter 9 - POSIX Durability, Maildir++ & Content-Addressed Blobs

> **Part IV: Storage, Durability & Full-Text Search**  
> **Previous:** [Chapter 8 - SPF, DKIM, DMARC & ARC](../part3_security/ch08_spf_dkim_dmarc_and_arc.md) | **Next:** [Chapter 10 - SQLite WAL & Connection Pooling](ch10_sqlite_wal_and_connection_pooling.md)

Remember the custody contract from [Chapter 1](../part1_foundations/ch01_anatomy_of_internet_email.md): once `smtpd` returns `250 OK`, the remote server may immediately delete its copy. That promise holds **only** if you understand what happens between `file.write()` and the actual flash cells or spinning platters underneath Linux/macOS/Windows.

---

## 9.1 The OS Storage Stack & Why `write()` Is Not Durable

Calling `write(2)` does **not** put bytes on disk. It copies bytes into RAM inside the kernel's page cache and returns immediately:

```mermaid
flowchart TD
    APP["Application Buffer (Rust Vec / Bytes)"]
    PC["OS Kernel Page Cache (RAM)\nDirty pages flushed asynchronously"]
    FSJ["Filesystem Journal (ext4 / APFS / XFS)\nMetadata ordering"]
    DWC["Disk / NVMe Volatile Write Cache\n(Battery-backed or flushed via FUA)"]
    PLAT["Non-Volatile Storage\n(NAND Flash / Platters)"]

    APP -->|"write(2)"| PC
    PC -.->|"fsync(2) / sync_all()"| FSJ
    FSJ -.->|"barrier / cache flush"| DWC
    DWC -->|"stable media"| PLAT
```

If power vanishes while bytes sit in the page cache or disk write cache, you can wake up to a **0-byte file**, a **half-written message**, or a **missing directory entry** - even though `write()` returned `Ok`!

### Crash Consistency Matrix

To make a write atomic and durable against `kill -9` or sudden power loss, MeghaDūta uses the classic **POSIX Atomic Delivery Sequence**:

```text
1. create(tmp/<id>)
2. write_all(tmp/<id>, bytes)
3. fsync(tmp/<id>)          <-- file.sync_all(): data + inode metadata on media
4. close(tmp/<id>)
5. rename(tmp/<id>, new/<id>) <-- atomic directory-entry swap on same filesystem
6. fsync(new/)              <-- parent directory sync: directory entry on media!
```

| Crash Point                 | State on Reboot                                      | Message Lost After `250 OK`? |
| :-------------------------- | :--------------------------------------------------- | :--------------------------: |
| Before step 3 (`fsync`)     | Partial orphan file in `tmp/`                        |  No (`250 OK` not sent yet)  |
| Between step 3 and 5        | Complete orphan in `tmp/`, absent from `new/`        |  No (`250 OK` not sent yet)  |
| After step 5, before step 6 | Might revert to absent on some FSes after power loss |  Risk eliminated by step 6!  |
| After step 6 (`fsync(dir)`) | Complete file visible in `new/` atomically           | **No - guaranteed durable!** |

> **Critical Subtlety:** `rename(2)` is only atomic within the **same filesystem/mount point**. Never place `tmp/` on `/tmp` (often `tmpfs`) and `new/` on `/var/mail` (ext4). Always create temporary siblings in the same directory (`temp_sibling()`).

---

## 9.2 `mbox` vs. `Maildir++` vs. Relational vs. Object Stores

| Storage Format                          | Concurrency                          | Power-Loss Safety                              | Multi-Folder / Zero-Dup                   | Query Scale         |
| :-------------------------------------- | :----------------------------------- | :--------------------------------------------- | :---------------------------------------- | :------------------ |
| **`mbox`** (one giant file per folder)  | Global file lock required            | Poor (flag edit / delete rewrites entire file) | Duplicate bytes                           | O(file size)        |
| **`Maildir++`** (one file per message)  | Lockless `tmp -> new` delivery       | **Excellent** (atomic `rename(2)`)             | Zero dup via `MessageReference -> MailId` | O(N) directory scan |
| **`Maildir++` + SQLite WAL (`v0.2.0`)** | ACID `BEGIN IMMEDIATE` + reader pool | **Excellent** (`synchronous = FULL`)           | Zero dup + SHA-256 `attachment_blobs`     | Indexed O(log N)    |
| **PostgreSQL + S3 (`v0.3.0+`)**         | Multi-node cluster ACID              | **Excellent** (replicated WAL)                 | Foreign key + CAS object store            | Clustered scale     |

### Why `mbox` Lost

In `mbox`, messages are concatenated inside one file separated by `"From "` lines. Changing a single `\Seen` flag or deleting message 1 out of 10,000 requires locking and rewriting the whole file - and if a message body contains a line starting with `"From "`, it must be escaped as `">From "` (`mboxo`/`mboxrd` corruption!).

---

## 9.3 MeghaDūta's `Maildir++` On-Disk Layout

When `maildir_root = "/var/mail/meghaduta"` and `spool_dir = "/var/spool/meghaduta"`:

```text
/var/mail/meghaduta/
├── mail/                              # Immutable canonical Mail payloads (MailRepository)
│   └── <mail_id>.eml                  # Exact RFC 5322 bytes (DKIM-safe!)
│   └── <mail_id>.env.json             # Transport Envelope metadata
├── metadata/                          # MaildirMetadataRepository sidecars (when backend="maildir")
│   └── <mail_id>.meta.json
├── blobs/                             # v0.2.0 content-addressed SHA-256 attachment store
│   └── <first-2-hex>/
│       └── <64-hex-sha256>.bin
└── users/
    └── alice/                         # INBOX root (Maildir++)
        ├── tmp/                       # Staging area (orphans safe to reap > 24h)
        ├── new/                       # Unseen markers (<mail_id>)
        ├── cur/                       # Seen/flagged markers (<mail_id>:2,DFRST)
        ├── .uidlist                   # Project-specific monotonic UID index (maildir backend)
        └── .Sent/                     # Subfolder (leading dot + maildirfolder marker)
            ├── maildirfolder
            ├── tmp/  new/  cur/  .uidlist

/var/spool/meghaduta/
├── queue/<job_id>.json                # FilesystemQueueStorage (maildir backend)
├── delivery/<delivery_id>.json        # FilesystemDeliveryRepository (maildir backend)
├── meghaduta.db (-wal, -shm)          # SQLite WAL database (sqlite backend, v0.2.0)
└── search_index/                      # Tantivy derived index (search_enabled = true, v0.2.0)
```

### Standard Maildir++ Flag Suffixes (`:2,<flags>`)

In `cur/`, flags are encoded alphabetically after `:2,` (matching Dovecot/Courier conventions):

| Letter | IMAP Flag   | Meaning                     |
| :----: | :---------- | :-------------------------- |
|  `D`   | `\Draft`    | Draft message               |
|  `F`   | `\Flagged`  | Starred / urgent            |
|  `R`   | `\Answered` | Replied to                  |
|  `S`   | `\Seen`     | Read by user                |
|  `T`   | `\Deleted`  | Trashed / pending `EXPUNGE` |

### Path-Traversal Hardening

Because usernames and folder names arrive over untrusted IMAP/POP3/SMTP sockets, **every** path segment passes through `validate_safe_path_segment`:

- Rejects empty strings, `/`, `\`, `..`, `\0`, and ASCII control characters.
- `FolderId::parse` also rejects leading `.` (so a client cannot spoof `.uidlist` or `..`!).
- `FilesystemBlobStore` only accepts exact 64-character lowercase hexadecimal SHA-256 strings.

---

## 9.4 Content-Addressed SHA-256 Attachment Deduplication (`v0.2.0`)

Suppose 500 employees receive the same 4 MiB quarterly PDF report in 500 separate emails:

- **Without deduplication:** `500 × 4 MiB = 2,000 MiB` of identical attachment bytes stored!
- **With `FilesystemBlobStore`:**
  1. `worker`'s `MimeParseTask` walks every `PartBody::Leaf` in the parsed `MimeTree` and decodes its body (`part.decode_body()`).
  2. Computes `sha256 = ring::digest::SHA256(bytes)` (64 lowercase hex chars).
  3. Checks `<maildir_root>/blobs/<sha256[..2]>/<sha256>.bin`. If it **already exists**, zero bytes are written!
  4. If absent, writes atomically via `tmp -> sync_all -> rename`.
  5. When `backend = "sqlite"`, `SqliteAttachmentStore` records `(mail_id, part_index, sha256, content_type, size_bytes)` in `attachment_blobs`.
  6. Note the **2-hex-char fan-out directory** (`blobs/a3/...`): splits blobs across 256 subdirectories so no single directory hits millions of entries and degrades filesystem lookup speed.

> **Important Invariant:** Deduplication **never mutates the canonical RFC 5322 `.eml` file** (`MailRepository`). Exact original headers and body bytes stay preserved for DKIM verification and forensic fidelity.

---

## 9.5 Where Pure Maildir++ Hits Its Ceiling

Maildir++ excels for single-node zero-dependency setups (`backend = "maildir"`), but has two fundamental limits:

1. **O(N) directory scans:** `claim_next()`, `list_due()`, and large `.uidlist` rewrites scale linearly with file count.
2. **In-process `tokio::sync::Mutex`:** Only coordinates async tasks _inside one OS process_. If `smtpd`, `worker`, and `imapd` run as separate OS processes against the same `.uidlist` JSON file, concurrent writes can race and lose UID updates! (Preserving `unsafe_code = "forbid"` means avoiding raw `libc::flock` FFI.)

---

## Where We Go Next

We want to **keep** Maildir++'s unbeatable properties for immutable raw message payloads - while gaining ACID transactions, composite indexes, safe multi-process coordination, and bounded reader concurrency without running an external Postgres cluster.

In **[Chapter 10 - SQLite WAL & Connection Pooling](ch10_sqlite_wal_and_connection_pooling.md)**, we build the `v0.2.0` hybrid persistence layer (`meghaduta-storage-sqlite`), exploring WAL internals, `BEGIN IMMEDIATE`, numeric timestamps, schema `v2`, and Tokio `spawn_blocking` reader pooling.
