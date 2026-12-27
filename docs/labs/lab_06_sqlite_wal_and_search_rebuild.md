# Lab 6 - SQLite WAL Inspection & Tantivy Search Rebuild

> **Previous:** [Lab 5 - Build a Custom Pipeline Processor](lab_05_build_custom_processor.md) | **Next:** [Handbook Index](../INDEX.md)  
> **Companion Reading:** [Chapter 10 - SQLite WAL & Connection Pooling](../handbook/part4_storage/ch10_sqlite_wal_and_connection_pooling.md) & [Chapter 11 - Full-Text Search with Tantivy](../handbook/part4_storage/ch11_full_text_search_with_tantivy.md)

**Time:** 25-30 minutes

In this lab you will run MeghaDūta with the `v0.2.0` hybrid storage stack (`Maildir++` payloads + `SQLite WAL v2` metadata/queue/delivery/attachments/POP3 locks + `Tantivy` search), inspect live WAL tables, deliberately **delete** the search index, and prove it is strictly non-authoritative by rebuilding it from scratch.

---

## Step 1: Configure Hybrid SQLite + Tantivy Storage

Create `config-v020.toml`:

```toml
version = 1

[server]
hostname = "mx1.local.test"
local_domains = ["local.test"]

[smtp]
relay_listen = "127.0.0.1:2525"
submission_listen = "127.0.0.1:2587"
submissions_listen = "127.0.0.1:2465"

[imap]
listen = "127.0.0.1:2143"

[pop3]
listen = "127.0.0.1:2110"

[storage]
backend = "sqlite"
maildir_root = "./lab-data/maildir"
spool_dir = "./lab-data/spool"
sqlite_path = "./lab-data/spool/meghaduta.db"
search_enabled = true
search_index_path = "./lab-data/spool/search_index"

[telemetry]
level = "info"
json = false

[security]
require_tls_for_auth = false
users_path = "./lab-data/users.db"
```

Validate the configuration and provision a user:

```sh
cargo run -p meghaduta-cli -- config-check --config config-v020.toml
echo "lab-secret" | cargo run -p meghaduta-cli -- user-add --users-file ./lab-data/users.db --username alice --password-stdin
```

Expected output:

```text
Configuration valid (version=1, hostname=mx1.local.test)
Updated user 'alice' in ./lab-data/users.db
```

---

## Step 2: Run the Daemons and Deliver a Message

Start `smtpd`, `worker`, and `imapd` in separate terminals:

```sh
cargo run -p smtpd -- --config config-v020.toml
cargo run -p worker -- --config config-v020.toml
cargo run -p imapd -- --config config-v020.toml
```

Connect to SMTP on `127.0.0.1:2525` (`nc 127.0.0.1 2525`) and send a test message:

```text
EHLO learner.test
MAIL FROM:<bob@example.org>
RCPT TO:<alice@local.test>
DATA
From: bob@example.org
To: alice@local.test
Subject: WAL Checkpoint Lab

Testing Tantivy indexing and SQLite durability.
.
QUIT
```

Wait up to 5 seconds for `worker` to pick up the job from `queue_jobs`, store metadata, append to `message_references`, and index the message into Tantivy.

---

## Step 3: Inspect SQLite WAL Files & Tables

List the spool directory and notice `-wal` and `-shm` alongside `meghaduta.db`:

```sh
ls -la ./lab-data/spool/
```

Inspect the schema version, folder UID counter, queue status, and mailbox references (requires `sqlite3` CLI):

```sh
sqlite3 ./lab-data/spool/meghaduta.db "PRAGMA journal_mode;"
sqlite3 ./lab-data/spool/meghaduta.db "SELECT * FROM schema_migrations;"
sqlite3 ./lab-data/spool/meghaduta.db "SELECT user, folder, uid_validity, next_uid FROM folders;"
sqlite3 ./lab-data/spool/meghaduta.db "SELECT uid, mail_id, flags_json FROM message_references;"
sqlite3 ./lab-data/spool/meghaduta.db "SELECT priority, attempts, status_kind FROM queue_jobs;"
sqlite3 ./lab-data/spool/meghaduta.db "SELECT mail_id, part_index, sha256, content_type, size_bytes FROM attachment_blobs;"
sqlite3 ./lab-data/spool/meghaduta.db "SELECT user, owner, expires_ms FROM pop3_locks;"
```

Also inspect via `meghaduta-cli`:

```sh
cargo run -p meghaduta-cli -- mailbox-list --maildir-root ./lab-data/maildir --sqlite-path ./lab-data/spool/meghaduta.db --user alice --folder INBOX
```

---

## Step 4: Query, Destroy, and Rebuild the Search Index

Run a full-text search query:

```sh
cargo run -p meghaduta-cli -- search-query --index-path ./lab-data/spool/search_index --user alice --folder INBOX --query "durability"
```

Now simulate total index corruption by deleting the entire search directory:

```sh
rm -rf ./lab-data/spool/search_index
```

Confirm your canonical email is still completely safe in Maildir++ + SQLite, then rebuild the index from canonical storage:

```sh
cargo run -p meghaduta-cli -- search-rebuild \
  --maildir-root ./lab-data/maildir \
  --sqlite-path ./lab-data/spool/meghaduta.db \
  --index-path ./lab-data/spool/search_index \
  --user alice \
  --folder INBOX
```

Re-run the search query and confirm you get the exact same `uid` and `mail_id` back.

---

## Step 5: Test IMAP `SEARCH`, `FETCH` Partial, and `BODYSTRUCTURE`

Connect to `127.0.0.1:2143` (`nc 127.0.0.1 2143`):

```text
A1 LOGIN alice lab-secret
A2 SELECT INBOX
A3 SEARCH SUBJECT "Checkpoint"
A4 FETCH 1 (BODY.PEEK[HEADER])
A5 FETCH 1 (BODY.PEEK[]<0.24>)
A6 FETCH 1 (BODYSTRUCTURE)
A7 LOGOUT
```

Notice that `A4` and `A5` use `BODY.PEEK`, so the message's `\Seen` flag remains unset in SQLite `message_references.flags_json`.

---

## Self-Check Questions (with Answers)

1. **Why does `meghaduta-storage-sqlite` use `BEGIN IMMEDIATE` instead of `BEGIN DEFERRED`?**
   - _Answer:_ Two concurrent `DEFERRED` readers upgrading to writes deadlock immediately without honoring `busy_timeout`; `BEGIN IMMEDIATE` reserves the write lock upfront.
2. **Why does `queue_jobs` store both `created_at_ms` (`INTEGER`) and `created_at` (`TEXT`)?**
   - _Answer:_ RFC 3339 strings sort incorrectly when fractional seconds differ (`"Z" > "."`); integer Unix-ms guarantees exact SQL range comparisons.
3. **What happens if `search_index` is deleted while `meghaduta.db` and `maildir/` are intact?**
   - _Answer:_ Zero emails or flags are lost; `meghaduta-cli search-rebuild` reconstructs the full inverted index idempotently via `doc_key`.
4. **Why does `meghaduta-imap` intersect Tantivy hits against `mailbox_repo.list_references`?**
   - _Answer:_ Ensures expunged or stale index entries can never leak into IMAP `SEARCH` responses.
5. **How does an `IDLE` client learn about a message delivered by a separate `worker` process?**
   - _Answer:_ `ImapSession::handle_idle` polls the `(count, max_uid)` watermark every `2s` (configurable) alongside in-process `EventBus` push.

---

## Cleanup

Stop the daemons and remove temporary lab data:

```sh
rm -rf ./lab-data config-v020.toml
```
