# Lab 3 - Crash Consistency & Maildir Inspection

**Goal:** Verify MeghaDūta's POSIX atomic persistence sequence and observe what happens across `tmp/`, `new/`, `cur/`, `.uidlist`, and `$SPOOL_DIR/queue/`.

---

## Step 1: Deliver a Message and Snapshot Directory Layout

After sending one message (Lab 1), run:

```sh
ls -la local-run/maildir/mail/tmp local-run/maildir/mail/new local-run/maildir/mail/envelopes
cat local-run/maildir/users/alice/.uidlist
cat local-run/spool/queue/*.json
```

Notice:

- `mail/tmp/` is **empty** after commit.
- `mail/new/<mail_id>.eml` holds raw immutable RFC 5322 bytes.
- `mail/envelopes/<mail_id>.json` holds the transport envelope separately.
- `users/alice/new/<mail_id>` is a lightweight marker pointing to the canonical `MailId`.

## Step 2: Simulate an Uncommitted Partial Write in `tmp/`

```sh
printf 'HALF WRITTEN GARBAGE' > local-run/maildir/mail/tmp/crashed.tmp
./target/debug/meghaduta-cli mailbox-list --maildir-root ./local-run/maildir --user alice
```

Confirm IMAP/POP3/CLI **never see** `crashed.tmp`.

## Step 3: Observe Flag Transitions (`new/` → `cur/`)

Log into IMAP (see [`quickstart.md`](../00_start_here/quickstart.md)), run `STORE 1 +FLAGS (\Seen \Flagged)`, and re-list `users/alice/new/` and `users/alice/cur/`:

- The marker moved from `new/<mail_id>` to `cur/<mail_id>:2,FS`.
- **`mail/new/<mail_id>.eml` was never modified** (check `mtime` / `sha256sum`!).

## Reflection Questions

1. Why is `dir_fd.sync_all()` needed _after_ `fs::rename()` on ext4/XFS?
2. What happens if `worker` crashes 2 seconds after claiming a `ProcessingJob`?
3. Why does running two `imapd` processes against the same `.uidlist` require moving from `tokio::sync::Mutex` to SQLite WAL (v0.2.0)?
