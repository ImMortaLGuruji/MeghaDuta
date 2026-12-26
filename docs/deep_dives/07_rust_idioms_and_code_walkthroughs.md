# Deep Dive 7 - Rust Idioms & End-to-End Code Walkthroughs

> **Purpose:** Connects every architectural diagram directly to the exact Rust files, structs, traits, and idioms in MeghaDūta.

---

## 1. Six Rust Patterns Used Across the Workspace

1. **Newtypes & "Parse, Don't Validate":**
   - [`EmailAddress`](../../mail/meghaduta-domain/src/value_objects.rs), [`Hostname`](../../mail/meghaduta-domain/src/value_objects.rs), [`FolderId`](../../mail/meghaduta-domain/src/ids.rs), [`MailId`](../../mail/meghaduta-domain/src/ids.rs), [`Uid`](../../mail/meghaduta-domain/src/ids.rs) have private inner fields and validating `parse()` / `new()` constructors. Once a function accepts `FolderId`, path traversal (`../`) is **impossible by construction**.
2. **Zero-Copy Reference-Counted Buffers (`bytes::Bytes`):**
   - `Message` stores `Bytes` (an immutable `Arc`-like byte slice). `MimePart` children slice into the parent `Bytes` buffer with `slice(start..end)` - zero heap copies of a 25 MB attachment across MIME parts or processors.
3. **Inward Port Traits (`Arc<dyn Trait>`):**
   - `meghaduta-domain/src/ports.rs` defines `MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`, and `DnsResolver`. Layer 5 implements them; Layer 2/3 depend only on the traits - allowing instant in-memory mocks in tests.
4. **Typed Errors (`thiserror`) vs Context Chains (`anyhow`):**
   - Library crates expose explicit enums (`DomainError`, `SmtpError`, `QueueError`, `MimeError`, `DeliveryError`) with `retryable: bool` where appropriate. Only `apps/*` use `anyhow::Result` to attach operator context strings.
5. **RAII Guards (`Drop`):**
   - `ConnectionPermit` (global + per-IP semaphore release) and `Pop3LockGuard` (exclusive POP3 mailbox unlock) guarantee resources are released even on early `?` returns, disconnects, or timeouts.
6. **Zero-`unsafe`, Zero-Panic Workspace Lints:**
   - Root `Cargo.toml` enforces `unsafe_code = "forbid"`, `missing_docs = "warn"`, `unwrap_used = "deny"`, and `expect_used = "deny"`.

---

## 2. Walkthrough A - Inbound SMTP Message (`smtpd` → Maildir + Queue)

Trace one email from TCP handshake to `250 OK`:

1. **Composition Root ([`apps/smtpd/src/main.rs`](../../apps/smtpd/src/main.rs)):**
   - Parses CLI flags → calls `load_config` (`meghaduta-config`) → initializes `tracing` (`meghaduta-telemetry`).
   - Loads `TlsConfig` (warns loudly if missing) and `FileAuthVerifier`.
   - Instantiates `MaildirMailRepository`, `FilesystemQueueStorage`, `HickoryDnsResolver`, and `DmarcProcessor` (which runs SPF + DKIM once each internally, avoiding duplicate DNS lookups!).
   - Binds Port 25 relay listener (and Ports 587/465 submission listeners if TLS + users file are present).
2. **Accept & Rate-Limit ([`protocols/meghaduta-smtp/src/server.rs`](../../protocols/meghaduta-smtp/src/server.rs)):**
   - `NetworkListener::accept()` acquires a `ConnectionPermit` enforcing global and per-IP caps.
   - Spawns a Tokio task for the connection; for Port 465 performs TLS handshake immediately before sending `220`.
3. **Framing ([`protocols/meghaduta-smtp/src/codec.rs`](../../protocols/meghaduta-smtp/src/codec.rs)):**
   - `SmtpCodec::decode()` scans at most `1,000` bytes for `<CRLF>`, immediately rejecting `NUL`, bare `<LF>`, bare `<CR>`, and lines > 1,000 octets.
   - In `CodecMode::Data`, unstuffs leading `..` → `.`, enforces `max_message_bytes`, and signals `SmtpFrame::EndOfData` on `.<CRLF>`.
4. **State Machine ([`protocols/meghaduta-smtp/src/session.rs`](../../protocols/meghaduta-smtp/src/session.rs)):**
   - `MAIL FROM`: checks auth on submission, checks `sender_authorized` (including `local_domains`), rejects null sender `<>` on submission, checks declared `SIZE=`.
   - `RCPT TO`: enforces `max_recipients` and **anti-open-relay check** (`550 5.7.1 Relaying denied` for external domains on unauthenticated Port 25).
   - `DATA`: applies 300-second total `DATA` deadline, checks duplicate `From:`, validates RFC 5322 `From:` ownership on submission.
5. **Two-Phase Commit:**
   - **Phase 1a:** Runs `inband_processors` (`DmarcProcessor`). `Reject` returns `550 5.7.1` immediately; `Retry` returns `451 4.7.1`; `Quarantine` tags the message for `on_mail_quarantined`.
   - **Phase 1b:** Calls `mail_repo.store(&mail)` → atomic `tmp/ -> sync_all() -> rename() -> new/` + parent dir `fsync`.
   - **Phase 2:** Calls `notifier.on_mail_accepted(mail.id)` → persists `ProcessingJob` JSON in `$SPOOL_DIR/queue/`. **If enqueue fails, deletes the orphaned payload and returns `451 4.3.0` (never lies with `250 OK`).**
   - Only now emits `250 2.0.0 OK: queued as <mail_id>`.

---

## 3. Walkthrough B - Background Worker (`worker` → Local Inbox or Outbound Relay)

1. **Composition Root ([`apps/worker/src/main.rs`](../../apps/worker/src/main.rs)):**
   - Registers 3 declarative tasks in `meghaduta-scheduler::SequentialExecutor`:
     1. `mime-parse` (deps: `[]`) - parses `Mail` with `MimeParser`
     2. `metadata-persist` (deps: `["mime-parse"]`) - saves `MailMetadata`
     3. `recipient-route` (deps: `["metadata-persist"]`) - checks `cfg.server.local_domains`: local recipients get a `MessageReference` in `INBOX`; external recipients get a `Delivery` record in `$SPOOL_DIR/delivery/`.
   - Compiles topological wave plan at startup (`compile_waves()`), rejecting missing/cyclic dependencies.
   - Registers `WorkerRuntimeService` with `LifecycleSupervisor` for clean `start_all()` / `stop_all()`.
2. **Polling Tick (every 5 seconds):**
   - Claims eligible `ProcessingJob`s (including expired stale leases) with a 60-second lease.
   - Runs `pipeline.run(&mail)`. Calls `ack_complete` on success or `reschedule` (30s backoff) on error.
   - Calls `delivery_svc.process_due(cli.batch_size)` to drive outbound MX relays.

---

## 4. Walkthrough C - Outbound Delivery & DSN (`meghaduta-delivery`)

1. `DeliveryPlanner::plan(&domain)` queries MX (falling back to implicit A/AAAA if empty), sorts by preference, skips `self-MX`, and filters every IP through `is_routable_ip` (blocking loopback, RFC 1918, link-local, CGNAT, multicast, ULA, and IPv4-mapped IPv6 `::ffff:127.0.0.1`).
2. `OutboundRelayEngine::send_to_addr` runs `EHLO`, `MAIL FROM`, `RCPT TO`, `DATA` (dot-stuffed via `dot_stuff()`), and `QUIT`.
3. Outcomes:
   - `2xx` → `DeliveryStatus::Delivered`.
   - `4xx` or connect error → tries next address/MX; if all fail, exponential backoff retry (up to `max_attempts`).
   - `5xx` (or retries exhausted) → `PermanentFailure`; if `reverse_path` is non-null, `DsnGenerator::build_dsn` creates a valid **RFC 3464 `multipart/report`** bounce with `ReversePath::Null` and `Auto-Submitted: auto-replied`, stores it in `MailRepository`, and schedules a `Delivery` record so the bounce is delivered.

---

## 5. Walkthrough D - Access Daemons (`imapd` & `pop3d`)

- **`ImapSession` ([`protocols/meghaduta-imap/src/session.rs`](../../protocols/meghaduta-imap/src/session.rs)):**
  - Enforces TLS before `LOGIN` (advertising `LOGINDISABLED` in plaintext when required).
  - `SELECT`/`EXAMINE` returns `EXISTS`, `FLAGS`, `UIDVALIDITY`, `UIDNEXT`.
  - `FETCH` marks `\Seen` on `BODY[]` (not on `BODY.PEEK[]`).
  - `STORE` respects `.SILENT`.
  - `SEARCH` rejects unknown criteria with `NO` instead of matching everything.
  - `EXPUNGE` computes exact decremented sequence numbers (`idx + 1 - removed`).
  - `IDLE` subscribes to `EventBus`, filters by **both `user` and `folder`**, resyncs on `Lagged`, and exits cleanly on `Closed`.
- **`Pop3Session` ([`protocols/meghaduta-pop3/src/session.rs`](../../protocols/meghaduta-pop3/src/session.rs)):**
  - Enforces `Pop3LockManager` exclusive per-user lock on `PASS` (returning `-ERR [IN-USE]` to concurrent sessions).
  - Requires authentication for `NOOP` and all mailbox commands.
  - Buffers dot-stuffed `RETR` payload into a single write.
  - Purges `DELE`-marked messages only on `QUIT`.
