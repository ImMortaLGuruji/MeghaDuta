# Chapter 14 - Rust Idioms & End-to-End Code Walkthroughs

> **Part V: Architecture, Concurrency & Rust Implementation**  
> **Previous:** [Chapter 13 - Workspace Crates, Tokio Async & Lifecycle FSM](ch13_workspace_crates_and_async_runtime.md) | **Next:** [Chapter 15 - Wire Traces, Testing, CI & Roadmap](../part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)

This chapter bridges textbook theory and actual MeghaDūta source code. First we examine the six Rust idioms enforced workspace-wide, then we trace all five live execution paths from TCP socket to disk and back.

---

## 14.1 Six Idiomatic Rust Rules Enforced Workspace-Wide

Root `Cargo.toml` enforces compiler lints across all 27 crates:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"
missing_docs = "warn"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
```

1. **"Parse, Don't Validate" Newtypes (`ADR-005`):**
   - Instead of passing raw `String` everywhere and hoping someone remembered to check for `../`, constructors (`EmailAddress::parse`, `Hostname::parse`, `FolderId::parse`, `MailId::parse`, `Uid::new`) validate _once_ at the boundary and return an unforgeable type.
   - If a function accepts `folder: &FolderId`, it is **structurally impossible** for `folder` to contain `/`, `\`, `..`, `\0`, or a leading `.`.
2. **Typed Errors in Libraries, Context in Binaries (`ADR-014`):**
   - Every library crate defines a `thiserror` enum (`DomainError`, `MimeError`, `SmtpError`, `ImapError`, `Pop3Error`, `QueueError`, `SqliteStorageError`, `SearchError`), carrying structured retryability flags (`retryable: bool`).
   - Only `apps/*/src/main.rs` uses `anyhow::Result` with `.context(...)` for operator-friendly startup diagnostics.
3. **Zero Unchecked Panics:**
   - `unwrap_used = "deny"` and `expect_used = "deny"` guarantee malformed packets, corrupt `.json` spool files, or truncated Base64 payloads return typed `Err(...)` values rather than crashing a daemon serving thousands of users.
4. **Zero-Copy Payloads (`bytes::Bytes`):**
   - `Message` and `PartBody::Leaf(Bytes)` share immutable reference-counted buffers across MIME parsing, DKIM hashing, and outbound relay.
5. **RAII Resource Guards:**
   - `ConnectionPermit` decrements global and per-IP counters automatically on `Drop` (even if a session task errors out).
   - `Pop3LockGuard` releases in-process mailbox locks automatically on `Drop`.
6. **Secret Redaction & Zeroization:**
   - `SecretString` redacts passwords in `Debug` output; `zeroize` wipes key buffers on drop.

---

## 14.2 Walkthrough 1: Inbound SMTP Relay (`smtpd`)

Trace `POST -> Port 25` through `apps/smtpd/src/main.rs`, `protocols/meghaduta-smtp/src/session.rs`, and `mail/meghaduta-domain/src/auth_processors.rs`:

1. `NetworkListener::bind` wraps `tokio::net::TcpListener` with `ConnectionLimiter`.
2. `accept()` acquires a `ConnectionPermit` (rejecting floods above `max_connections` / `max_connections_per_ip`) and spawns a per-connection task.
3. `SmtpSession::run` sends `220 <hostname> ESMTP`, reads commands via `SmtpCodec` (enforcing `1,000`-octet lines, strict `<CRLF>`, zero `NUL`s).
4. On `STARTTLS`, `TlsAcceptor::accept` wraps the stream in `tokio_rustls::server::TlsStream`, resets session state to `GREETED`, and re-requires `EHLO`.
5. On `RCPT TO:<bob@local.test>`, unauthenticated Port 25 checks `local_domains` (rejecting external recipients with `550 5.7.1 Relaying denied`).
6. On `DATA` end (`<CRLF>.<CRLF>`), `SmtpSession` rejects duplicate `From:` headers, builds `Mail`, and runs `inband_processors`:
   - `DmarcProcessor::with_verifier(dns, Arc::new(RingDkimVerifier::new()))` executes:
     - `SpfProcessor::evaluate` (recursive `include:`, `a`, `mx`, `ip4:`, `ip6:`, `redirect=`, shared 10-lookup / 2-void-lookup `SpfBudget`).
     - `DkimProcessor::evaluate` (unfolds `DKIM-Signature`, rejects `l=`, fetches `<selector>._domainkey.<d>`, delegates `bh=` + RSA-SHA256/Ed25519 signature check to `RingDkimVerifier`).
     - DMARC alignment check against `_dmarc.<from-domain>`; `p=reject` returns `550 5.7.1` immediately!
7. **Phase 1 commit:** `mail_repo.store(&mail)` writes `<mail_id>.eml` atomically (`tmp -> sync_all -> rename`).
8. **Fail-closed queue handoff:** `notifier.on_mail_accepted(mail.id)` calls `queue.enqueue_mail(...)` (into `FilesystemQueueStorage` or `SqliteQueueStorage`). If enqueue fails, `mail_repo.delete(&mail.id)` rolls back the payload and replies **`451 4.3.0`**!

---

## 14.3 Walkthrough 2: Background Pipeline (`worker`)

Trace `apps/worker/src/main.rs`:

1. At startup, `worker` selects stores based on `cfg.storage.backend` (`"maildir"` vs `"sqlite"`), opens `FilesystemBlobStore`, optionally opens `TantivySearchIndex`, compiles DAG waves with `SequentialExecutor::compile_waves()`, and starts `LifecycleSupervisor`.
2. Every 5 s tick:
   - Claims eligible jobs (`queue_svc.claim("worker-1", Duration::from_secs(60))`). In SQLite mode, `claim_next` executes inside `BEGIN IMMEDIATE`, picking pending, due deferred, or expired leases ordered by `priority ASC, created_at_ms ASC`.
   - Loads canonical `Mail` via `mail_repo.load(&job.mail_id)`.
   - Runs the 3-task sequential pipeline:
     1. **`MimeParseTask`:** Calls `MimeParser::parse_message`, walks all `PartBody::Leaf` nodes, decodes Base64/QP, writes SHA-256 blobs via `FilesystemBlobStore::put_blob` (skipping duplicates!), and records `(mail_id, part_index, sha256, content_type, size_bytes)` in `SqliteAttachmentStore` when `backend = "sqlite"`.
     2. **`MetadataPersistTask`:** Persists `MailMetadata` via `MetadataRepository::save`.
     3. **`RouteRecipientsTask`:** For each `forward_path`, if `is_local_domain(addr.domain())`, appends a `MessageReference` (allocating next monotonic `Uid`), extracts a `SearchDocument`, and indexes it in `TantivySearchIndex` (logging a warning without failing delivery if indexing errors). Otherwise, saves an outbound `Delivery` record.
   - Acknowledges job completion (`queue_svc.ack_complete`), or calls `reschedule` on error.
3. Calls `delivery_svc.process_due(cli.batch_size)`.

---

## 14.4 Walkthrough 3: Outbound Relay & Bounce (`meghaduta-delivery`)

Trace `DeliveryService::process_due`:

1. Calls `delivery_repo.list_due(batch_size)` (`Queued` or `TransientFailure` with `next_attempt_at <= now`).
2. `DeliveryPlanner` resolves `MX` records (falling back to `A`/`AAAA` on `NODATA`, rejecting Null MX `0 .`), resolves IPs, blocks SSRF targets (including `to_ipv4_mapped()`), and blocks self-MX loops.
3. `OutboundRelayEngine` connects to each MX in ascending preference order, sends `EHLO`/`MAIL FROM`/`RCPT TO`/`DATA` (dot-stuffed), and inspects reply codes:
   - `2xx` -> `DeliveryStatus::Delivered`.
   - `4xx` / timeout -> tries **next MX**; if all fail, transitions to `TransientFailure` with exponential backoff (or `PermanentFailure` if `attempts >= max_attempts`).
   - `5xx` -> immediate `PermanentFailure`.
4. On `PermanentFailure`, `DsnGenerator` emits an RFC 3464 `multipart/report` bounce with `MAIL FROM:<>` and `Auto-Submitted: auto-replied`, storing it and scheduling a bounce `Delivery` (unless the original sender was already null `<>`).

---

## 14.5 Walkthrough 4: IMAP4rev2 Access (`imapd`)

Trace `apps/imapd/src/main.rs` -> `protocols/meghaduta-imap/src/session.rs`:

1. `imapd` binds Port 993, selects `MaildirMailboxRepository` or `SqliteMailboxRepository`, and attaches `TantivySearchIndex` when `cfg.storage.search_enabled = true`.
2. Greeting advertises `LOGINDISABLED` over plaintext when `require_tls_for_auth = true`.
3. `LOGIN` verifies Argon2id credentials via `FileAuthVerifier` (with timing equalization for unknown users).
4. `SELECT INBOX` returns `EXISTS`, `FLAGS`, `UIDVALIDITY`, `UIDNEXT`.
5. `SEARCH`:
   - Flag tokens -> scan `refs`.
   - `FROM`/`TO`/`SUBJECT`/`BODY`/`TEXT` -> query `TantivySearchIndex` (scoped to `Occur::Must` `user` + `folder`) and intersect with live `refs`, or fall back to direct scan when search is disabled.
   - `SINCE`/`BEFORE`/`ON`/`LARGER`/`SMALLER` -> evaluate `received_at.date()` or `message.size_bytes()`.
   - Unknown tokens -> `NO Unsupported SEARCH criteria`.
6. `FETCH` handles `BODY.PEEK[HEADER]`, byte-range partials `<offset.count>`, `BODYSTRUCTURE`, `RFC822.SIZE`, and preserves `\Seen` on `.PEEK`.
7. `EXPUNGE` snapshots `before` so `* <seq> EXPUNGE` decrements accurately (`idx + 1 - removed`).
8. `IDLE` loops on `tokio::select!` over `EventBus`, `poll_interval` (`(count, max_uid)` watermark check every 2 s), and `stream.read_buf(read_buf)`.

---

## 14.6 Walkthrough 5: POP3 Access (`pop3d`)

Trace `apps/pop3d/src/main.rs` -> `protocols/meghaduta-pop3/src/session.rs`:

1. `pop3d` selects `MaildirMailboxRepository` or `SqliteMailboxRepository` (plus `SqliteMailboxLockRepository` in SQLite mode).
2. `PASS` verifies TLS + Argon2id, acquires the distributed SQLite lease (if enabled) and in-process `Pop3LockGuard` (returning `-ERR [IN-USE]` if busy), and loads the immutable mailbox snapshot.
3. `RETR` streams dot-stuffed bytes in a single buffered write (`write_dot_stuffed_body`).
4. `DELE` records indices in memory; only `QUIT` marks `\Deleted` and calls `expunge()`.
5. Both `QUIT` and EOF release the distributed SQLite lock cleanly; if `pop3d` crashes, lease expiry (`300s`) lets a fresh session recover automatically.

---

## Where We Go Next

You have read the architecture, every crate boundary, and every runtime walkthrough. In our final chapter - **[Chapter 15 - Wire Traces, Testing, CI & Roadmap](../part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)** - we put raw byte transcripts right in front of your eyes, examine the 4-tier testing pyramid and 5 CI quality gates that guard every commit, and map the road to `v0.3.0` and `v1.0.0`.
