# Chapter 13 - Workspace Crates, Tokio Async & Lifecycle FSM

> **Part V: Architecture, Concurrency & Rust Implementation**  
> **Previous:** [Chapter 12 - System Architecture & Decoupled Lifecycles](ch12_system_architecture_and_lifecycles.md) | **Next:** [Chapter 14 - Rust Idioms & End-to-End Code Walkthroughs](ch14_rust_idioms_and_code_walkthroughs.md)

This chapter is the complete blueprint of MeghaDūta's **27-crate Cargo workspace** (`v0.2.0`) paired with the **runtime concurrency primitives** that power it: Tokio's async reactor, `tokio::select!` cancellation safety, `LifecycleSupervisor`'s 10-state FSM, and `SequentialExecutor` / `DagScheduler`.

---

## 13.1 Complete 27-Crate Catalog

### Layer 4: Platform Kernel (`kernel/` - 8 Crates, Domain-Agnostic)

| Crate                      | Status | Core Responsibility & Key Exports                                                                                                         | Key Deps                                      |
| :------------------------- | :----: | :---------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------- |
| **`meghaduta-lifecycle`**  |  Impl  | 10-state `ServiceState` FSM, `ManagedService`, topological wave startup & bounded 30 s reverse-wave shutdown (`LifecycleSupervisor`).     | `thiserror`, `async-trait`, `tokio`           |
| **`meghaduta-config`**     |  Impl  | Layered `version = 1` TOML + `MEGHADUTA__*` env overrides, `deny_unknown_fields`, `ServerConfig`, `StorageSection`, `ConfigReloader`.     | `serde`, `toml`, `secrecy`, `tokio`           |
| **`meghaduta-events`**     |  Impl  | Typed causal in-process `EventBus<P>` (`tokio::sync::broadcast`), `DomainEvent<P>`, `recv_event`, `EventError::Lagged` / `Closed`.        | `thiserror`, `serde`, `uuid`, `time`, `tokio` |
| **`meghaduta-scheduler`**  |  Impl  | `SchedulableTask<I, O>`, topological wave compiler (`compile_waves`), cycle detection, `SequentialExecutor` (active), `DagScheduler`.     | `thiserror`, `async-trait`, `tokio`           |
| **`meghaduta-networking`** |  Impl  | `NetworkListener`, RAII `ConnectionLimiter`/`ConnectionPermit` (global + per-IP caps), `TlsConfig` (PKCS#8/PKCS#1/SEC1 PEM via `rustls`). | `tokio`, `rustls`, `tokio-rustls`, `tracing`  |
| **`meghaduta-security`**   |  Impl  | `CryptoPolicy`, `PasswordManager` (Argon2id), timing-equalized `FileAuthVerifier`, atomic `upsert_user_file`, `Secret<T>`/`zeroize`.      | `argon2`, `secrecy`, `zeroize`, `async-trait` |
| **`meghaduta-telemetry`**  |  Impl  | `TelemetryConfig`, `init_telemetry` (`tracing-subscriber` JSON/compact + `EnvFilter`).                                                    | `tracing`, `tracing-subscriber`               |
| **`meghaduta-plugins`**    |  Stub  | Reserved dynamic capability SPI registry (post-`v0.2.0` / `v1.0.0`).                                                                      | `thiserror`, `serde`                          |

### Layer 3: Mail Platform (`mail/` - 7 Crates, Domain & Business Logic)

| Crate                    | Status | Core Responsibility & Key Exports                                                                                                                                                                                                                                                                                                                                         | Key Deps                                                            |
| :----------------------- | :----: | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------ |
| **`meghaduta-domain`**   |  Impl  | Value objects (`EmailAddress`, `Hostname`, `FolderId`, `MailId`, `Uid`, `UidValidity`), 5 lifecycles, all port traits (`MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`, `DnsResolver`, `BlobStore`, `MailboxLockRepository`), `SpfProcessor` (recursive), `DkimProcessor`, `RingDkimVerifier` (RSA-SHA256 & Ed25519), `DmarcProcessor`. | `bytes`, `serde`, `uuid`, `time`, `ring`, `meghaduta-events`        |
| **`meghaduta-mime`**     |  Impl  | Bounded RFC 2045-2049 parser (`MimeParser`, `MimeTree`, `MimePart`, `ContentType`, `PartBody::Leaf`), Base64/QP/RFC 2047 decoders, anti-smuggling & bomb ceilings.                                                                                                                                                                                                        | `bytes`, `memchr`, `meghaduta-domain`                               |
| **`meghaduta-mailbox`**  |  Impl  | Folder/quota/flag domain service coordinating `MailboxRepository`.                                                                                                                                                                                                                                                                                                        | `meghaduta-domain`                                                  |
| **`meghaduta-queue`**    |  Impl  | `ProcessingJob`, `JobId`, `JobStatus`, `QueueStorage` port trait, `QueueService`.                                                                                                                                                                                                                                                                                         | `meghaduta-domain`, `serde`, `uuid`, `time`                         |
| **`meghaduta-delivery`** |  Impl  | `DeliveryPlanner`, SSRF guard (including IPv4-mapped IPv6), self-MX loop guard, `OutboundRelayEngine` (dot-stuffing + `4xx` fallback), `DsnGenerator` (RFC 3464), `DeliveryService`.                                                                                                                                                                                      | `meghaduta-domain`, `meghaduta-networking`, `tokio`, `uuid`, `time` |
| **`meghaduta-storage`**  |  Impl  | Storage coordinator abstractions over domain repository ports.                                                                                                                                                                                                                                                                                                            | `meghaduta-domain`                                                  |
| **`meghaduta-search`**   |  Impl  | Rebuildable Tantivy projection: `SearchIndex`, `TantivySearchIndex`, `SearchQuery`, `SearchField`, `SearchHit`, `extract_search_document`, `rebuild_user_folder`.                                                                                                                                                                                                         | `tantivy`, `tokio`, `meghaduta-domain`, `meghaduta-events`          |

### Layer 2: Protocol Adapters (`protocols/` - 3 Crates)

| Crate                | Status | Core Responsibility & Key Exports                                                                                                                                                                         | Key Deps                                                                                                                                                     |
| :------------------- | :----: | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`meghaduta-smtp`** |  Impl  | `SmtpServer`, `SmtpSession`, `SmtpCodec`, `SmtpConfig`, `SmtpListenerMode`, `IngressNotifier` (RFC 5321/6409/3207/4954, `BDAT` disabled, anti-open-relay, fail-closed `451 4.3.0`).                       | `tokio`, `tokio-util`, `tokio-rustls`, `meghaduta-domain`, `meghaduta-networking`, `meghaduta-security`                                                      |
| **`meghaduta-imap`** |  Impl  | `ImapServer`, `ImapSession`, `ImapCodec`, `TaggedCommand`, `SequenceRange`, `StoreAction` (RFC 9051/2177, Tantivy + date/size `SEARCH`, `FETCH` partials, `BODYSTRUCTURE`, cross-process `IDLE` polling). | `tokio`, `tokio-util`, `time`, `meghaduta-domain`, `meghaduta-events`, `meghaduta-mailbox`, `meghaduta-networking`, `meghaduta-search`, `meghaduta-security` |
| **`meghaduta-pop3`** |  Impl  | `Pop3Server`, `Pop3Session`, `Pop3Codec`, `Pop3LockManager`, `.with_distributed_lock` (RFC 1939/2449).                                                                                                    | `tokio`, `tokio-util`, `uuid`, `meghaduta-domain`, `meghaduta-mailbox`, `meghaduta-networking`, `meghaduta-security`                                         |

### Layer 5: Infrastructure Adapters (`infrastructure/` - 4 Crates, Depend Inward)

| Crate                            | Status | Core Responsibility & Key Exports                                                                                                                                                                                                          | Key Deps                                                                                   |
| :------------------------------- | :----: | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------- |
| **`meghaduta-storage-maildir`**  |  Impl  | `MaildirMailRepository`, `MaildirMailboxRepository`, `MaildirMetadataRepository`, `FilesystemQueueStorage`, `FilesystemDeliveryRepository`, `FilesystemBlobStore` (SHA-256).                                                               | `tokio`, `serde_json`, `time`, `ring`, `meghaduta-domain`, `meghaduta-queue`               |
| **`meghaduta-storage-sqlite`**   |  Impl  | `SqliteDatabase` (WAL + `synchronous = FULL` + reader pool), schema `v2`, `SqliteMailboxRepository`, `SqliteMetadataRepository`, `SqliteQueueStorage`, `SqliteDeliveryRepository`, `SqliteAttachmentStore`, `SqliteMailboxLockRepository`. | `rusqlite` (bundled), `tokio`, `serde_json`, `time`, `meghaduta-domain`, `meghaduta-queue` |
| **`meghaduta-storage-postgres`** |  Stub  | Reserved Phase 3 (`v0.3.0+`) clustered PostgreSQL backend.                                                                                                                                                                                 | `thiserror`, `async-trait`                                                                 |
| **`meghaduta-dns-hickory`**      |  Impl  | `HickoryDnsResolver` (`hickory-resolver 0.26.4`, `dnssec-ring`, 5 s timeout, `NoRecordsFound` -> `Ok(vec![])`).                                                                                                                            | `hickory-resolver`, `tokio`, `meghaduta-domain`                                            |

### Layer 1: Application Binaries (`apps/` - 5 Composition Roots)

| Binary              | Role                                                                                                                                                                       |
| :------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`smtpd`**         | Binds Ports 25 / 587 / 465, wires `DmarcProcessor::with_verifier(dns, RingDkimVerifier)`, selects Maildir or SQLite `QueueStorage`.                                        |
| **`imapd`**         | Binds Port 993, selects Maildir or SQLite `MailboxRepository`, optionally attaches `TantivySearchIndex`, serves `ImapServer`.                                              |
| **`pop3d`**         | Binds Port 995, selects Maildir or SQLite `MailboxRepository` + `SqliteMailboxLockRepository`, serves `Pop3Server`.                                                        |
| **`worker`**        | Runs `LifecycleSupervisor` + `SequentialExecutor` (`MimeParseTask` + SHA-256 dedup -> `MetadataPersistTask` -> `RouteRecipientsTask` + Tantivy index) + `DeliveryService`. |
| **`meghaduta-cli`** | Operator CLI: `config-check`, `hash-password`, `user-add --password-stdin`, `mailbox-list [--sqlite-path]`, `search-rebuild`, `search-query`.                              |

---

## 13.2 Tokio Async Runtime Internals & Cancellation Safety

MeghaDūta runs on **Tokio's multi-threaded work-stealing runtime** (`ADR-007`):

- OS I/O multiplexers (`epoll` on Linux, `kqueue` on macOS, `IOCP` on Windows) wake only sockets that have readable/writable bytes.
- Thousands of idle IMAP `IDLE` connections consume only kilobytes of task state each (no OS thread per socket!).
- **Golden Rule:** Never run synchronous disk/DB/CPU work (`rusqlite`, `tantivy`, `Argon2id` at scale) directly on an async worker thread! Offload blocking calls with `tokio::task::spawn_blocking`.

### `tokio::select!` Cancellation Safety

When one branch of `tokio::select!` wins, Tokio **drops (cancels) the other branch's future mid-execution**. Look at `ImapSession::handle_idle`:

```rust
tokio::select! {
    ev = recv_event(&mut rx) => { /* safe: broadcast::recv doesn't lose buffered msgs */ }
    _ = poll_interval.tick() => { /* safe: Interval preserves next deadline */ }
    read_res = stream.read_buf(read_buf) => { /* safe: BytesMut keeps partial bytes! */ }
}
```

Why is `stream.read_buf(read_buf)` cancellation-safe while `read_exact(&mut buf)` is **NOT**?

- `read_buf` appends directly into `read_buf: BytesMut` in one atomic poll; if cancelled before data arrives, zero bytes are lost.
- `read_exact` keeps an internal byte counter inside its future; dropping it throws away already-read bytes and corrupts protocol framing!

---

## 13.3 `LifecycleSupervisor` 10-State FSM

Every supervised subsystem transitions strictly through ordered states (no skipped transitions allowed):

```mermaid
stateDiagram-v2
    [*] --> Registered
    Registered --> Configured
    Configured --> Validated
    Validated --> Initialized
    Initialized --> Running
    Running --> Draining
    Draining --> Stopped
    Stopped --> [*]
    Configured --> Failed
    Initialized --> Failed
    Running --> Failed
```

- **Startup:** Topological wave sort by declared `dependencies()` (rejects cycles before starting any service!).
- **Shutdown:** Reverse topological waves with a **bounded 30 s drain timeout** so wedged tasks cannot hang `SIGTERM` forever.

---

## 13.4 `SequentialExecutor` vs. `DagScheduler`

`meghaduta-scheduler` compiles registered `SchedulableTask`s into **parallelizable dependency waves** via Kahn's topological sort (`compile_waves()`):

```mermaid
flowchart LR
    W1["Wave 1: mime-parse\n(+ SHA-256 blob dedup)"]
    W2["Wave 2: metadata-persist"]
    W3["Wave 3: recipient-route\n(+ local INBOX + Tantivy + outbound Delivery)"]
    W1 --> W2 --> W3
```

- **`v0.2.0` (`worker`):** Runs compiled waves sequentially via `SequentialExecutor` (predictable, easy to trace and debug).
- **`v0.3.0` target:** Switch the executor to `DagScheduler` to run independent sibling tasks in the same wave concurrently with `tokio::JoinSet` - zero changes to task implementations!

---

## Where We Go Next

You now know every crate, layer invariant, and async primitive in the workspace. Next, in **[Chapter 14 - Rust Idioms & End-to-End Code Walkthroughs](ch14_rust_idioms_and_code_walkthroughs.md)**, we trace actual Rust code through all five runtime flows line by line.
