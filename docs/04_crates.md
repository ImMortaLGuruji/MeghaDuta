# Document 4 - Crate Architecture, Contracts & Boundary Invariants

This document establishes the structural contract, public API boundaries, responsibilities, and compilation invariants for every crate in the MeghaDūta workspace. It addresses the foundational question: **What is the exact contract, responsibility boundary, public API, and dependency rule of every crate in the workspace?**

---

<a id="chapter-1--workspace-organization--crate-conventions"></a>

## Chapter 1 - Workspace Organization & Crate Conventions

### Introduction

The documentation defines a 27-crate target workspace organized into a 5-layer dependency architecture inspired by Clean Architecture, enforcing physical and mechanical isolation between foundational runtime services, domain business logic, protocol adapters, and binary entry points. The actual Cargo workspace and crate dependency graph will be verified during implementation.

```
meghaduta/
  ├── Cargo.toml                   (Workspace Root Manifest)
  ├── kernel/                      (Layer 4: Platform Kernel Crates)
  │     ├── meghaduta-lifecycle/
  │     ├── meghaduta-config/
  │     ├── meghaduta-events/
  │     ├── meghaduta-scheduler/
  │     ├── meghaduta-networking/
  │     ├── meghaduta-security/
  │     ├── meghaduta-telemetry/
  │     └── meghaduta-plugins/
  ├── mail/                        (Layer 3: Mail Platform Crates)
  │     ├── meghaduta-domain/      (Domain Entities, Lifecycles & Port Traits)
  │     ├── meghaduta-mime/
  │     ├── meghaduta-mailbox/
  │     ├── meghaduta-queue/
  │     ├── meghaduta-delivery/
  │     ├── meghaduta-storage/
  │     └── meghaduta-search/
  ├── protocols/                   (Layer 2: Protocol Daemons)
  │     ├── meghaduta-smtp/
  │     ├── meghaduta-imap/
  │     └── meghaduta-pop3/
  ├── infrastructure/              (Layer 5: Inward-Depending Adapters)
  │     ├── meghaduta-storage-maildir/
  │     ├── meghaduta-storage-sqlite/
  │     ├── meghaduta-storage-postgres/
  │     └── meghaduta-dns-hickory/
  └── apps/                        (Layer 1: Binary Composition Roots)
        ├── smtpd/
        ├── imapd/
        ├── pop3d/
        ├── worker/
        └── meghaduta-cli/
```

<a id="11-crate-naming--dependency-conventions"></a>

### 1.1 Crate Naming & Dependency Conventions

- **Naming Rule:** All library crates strictly utilize the `meghaduta-` prefix with hyphenated lower-case names (e.g., `meghaduta-storage-maildir`). Application binaries utilize short, conventional daemon names (`smtpd`, `imapd`, `worker`).
- **Workspace Dependency Inheritance:** Common third-party dependencies (`tokio`, `serde`, `tracing`, `thiserror`, `bytes`) are defined centrally in the workspace root `Cargo.toml` under `[workspace.dependencies]` and inherited via `dep.workspace = true`.
- **Visibility Invariant:** Public API boundaries must expose only domain types and traits. Implementation details must be restricted to `pub(crate)`.

### Summary

The workspace layout reflects the 5-layer dependency architecture inspired by Clean Architecture. Centralized dependency inheritance guarantees uniform third-party library versions, and strict naming conventions eliminate organizational ambiguity.

---

## Chapter 2 - Platform Kernel Crates (Layer 4)

### Introduction

The Platform Kernel consists of eight domain-agnostic crates. The Kernel contains zero knowledge of email, MIME, SMTP, or mailboxes. It provides foundational capabilities required by any long-running, fault-tolerant network server.

```
+-------------------------------------------------------------------------+
| PLATFORM KERNEL (Layer 4)                                               |
|                                                                         |
|  [meghaduta-lifecycle]  ──> Supervised 10-state machine & wave runner   |
|  [meghaduta-config]     ──> Layered TOML loading & validation           |
|  [meghaduta-events]     ──> In-process asynchronous Domain Event bus    |
|  [meghaduta-scheduler]  ──> Execution engine (Sequential MVP / DAG)     |
|  [meghaduta-networking] ──> TCP listeners, connection limits & TLS      |
|  [meghaduta-security]   ──> Platform crypto policy & secret zeroization |
|  [meghaduta-telemetry]  ──> Structured tracing & OpenTelemetry metrics  |
|  [meghaduta-plugins]    ──> Dynamic capability discovery & sandboxing   |
+-------------------------------------------------------------------------+
```

### 2.1 Crate Specifications

#### 1. `meghaduta-lifecycle`

- **Responsibilities:** Implements the `ManagedService` contract and supervises service state transitions across its 10-state lifecycle FSM (`Discovered` → `Registered` → `Configured` → `Validated` → `Initialized` → `Running` → `Degraded` → `Stopping` → `Stopped`, with terminal error state `Failed`). Computes dependency waves for parallel startup and reverse-wave graceful shutdown.
- **Non-responsibilities:** Does NOT own TCP socket listening (`meghaduta-networking`), configuration parsing (`meghaduta-config`), or task concurrency scheduling (`meghaduta-scheduler`).
- **Dependencies:** Depends on `std`, `tokio::time`, and `async-trait`. MUST NOT depend on any Mail Platform (Layer 3), Protocol (Layer 2), or Infrastructure (Layer 5) crate.
- **Invariants (RFC 2119):**
  - Managed services MUST transition through lifecycle states sequentially; skipping states is prohibited.
  - Reverse-wave shutdown MUST enforce a bounded 30-second drain timeout before forcing socket closure.
  - Service `stop()` implementations MUST NOT panic or leak background worker tasks.
- **Public API:** `pub trait ManagedService: Send + Sync`, `pub struct LifecycleSupervisor`, `pub enum ServiceState`, `pub struct DrainTimeout`.

#### 2. `meghaduta-config`

- **Responsibilities:** Loads configuration from TOML files, environment variables, and CLI overrides; validates schema constraints prior to service initialization; broadcasts hot-reload notifications.
- **Non-responsibilities:** Does NOT manage file I/O for mail storage (`meghaduta-storage-maildir`), TLS certificate generation, or dynamic plugin loading.
- **Dependencies:** Depends on `serde`, `toml`, and `secrecy`. MUST NOT depend on Mail Platform or Protocol crates.
- **Invariants (RFC 2119):**
  - Configuration files MUST declare a top-level `version = 1` integer field.
  - Configuration loaders MUST reject unknown or misspelled keys with validation errors.
  - Downstream crates MUST NOT perform raw filesystem reads for configuration; all config MUST flow through `ServerConfig`.
- **Public API:** `pub struct ServerConfig`, `pub trait Configurable`, `pub fn load_config(path: &Path) -> Result<ServerConfig, ConfigError>`.

#### 3. `meghaduta-events`

- **Responsibilities:** Provides in-process asynchronous publish-subscribe dispatch for immutable domain events (`DomainEvent<T>`); preserves causal tracing IDs across handlers.
- **Non-responsibilities:** Does NOT persist domain events to disk; does NOT provide external message broker bridging (Kafka/RabbitMQ); does NOT claim distributed or exactly-once delivery guarantees.
- **Dependencies:** Depends on `tokio::sync::broadcast`, `uuid`, and `chrono`. MUST NOT depend on Mail Platform or Protocol crates.
- **Invariants (RFC 2119):**
  - Domain events MUST be immutable facts representing past occurrences.
  - Every event MUST carry `event_id`, `correlation_id`, `causation_id`, and `timestamp`.
  - Subscriber failures MUST NOT corrupt or abort publisher execution.
- **Public API:** `pub struct DomainEvent<T>`, `pub struct EventBus`, `pub trait EventSubscriber<T>: Send + Sync`.

#### 4. `meghaduta-scheduler`

- **Responsibilities:** In v0.1.0 MVP, provides deterministic, sequential execution of declared pipeline processors in topological order. Defines interfaces structured to support future concurrent wave DAG compilation.
- **Non-responsibilities:** Does NOT own the message queue disk spool (`meghaduta-queue`), retry backoff persistence, or network connection scheduling.
- **Dependencies:** Depends on `tokio::spawn` and `std::collections`. MUST NOT depend on Mail Platform or Protocol crates.
- **Invariants (RFC 2119):**
  - The executor MUST execute processors in declared dependency order.
  - Processors MUST NOT invoke one another directly.
  - The scheduler interface MUST allow upgrading from sequential execution to parallel wave dispatch without changing processor implementations.
- **Public API:** `pub struct SequentialExecutor<T>`, `pub struct DagScheduler<T>`, `pub trait SchedulableTask`.

#### 5. `meghaduta-networking`

- **Responsibilities:** Manages TCP socket bindings, executes connection accept loops, enforces global and per-IP rate limits, and negotiates TLS handshakes via `rustls`.
- **Non-responsibilities:** Does NOT parse SMTP, IMAP, or POP3 wire frames; does NOT authenticate user credentials (`meghaduta-security`).
- **Dependencies:** Depends on `tokio::net`, `rustls`, and `tokio-rustls`. MUST NOT depend on Mail Platform crates.
- **Invariants (RFC 2119):**
  - The networking layer MUST enforce TLS 1.2 as the minimum acceptable transport version.
  - The listener MUST apply backpressure or drop connections when configured concurrency limits are reached.
  - Sockets MUST close cleanly and release OS descriptors upon `Lifecycle::stop()`.
- **Public API:** `pub struct NetworkListener`, `pub struct ConnectionLimiter`, `pub struct TlsConfig`.

#### 6. `meghaduta-security`

- **Responsibilities:** Enforces platform-level security policies: SASL authentication credential verification, password hashing (Argon2id), TLS cipher profiles, and automated secret memory zeroization.
- **Non-responsibilities:** Does NOT evaluate email-domain authentication policies (SPF, DKIM, DMARC, which are domain-layer processors); does NOT manage socket TLS handshakes directly.
- **Dependencies:** Depends on `argon2`, `secrecy`, and `zeroize`. MUST NOT depend on Mail Platform or Protocol crates.
- **Invariants (RFC 2119):**
  - Cryptographic secrets MUST be wrapped in `secrecy::Secret<T>` and zeroized on drop.
  - Weak cryptographic ciphers (RC4, 3DES, MD5) MUST NOT be permitted.
  - Cleartext passwords MUST NOT be accepted over unencrypted connections (RFC 8314).
- **Public API:** `pub struct CryptoPolicy`, `pub struct Secret<T>`, `pub trait AuthVerifier: Send + Sync`.

#### 7. `meghaduta-telemetry`

- **Responsibilities:** Initializes structured logging subscribers via `tracing-subscriber`, exports OpenTelemetry metrics, and propagates W3C trace contexts.
- **Non-responsibilities:** Does NOT construct domain events (`meghaduta-events`); does NOT store audit logs on disk.
- **Dependencies:** Depends on `tracing`, `tracing-subscriber`, and `opentelemetry`. MUST NOT depend on Mail Platform or Protocol crates.
- **Invariants (RFC 2119):**
  - All log records MUST be emitted as structured key-value pairs.
  - Logs MUST attach `trace_id` and `correlation_id` to every span.
  - Sensitive credentials (passwords, private keys) MUST NOT be logged.
- **Public API:** `pub fn init_telemetry(config: &TelemetryConfig) -> Result<(), TelemetryError>`, `pub struct SpanContext`.

#### 8. `meghaduta-plugins`

- **Responsibilities:** In v0.1.0, provides a compile-time SPI registry for statically compiled Rust processors and extensions. (Dynamic shared-library discovery and runtime loading via `libloading` is a post-v0.1.0 future milestone).
- **Non-responsibilities:** Does NOT execute email pipeline processors directly; does NOT modify storage engines.
- **Dependencies:** Depends on `serde`. (Optional `libloading` dependency for future dynamic plugin loading). MUST NOT depend on Mail Platform crates.
- **Invariants (RFC 2119):**
  - Plugins MUST interact exclusively through published Kernel SPIs and Mail Platform traits.
  - Plugin execution MUST NOT leak unhandled panics into the host supervisor.
- **Public API:** `pub struct PluginRegistry`, `pub trait Plugin: Send + Sync`.

### Summary

The Platform Kernel provides reusable, domain-agnostic infrastructure. No Kernel crate may import any Mail Platform crate, ensuring pure architectural decoupling.

---

## Chapter 3 - Mail Platform & Domain Crates (Layer 3)

### Introduction

The Mail Platform layer implements the core business logic of email. It encapsulates the domain entities, MIME parsing, mailbox hierarchies, queue scheduling, and defines abstract repository port traits for storage and delivery.

```
+-------------------------------------------------------------------------+
| MAIL PLATFORM & DOMAIN ENGINE (Layer 3)                                 |
|                                                                         |
|  [meghaduta-domain]     ──> Mail, Mailbox, Metadata, Delivery Lifecycles|
|                             and Port Traits (Mail, Mailbox, Meta, Dlv)  |
|  [meghaduta-mime]       ──> Recursive MIME parser & transfer encodings  |
|  [meghaduta-mailbox]    ──> Folder tree management & quota enforcement  |
|  [meghaduta-queue]      ──> Durable work scheduling & job lifecycle     |
|  [meghaduta-delivery]   ──> Outbound MTA transport & DSN generator      |
|  [meghaduta-storage]    ──> Multi-repository storage coordinator        |
|  [meghaduta-search]     ──> Rebuildable derived full-text index worker  |
+-------------------------------------------------------------------------+
```

### 3.1 Crate Specifications

#### 1. `meghaduta-domain`

- **Responsibilities:** Encapsulates the canonical `Mail` entity (`MailId`, `Envelope`, `Message`), the five distinct lifecycles (`Mail`, `Mailbox`, `Metadata`, `Delivery`, `Search`), `MessageReference` pointing to `MailId`, value objects (`EmailAddress`, `ReversePath`, `ForwardPath`), repository port traits (`MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`), and the `MailProcessor` trait. All four persistence repository ports are defined in and owned by `meghaduta-domain`.
- **Non-responsibilities:** Does NOT perform physical disk I/O, SQL queries, network socket reading, or MIME byte streaming.
- **Dependencies:** Depends exclusively on Platform Kernel crates (`meghaduta-lifecycle`, `meghaduta-events`, `meghaduta-security`). MUST NOT depend on Protocol (Layer 2), Infrastructure (Layer 5), or Application (Layer 1) crates.
- **Invariants (RFC 2119):**
  - Value objects MUST enforce "Parse, Don't Validate" at construction time.
  - Raw RFC 5322 message payload bytes MUST remain strictly immutable after acceptance.
  - Mailbox state, analytical metadata, and outbound delivery MUST NOT be conflated into a single monolithic aggregate; each MUST maintain its own lifecycle.
- **Public API:** `pub struct Mail`, `pub struct MailId`, `pub struct Envelope`, `pub struct Message`, `pub struct MessageReference`, `pub struct Delivery`, `pub struct DeliveryId`, `pub trait MailRepository: Send + Sync`, `pub trait MailboxRepository: Send + Sync`, `pub trait MetadataRepository: Send + Sync`, `pub trait DeliveryRepository: Send + Sync`, `pub trait DnsResolver: Send + Sync`, `pub trait MailProcessor: Send + Sync`.

#### 2. `meghaduta-mime`

- **Responsibilities:** Streaming, zero-copy parsing of raw RFC 5322 payloads into a typed, recursive `MimeTree`; header decoding (RFC 2047); Base64 and Quoted-Printable stream decoding.
- **Non-responsibilities:** Does NOT persist message parts to disk; does NOT evaluate spam content; does NOT perform network transport.
- **Dependencies:** Depends on `meghaduta-domain`, `bytes`, and `memchr`. MUST NOT depend on network, storage, or protocol crates.
- **Invariants (RFC 2119):**
  - MIME recursion depth MUST NOT exceed 10 levels.
  - Total MIME parts per message MUST NOT exceed 1,000 parts.
  - Line length MUST NOT exceed 1,000 octets.
- **Public API:** `pub struct MimeParser`, `pub struct MimeTree`, `pub struct MimePart`, `pub enum ContentType`.

#### 3. `meghaduta-mailbox`

- **Responsibilities:** Manages mailbox hierarchies, folder structures (`INBOX`, `Sent`, `Trash`), IMAP namespaces, and per-user storage quotas. Maintains `MessageReference` links to canonical `MailId` entities.
- **Non-responsibilities:** Does NOT write files directly to disk; does NOT parse IMAP wire commands; does NOT own raw message content.
- **Dependencies:** Depends on `meghaduta-domain`. MUST NOT depend on `meghaduta-imap` or physical storage crates.
- **Invariants (RFC 2119):**
  - Mandatory system folders (e.g., `INBOX`) MUST NOT be deleted.
  - Storage quotas MUST be evaluated atomically prior to message reference insertion.
  - Folder naming MUST conform to IMAP namespace conventions.
- **Public API:** `pub struct Mailbox`, `pub struct FolderHierarchy`, `pub struct QuotaEnforcer`.

#### 4. `meghaduta-queue`

- **Responsibilities:** Durable work scheduling and job lifecycle management (`ProcessingJob`). Tracks work items across process restarts, enforces atomic job claim/lease semantics with stale-lease recovery, and schedules retry backoffs for deferred tasks via the abstract `QueueStorage` port trait.
- **Non-responsibilities:** Does NOT own canonical message content; does NOT execute processors; does NOT perform concrete disk I/O (delegated to Layer 5 `meghaduta-storage-maildir` via `FilesystemQueueStorage`); does NOT perform outbound network connections (`meghaduta-delivery`); does NOT manage the outbound delivery lifecycle (`Delivery`) or implement `DeliveryRepository`.
- **Dependencies:** Depends on `meghaduta-domain`, `tokio::time`. MUST NOT depend on concrete storage adapters or protocol ingress crates.
- **Invariants (RFC 2119):**
  - Spool job entries MUST be flushed to non-volatile disk before completion acknowledgment.
  - Work queue items MUST follow priority, atomic claim/lease, and retry backoff scheduling.
  - Queue entries MUST be crash-recoverable across process restarts (including stale-lease reclamation).
- **Public API:** `pub struct QueueService`, `pub struct ProcessingJob`, `pub trait QueueStorage: Send + Sync`.

#### 5. `meghaduta-delivery`

- **Responsibilities:** Owns the outbound message transmission lifecycle (`Delivery`) and delivery business logic. Coordinates outbound SMTP relaying, performs DNS MX lookups, manages connection pools to remote MTAs, coordinates retry schedules with backoff, and generates RFC 3464 Non-Delivery Reports (DSNs) when retries are exhausted. Persists outbound delivery state via the abstract `DeliveryRepository` port trait defined in `meghaduta-domain`.
- **Non-responsibilities:** Does NOT accept incoming SMTP connections (`meghaduta-smtp`); does NOT manage local mailbox storage (`meghaduta-mailbox`); does NOT manage general work queue scheduling (`meghaduta-queue`); does NOT implement concrete persistence adapters or own `FilesystemDeliveryRepository` (which belongs to Layer 5 infrastructure adapter `meghaduta-storage-maildir`).
- **Dependencies:** Depends on `meghaduta-domain` (including `DeliveryRepository` and `DnsResolver` ports) and `meghaduta-networking` (for TLS/TCP client transport). MUST NOT depend on `meghaduta-queue` (queue and delivery are decoupled lifecycles wired together by the `worker` composition root), concrete storage or DNS adapters (`meghaduta-storage-maildir`, `meghaduta-dns-hickory`), IMAP, or POP3.
- **Invariants (RFC 2119):**
  - Delivery attempts MUST respect remote DNS MX preference weights.
  - Outbound MX/A/AAAA resolution MUST reject loopback, link-local, multicast, and RFC 1918 private IP targets to prevent SSRF.
  - Permanent delivery failures (5xx) MUST trigger RFC 3464 bounce notifications.
  - Transient delivery failures (4xx) MUST be rescheduled with retry backoff.
- **Public API:** `pub struct DeliveryService`, `pub struct DeliveryPlanner`, `pub struct OutboundRelayEngine`, `pub struct RetryPolicy`, `pub struct DsnGenerator`.

#### 6. `meghaduta-storage`

- **Responsibilities:** Storage coordination and storage-facing abstractions that bind the domain engine to underlying persistence adapters. Coordinates calls across `MailRepository`, `MailboxRepository`, `MetadataRepository`, and `DeliveryRepository`.
- **Non-responsibilities:** Does NOT contain concrete filesystem persistence implementations; does NOT implement Maildir filesystem logic directly or own `FilesystemDeliveryRepository` (delegated to `meghaduta-storage-maildir`); does NOT implement SQL queries directly (delegated to `meghaduta-storage-sqlite` / `postgres`); does NOT manage outbound relay network connections or delivery business rules (`meghaduta-delivery`).
- **Dependencies:** Depends on `meghaduta-domain`. MUST NOT depend on concrete persistence adapters (`meghaduta-storage-maildir`), `meghaduta-delivery`, or protocol crates.
- **Invariants (RFC 2119):**
  - Storage coordination abstractions MUST enforce domain lifecycle boundaries.
  - Immutable message payloads MUST be coordinated separately from mutable flag states (`\Seen`).
  - Storage error conversions MUST preserve underlying I/O and domain failure contexts.
- **Public API:** `pub struct StorageCoordinator`, `pub struct StorageError`.

#### 7. `meghaduta-search`

- **Responsibilities:** Rebuildable derived projection engine. Subscribes to `MailStored` events, tokenizes headers and MIME text parts, and maintains an in-process Tantivy full-text search index.
- **Non-responsibilities:** Does NOT act as the authoritative message store; does NOT execute during the synchronous SMTP ingress phase.
- **Dependencies:** Depends on `meghaduta-domain`, `meghaduta-events`, and `tantivy`. MUST NOT depend on protocol ingress crates.
- **Invariants (RFC 2119):**
  - Search index updates MUST be asynchronous and derived from stored messages.
  - The search index MUST be rebuildable from scratch from canonical mail storage.
  - Index worker failures MUST NOT fail or stall message delivery.
- **Public API:** `pub struct SearchIndexWorker`, `pub struct QueryEngine`.

### Summary

The Mail Platform layer encapsulates all email-specific business rules and domain invariants. It depends exclusively on the Platform Kernel and defines abstract ports for storage and network infrastructure.

---

## Chapter 4 - Protocol Ingress Crates (Layer 2)

### Introduction

Protocol crates serve as network-facing adapters. They accept raw socket streams, decode RFC-compliant wire framing, drive protocol state machines, and translate commands into domain operations.

```
+-------------------------------------------------------------------------+
| PROTOCOL ADAPTERS (Layer 2)                                             |
|                                                                         |
|  [meghaduta-smtp]  ──> Port 25 Relay / 587 & 465 Submission (RFC 5321/6409)|
|  [meghaduta-imap]  ──> Port 993 (143 STARTTLS) IMAP4rev2 & IDLE (RFC 9051) |
|  [meghaduta-pop3]  ──> Port 995 (110 STLS) POP3 Access Daemon (RFC 1939)   |
+-------------------------------------------------------------------------+
```

### 4.1 Crate Specifications

#### 1. `meghaduta-smtp`

- **Responsibilities:** Operates SMTP listeners on ports 25 (relay), 587 (STARTTLS submission), and 465 (implicit TLS submission per RFC 8314). Implements `SmtpCodec` stream framing, STARTTLS negotiation (RFC 3207), SASL authentication (RFC 4954), RFC 5321 session state machine, and drives the two-phase ingress pipeline.
- **Non-responsibilities:** Does NOT manage disk Maildir directories (`meghaduta-storage-maildir`); does NOT implement IMAP or POP3 access; does NOT evaluate database SQL queries.
- **Dependencies:** Depends on `meghaduta-domain`, `meghaduta-networking`, and `tokio-util`. MUST NOT depend on `meghaduta-imap` or `meghaduta-pop3`.
- **Invariants (RFC 2119):**
  - The server MUST enforce the 1,000-octet line length ceiling per RFC 5321 §4.5.3.1.6.
  - The server MUST reject bare `<LF>` line endings with a `500` syntax error.
  - The server MUST perform byte-level dot-unstuffing on `DATA` streams.
  - The server MUST return `550 5.7.1` in-band when DMARC evaluation triggers a reject policy.
- **Public API:** `pub struct SmtpServer`, `pub struct SmtpSession`, `pub struct SmtpCodec`, `pub enum SmtpCommand`.

#### 2. `meghaduta-imap`

- **Responsibilities:** Implements the RFC 9051 (IMAP4rev2) and RFC 3501 (IMAP4rev1) base protocol server state machines. Translates client commands (`SELECT`, `FETCH`, `STORE`, `SEARCH`, `EXPUNGE`) into storage queries, and provides real-time event notifications via the `IDLE` extension capability (RFC 2177).
- **Non-responsibilities:** Does NOT receive incoming internet mail from remote MTAs; does NOT send outbound relays; does NOT write directly to physical disk files.
- **Dependencies:** Depends on `meghaduta-domain`, `meghaduta-mailbox`, and `meghaduta-networking`. MUST NOT depend on `meghaduta-smtp` or `meghaduta-pop3`.
- **Invariants (RFC 2119):**
  - IMAP UIDs MUST be strictly monotonic 32-bit unsigned integers and MUST NOT be reused.
  - `UIDVALIDITY` MUST be incremented if UIDs are reset or rebuilt.
  - Client sessions MUST support lockless concurrent reads across devices.
  - Unauthenticated sessions MUST NOT execute mailbox data commands.
- **Public API:** `pub struct ImapServer`, `pub struct ImapSession`, `pub struct ImapCodec`, `pub enum ImapCommand`.

#### 3. `meghaduta-pop3`

- **Responsibilities:** Implements the RFC 1939 POP3 server state machine (`USER`, `PASS`, `STAT`, `LIST`, `RETR`, `DELE`, `RSET`, `QUIT`).
- **Non-responsibilities:** Does NOT support server-side folder hierarchies, multi-device flag synchronization, or real-time push notifications.
- **Dependencies:** Depends on `meghaduta-domain`, `meghaduta-mailbox`, and `meghaduta-networking`. MUST NOT depend on `meghaduta-smtp` or `meghaduta-imap`.
- **Invariants (RFC 2119):**
  - The server MUST lock the user's mailbox exclusively against concurrent POP3 sessions during an active POP3 transaction state (via advisory lockfile `.pop3.lock`), while remaining safe alongside concurrent Maildir `tmp/` -> `new/` deliveries.
  - Messages marked `DELE` MUST only be purged from storage upon successful `QUIT`.
  - The server MUST NOT permit concurrent POP3 access to a mailbox locked by another POP3 session.
- **Public API:** `pub struct Pop3Server`, `pub struct Pop3Session`, `pub struct Pop3Codec`.

### Summary

Protocol crates translate external RFC wire commands into internal domain calls. They contain zero storage or business logic, acting as thin, interchangeable network adapters.

---

## Chapter 5 - Infrastructure Adapter Crates (Layer 5)

### Introduction

Infrastructure Adapters implement the abstract repository ports defined in `meghaduta-domain` (Layer 3) and SPIs defined in the Platform Kernel (Layer 4). They depend **inward** toward the domain, isolating physical I/O libraries from core business logic.

```
+-------------------------------------------------------------------------+
| INFRASTRUCTURE ADAPTERS (Layer 5 - Inward Depending)                    |
|                                                                         |
|  [meghaduta-storage-maildir]  ──> POSIX atomic filesystem adapter       |
|  [meghaduta-storage-sqlite]   ──> Embedded relational ACID metadata     |
|  [meghaduta-storage-postgres] ──> Clustered enterprise SQL backend      |
|  [meghaduta-dns-hickory]      ──> Async DNS resolver (MX, TXT lookups)  |
+-------------------------------------------------------------------------+
```

### 5.1 Crate Specifications

#### 1. `meghaduta-storage-maildir`

- **Responsibilities:** In v0.1.0, implements the primary filesystem persistence adapters for domain and queue ports: `MailRepository` (immutable message payloads in `tmp/`, `new/`, `cur/`), `MailboxRepository` (Maildir++ folder conventions, filename flag suffixes `:2,S`, and MeghaDūta project-specific `.uidlist` index tracking), `MetadataRepository` (project-specific filesystem sidecar JSON files in `$MAILDIR/metadata/`), `DeliveryRepository` (`FilesystemDeliveryRepository` persisting outbound delivery records under `$SPOOL_DIR/delivery/<delivery_id>.json`), and `QueueStorage` (`FilesystemQueueStorage` persisting `ProcessingJob` records under `$SPOOL_DIR/queue/<job_id>.json`).
- **Non-responsibilities:** Does NOT validate RFC 5322 message syntax; does NOT parse MIME multipart trees; does NOT manage IMAP client state machines.
- **Dependencies:** Depends on `meghaduta-domain`, `meghaduta-queue` (for `QueueStorage` port trait), and `tokio::fs`. MUST NOT depend on other storage adapters, protocol daemons, or application crates.
- **Invariants (RFC 2119):**
  - Inbound deliveries MUST stream to `$MAILDIR/tmp/`, flush file and directory via `fsync`, and atomically rename to `$MAILDIR/new/` via POSIX `rename(2)`.
  - In-place file mutations MUST NOT occur; flag changes MUST occur via directory renames (`new/` $\to$ `cur/`).
  - Concurrent updates to `.uidlist`, `maildirsize`, and queue job claims MUST use advisory file locking (`flock`) and atomic temp-file + `rename(2)` replacement.
  - `FolderId` and entity IDs MUST be strictly validated against path traversal (`/`, `\`, `..`, `\0`) before constructing filesystem paths.
  - Corrupted temporary files in `tmp/` MUST NOT affect messages in `new/` or `cur/`.
- **Public API:** `pub struct MaildirMailRepository`, `pub struct MaildirMailboxRepository`, `pub struct MaildirMetadataRepository`, `pub struct FilesystemDeliveryRepository`, `pub struct FilesystemQueueStorage`, `pub struct MaildirConfig`.

#### 2. `meghaduta-storage-sqlite` (Planned Phase 2: v0.2.0)

- **Responsibilities:** Implements `MailboxRepository` and `MetadataRepository` persistence using an embedded SQLite database in WAL (Write-Ahead Logging) mode, providing fast relational indexing for folder trees, flags, IMAP UIDs, and metadata observations.
- **Non-responsibilities:** Does NOT store raw multi-megabyte binary message payloads (delegates payload storage to `MailRepository` under a hybrid model); does NOT perform network protocol handling.
- **Dependencies:** Depends on `meghaduta-domain`, `sqlx` (or `rusqlite`). MUST NOT depend on other storage adapters.
- **Invariants (RFC 2119):**
  - SQLite databases MUST operate in WAL mode with foreign keys enabled.
  - Multi-folder message operations MUST execute within an ACID transaction.
  - The adapter MUST maintain indexed lookups with a performance target of low-latency (< 5ms) IMAP UID queries.
- **Public API:** `pub struct SqliteMailboxRepository`, `pub struct SqliteMetadataRepository`, `pub struct SqliteConfig`.

#### 3. `meghaduta-storage-postgres` (Planned Phase 3: v0.3.0+)

- **Responsibilities:** Implements clustered relational repository contracts (`MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`) for enterprise distributed deployments against PostgreSQL.
- **Non-responsibilities:** Does NOT contain email domain logic; does NOT parse network wire formats.
- **Dependencies:** Depends on `meghaduta-domain`, `sqlx`. MUST NOT depend on other storage adapters.
- **Invariants (RFC 2119):**
  - Database connections MUST be managed via bounded connection pools.
  - All SQL queries MUST use parameterized prepared statements to prevent injection.
  - Clustered failovers MUST NOT cause message duplication or silent message drops.
- **Public API:** `pub struct PostgresMailRepository`, `pub struct PostgresMailboxRepository`, `pub struct PostgresMetadataRepository`, `pub struct PostgresDeliveryRepository`, `pub struct PostgresConfig`.

#### 4. `meghaduta-dns-hickory`

- **Responsibilities:** Implements the `DnsResolver` port trait (defined in `meghaduta-domain`) for asynchronous DNS resolution of MX routing, SPF TXT records, and DKIM public keys using the `hickory-resolver` library.
- **Non-responsibilities:** Does NOT define the `DnsResolver` port trait (`meghaduta-domain`); does NOT evaluate SPF or DKIM cryptographic algorithms directly (returns DNS records to callers); does NOT execute network relay transport.
- **Dependencies:** Depends on `meghaduta-domain`, `hickory-resolver`. MUST NOT depend on storage or protocol daemons.
- **Invariants (RFC 2119):**
  - Recursive SPF queries MUST abort with `PermError` if exceeding 10 total DNS lookups or 2 void lookups (RFC 7208 §4.6.4).
  - The resolver MUST validate DNSSEC signatures where available.
  - DNS query timeouts MUST be bounded to prevent slow-down of synchronous SMTP sessions.
- **Public API:** `pub struct HickoryDnsResolver`.

### Summary

Infrastructure adapters isolate operating system and database specifics behind domain traits. They depend inward toward `meghaduta-domain`, ensuring storage backends can be swapped without touching domain logic.

---

## Chapter 6 - Application Crates & Composition Roots (Layer 1)

### Introduction

Application crates are binary executables that serve as the **Composition Root**. They contain no business logic; their role is to parse command-line arguments, load configuration, instantiate concrete infrastructure adapters, inject them into domain services, and supervise runtime lifecycles.

```
+-------------------------------------------------------------------------+
| APPLICATION BINARIES (Layer 1)                                          |
|                                                                         |
|  [smtpd]          ──> Standalone SMTP ingress daemon                    |
|  [imapd]          ──> Standalone IMAP4rev2 access daemon                |
|  [pop3d]          ──> Standalone POP3 access daemon                     |
|  [worker]         ──> Background queue & scheduled delivery worker      |
|  [meghaduta-cli]  ──> Operator administrative CLI                       |
+-------------------------------------------------------------------------+
```

### 6.1 Application Specifications

#### 1. `smtpd`

- **Responsibilities:** Standalone SMTP ingress daemon binary. Parses command-line arguments, loads `meghaduta-config`, instantiates `meghaduta-networking`, injects `meghaduta-storage-maildir` and `meghaduta-dns-hickory` into `meghaduta-smtp`, and registers with the lifecycle supervisor.
- **Non-responsibilities:** Does NOT serve IMAP or POP3 traffic; does NOT contain domain or protocol business logic.
- **Dependencies:** Assembles `meghaduta-config`, `meghaduta-networking`, `meghaduta-smtp`, `meghaduta-storage-maildir`, `meghaduta-dns-hickory`, and `meghaduta-lifecycle`.
- **Invariants (RFC 2119):**
  - The binary MUST initialize and validate all dependencies prior to binding TCP ports 25 and 587.
  - Upon receiving `SIGTERM`, the binary MUST drain active connections within 30 seconds before exiting.
- **CLI Interface:** `smtpd --config <PATH> [--port-relay <25>] [--port-submission <587>] [--port-submissions <465>]`.

#### 2. `imapd`

- **Responsibilities:** Standalone IMAP4rev2 access daemon binary. Initializes storage repositories, binds port 993 (TLS), connects to mailbox storage, and manages concurrent client synchronization sessions and `IDLE` push listeners.
- **Non-responsibilities:** Does NOT accept incoming port 25 internet mail; does NOT send outbound relays.
- **Dependencies:** Assembles `meghaduta-config`, `meghaduta-networking`, `meghaduta-imap`, `meghaduta-storage-*`, and `meghaduta-lifecycle`.
- **Invariants (RFC 2119):**
  - The daemon MUST enforce TLS before permitting user authentication.
  - The daemon MUST cleanly deregister `IDLE` listeners and close sockets on shutdown.
- **CLI Interface:** `imapd --config <PATH> [--port <993>]`.

#### 3. `pop3d`

- **Responsibilities:** Standalone POP3 access daemon binary. Binds port 995 (TLS) and runs the POP3 session engine.
- **Non-responsibilities:** Does NOT provide IMAP features, folder hierarchies, or outbound delivery.
- **Dependencies:** Assembles `meghaduta-config`, `meghaduta-networking`, `meghaduta-pop3`, `meghaduta-storage-*`, and `meghaduta-lifecycle`.
- **Invariants (RFC 2119):**
  - The daemon MUST lock mailboxes exclusively against concurrent POP3 sessions during active POP3 sessions.
  - The daemon MUST NOT permit concurrent POP3 access to a locked mailbox.
- **CLI Interface:** `pop3d --config <PATH> [--port <995>]`.

#### 4. `worker`

- **Responsibilities:** Headless background processing daemon serving strictly as an application Composition Root. It contains zero business logic; it wires together `meghaduta-queue` (to consume work), `meghaduta-scheduler` (to determine execution order), `Processors` (to perform processing), and `meghaduta-delivery` (to execute outbound transmission).
- **Non-responsibilities:** Does NOT implement business rules or pipeline logic; does NOT bind to public network TCP listener ports.
- **Dependencies:** Assembles `meghaduta-config`, `meghaduta-queue`, `meghaduta-scheduler`, `meghaduta-delivery`, `meghaduta-storage-maildir`, `meghaduta-domain`, and `meghaduta-lifecycle`.
- **Invariants (RFC 2119):**
  - In-flight delivery attempts MUST be cleanly completed or returned to the delivery queue upon shutdown.
  - Queue job traversal MUST NOT process the same message concurrently across multiple threads.
- **CLI Interface:** `worker --config <PATH> [--concurrency <N>]`.

#### 5. `meghaduta-cli`

- **Responsibilities:** Operator administrative CLI utility for mailbox provisioning, password generation, queue inspection, and manual search index rebuilds.
- **Non-responsibilities:** Does NOT run long-running network daemon listeners.
- **Dependencies:** Assembles `meghaduta-config`, `meghaduta-storage-*`, `meghaduta-search`, and `clap`.
- **Invariants (RFC 2119):**
  - All operator inputs MUST be validated before executing storage or password modifications.
  - Operations MUST return standard Unix process exit codes (0 for success, non-zero for failure).
- **CLI Interface:** `meghaduta-cli <SUBCOMMAND> [OPTIONS]` (`mailbox`, `user`, `queue`, `index`).

### Summary

Application binaries assemble the dependency graph at startup via dependency injection. They provide isolated execution boundaries, enabling MeghaDūta to run as independent microservices or as a unified monolith.

---

## Chapter 7 - The Architectural Constitution (10 Dependency Rules)

### Introduction

To prevent dependency cycles and maintain architectural purity, MeghaDūta enforces ten constitutional dependency rules across all `Cargo.toml` manifests:

```
                  RULE MATRIX: PERMITTED DEPENDENCY GRAPH

                  ┌───────────────────────────────────────────────┐
                  │ Layer 1: Applications (Composition Roots)     │
                  └─────────┬──────────────┬──────────────┬───────┘
                            │              │              │
                   composes │     composes │     composes │
                            ▼              │              │
                  ┌────────────────────┐   │              │
                  │ Layer 2: Protocols │   │              │
                  └─────────┬──────────┘   │              │
                            │ depends      │              │
                            ▼              ▼              ▼
                  ┌───────────────────────────────────────────────┐
                  │ Layer 3: Mail Platform (Domain & Services)    │
                  └────────────────────────┬──────────────────────┘
                                           │ depends
                                           ▼
                  ┌───────────────────────────────────────────────┐
                  │ Layer 4: Platform Kernel (Runtime & Contracts)│
                  └────────────────────────▲──────────────────────┘
                                           │
                                           │ Inward Dependency Inversion
                  ┌────────────────────────┴──────────────────────┐
                  │ Layer 5: Infrastructure Adapters (Storage/DNS)│
                  └───────────────────────────────────────────────┘
```

### The 10 Constitutional Invariants

1. **Dependency Graph Invariant:** The architecture is a strictly directed dependency graph. Applications (Layer 1) compose the system by assembling Layer 2, Layer 3, Layer 4, and Layer 5; Layer 2 (Protocols) depends on Layer 3 (Domain/Mailbox) and Layer 4 (Networking); Layer 3 (Mail Platform) depends strictly on Layer 4 (Kernel); Layer 5 (Infrastructure Adapters) depends inward on Layer 3 domain contracts and Layer 4 SPIs. No inner layer may import an outer layer.
2. **Platform Kernel Isolation:** No crate in `kernel/` may import any crate from `mail/`, `protocols/`, `infrastructure/`, or `apps/`.
3. **Domain Engine Purity:** `meghaduta-domain` must contain only pure domain logic, value objects, and port traits. It must not depend on concrete storage drivers, SQL libraries, or network socket types.
4. **Adapter Inward Dependency:** Infrastructure adapters in `infrastructure/` must implement traits from `meghaduta-domain` or `kernel/`. They must never depend on each other.
5. **Protocol Isolation:** Protocol daemons (`meghaduta-smtp`, `imap`, `pop3`) must never import each other or share mutable in-memory state.
6. **No Circular Dependencies:** The workspace dependency graph must be a strict Directed Acyclic Graph. Cycle detection is enforced by Cargo at compile time.
7. **Explicit Feature Toggles:** Crates must not enable default features of dependencies unless strictly required. Optional features must be exposed explicitly.
8. **No Monolithic Leaks:** No library crate may depend on an application crate in `apps/`.
9. **Unsafe Isolation:** If an infrastructure crate requires `unsafe` (e.g., POSIX FFI), it must be isolated in a dedicated private module with documented safety invariants.
10. **Composition Root Exclusivity:** Runtime assembly (instantiating adapters and injecting them into services) is permitted exclusively in `apps/`.

### Summary

The Architectural Constitution governs all crate interactions. Enforced by Cargo's compilation model, these rules ensure that MeghaDūta remains modular, decoupled, and maintainable over its lifecycle.
