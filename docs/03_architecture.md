# Document 3 - MeghaDūta System Architecture

This document defines the authoritative system architecture for MeghaDūta. It addresses the foundational question: **How is MeghaDūta architected as a modular, state-authoritative email platform in Rust?**

---

## 1. Introduction

MeghaDūta is an educational, standards-oriented, functional Internet email server written in Rust. It coordinates asynchronous networking, streaming MIME parsers, cryptographic domain authentication, atomic non-volatile storage, and distributed event dispatch within a modular, layered architecture.

This document serves as the authoritative architectural blueprint. It defines the component boundaries, domain entities, processing models, storage contracts, and security perimeters that guide implementation.

---

## 2. Architectural Philosophy

Architecture exists to enforce mechanical isolation before coupling emerges. MeghaDūta is built upon four architectural pillars:

### 2.1 5-Layer Dependency Architecture Inspired by Clean Architecture

<a id="21-clean-architecture--inward-dependency-inversion"></a>

The system is organized into a 5-layer dependency architecture inspired by Clean Architecture and the Dependency Inversion Principle. High-level domain logic does not depend on protocol framing, database drivers, or operating system primitives. Instead, domain interfaces define abstract **ports** (Rust traits), and outer layers provide concrete **adapters** that depend inward toward domain contracts.

### 2.2 "Parse, Don't Validate"

To prevent illegal state propagation and parser differential attacks, inputs are parsed into strongly typed domain objects at system boundaries:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EmailAddress {
    local_part: String,
    domain: String,
}

#[derive(Debug, thiserror::Error)]
pub enum EmailAddressError {
    #[error("Missing '@' separator in address: {0}")]
    MissingAtSeparator(String),
    #[error("Empty local part")]
    EmptyLocalPart,
    #[error("Local part exceeds maximum length of 64 octets (RFC 5321 §4.5.3.1.1)")]
    LocalPartTooLong,
    #[error("Domain exceeds maximum length of 255 octets (RFC 5321 §4.5.3.1.2)")]
    DomainTooLong,
    #[error("Invalid character in local part: {0}")]
    InvalidLocalPartChar(char),
    #[error("Domain contains invalid label syntax")]
    InvalidDomainSyntax,
}

impl EmailAddress {
    pub fn new(local: impl Into<String>, domain: impl Into<String>) -> Result<Self, EmailAddressError> {
        let local_part = local.into();
        let domain = domain.into();

        if local_part.is_empty() { return Err(EmailAddressError::EmptyLocalPart); }
        if local_part.len() > 64 { return Err(EmailAddressError::LocalPartTooLong); }
        if domain.is_empty() || domain.len() > 255 { return Err(EmailAddressError::DomainTooLong); }

        for ch in local_part.chars() {
            if ch.is_control() || ch == ' ' || ch == '@' || ch == '<' || ch == '>' {
                return Err(EmailAddressError::InvalidLocalPartChar(ch));
            }
        }
        // Validate domain labels (RFC 5321 LDH rule; rejects control chars, whitespace, and path separators)
        let valid_domain = domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
        if !valid_domain || !domain.contains('.') {
            return Err(EmailAddressError::InvalidDomainSyntax);
        }

        Ok(Self { local_part, domain })
    }
}
```

Once constructed, downstream components rely on the type system rather than re-validating grammar rules.

### 2.3 Safe Concurrency Without Mutable Aliasing

Data shared across concurrent tasks is immutable. Background tasks receive read-only references wrapped in `Arc<T>` or cloned value objects. Mutations occur through explicit, typed functional output values merged at deterministic scheduling barriers.

### 2.4 The Systems Role of Rust

Rust provides language-level guarantees that reinforce the architecture:

| Architectural Mandate       | Rust Language Mechanism            | Systems Engineering Benefit                                                                     |
| :-------------------------- | :--------------------------------- | :---------------------------------------------------------------------------------------------- |
| **Memory Safety**           | Affine type system, borrow checker | Eliminates buffer overflows and use-after-free vulnerabilities common in legacy C mail daemons. |
| **Zero-Cost Concurrency**   | `Send` and `Sync` marker traits    | Eliminates data races at compile time across multi-threaded asynchronous runtimes (`tokio`).    |
| **Explicit Error Modeling** | Algebraic `Result<T, E>` enums     | Enforces exhaustive handling of network timeouts, disk errors, and parser failures.             |
| **Safe Resource Cleanup**   | Deterministic RAII (`Drop` trait)  | Guarantees automatic closure of sockets and file descriptors, preventing resource leakage.      |
| **Predictable Footprint**   | No garbage collector runtime       | Eliminates latency spikes and unbounded memory bloat during multi-megabyte message ingestion.   |

---

## 3. Design Principles

MeghaDūta enforces ten core principles, each paired with the concrete systems failure mode it prevents:

1. **Single Responsibility:** Every crate and component owns exactly one computational or domain problem.
   - _Failure mode without it:_ An SMTP daemon that directly manages filesystem directories blocks its socket event loop during disk flushes, causing TCP starvation and connection drops.
2. **Separation of Concerns:** Transport mechanics are ignorant of storage layouts; storage engines are ignorant of network topologies; search indexers are ignorant of transport envelopes.
   - _Failure mode without it:_ Coupling protocol engines to database queries requires refactoring network state machines whenever a schema changes.
3. **Dependency Inversion:** High-level domain policies and protocol coordinators never depend on concrete infrastructure adapters. Both depend on abstract traits defined at domain boundaries.
   - _Failure mode without it:_ Hard-coding a relational database driver prevents running lightweight deployments with single-node Maildir or SQLite.
4. **Explicit Interfaces & Encapsulation:** Inter-component communication occurs exclusively through published public APIs and Rust traits. Internal state is private to the crate (`pub(crate)`).
   - _Failure mode without it:_ Leaking internal structs creates temporal coupling where caller correctness depends on undocumented execution order of callee private fields.
5. **Composition over Inheritance:** Subsystems are composed dynamically at the application composition root via trait objects (`Arc<dyn Trait>`) or statically via generics (`<T: Trait>`).
   - _Failure mode without it:_ Monolithic class hierarchies create fragile coupling where modifying a base class introduces side effects across unrelated daemons.
6. **Predictable Failure & Error Typing:** Every failure mode is explicitly enumerated as a typed enum implementing `std::error::Error`. Swallowing errors, untyped strings, or panics in production code paths are strictly prohibited.
   - _Failure mode without it:_ Unmodeled failures cause task leakage, half-open TCP connections, orphaned spool files, and silent message drops without Non-Delivery Reports (NDRs).
7. **Immutability of Message Payloads:** Once accepted by the ingress engine, the raw RFC 5322 message payload is strictly read-only.
   - _Failure mode without it:_ In-place mutation of headers or bodies invalidates cryptographic DKIM signatures, breaks non-repudiation during audits, and creates race conditions across concurrent IMAP sessions.
8. **Deterministic Execution:** Given identical message data and configuration state, system components produce identical outcomes. External non-determinism (clocks, randomness, DNS) is injected via mockable abstractions.
   - _Failure mode without it:_ Non-deterministic time lookups or unseeded randomness inside parsers make bugs impossible to reproduce in automated test suites.
9. **RFC Invariance:** Where an RFC standardizes protocol syntax or semantics, MeghaDūta strictly implements the specification. Deviations for convenience are rejected.
   - _Failure mode without it:_ Permissive parsing or subtle violations of edge cases (e.g., failing to unstuff leading dots in `DATA`, or tolerating bare `<LF>`) cause interoperability failures against remote MTAs.
10. **Architecture-Code Bijectivity:** The architecture documentation is the authoritative design contract; the Rust source is the physical execution model. Neither is complete in isolation.
    - _Failure mode without it:_ Architectural drift causes "tribal knowledge" where undocumented shortcuts bypass security boundaries, rendering formal audits obsolete.

---

## 4. System Requirements

### 4.1 Host Operating System

MeghaDūta targets POSIX-compliant operating systems (Linux, macOS, BSD). Windows is supported for local development via native toolchains or WSL.

### 4.2 Toolchain

- **Language:** Rust 1.80+ (Stable Edition 2021).
- **Asynchronous Runtime:** Tokio 1.x (multi-threaded work-stealing scheduler).

### 4.3 Hardware Ceilings (v0.1.0 Educational Baseline)

- **Minimum:** 1 CPU core, 512 MB RAM, 10 GB non-volatile disk storage.
- **Recommended (Benchmarking):** 4 CPU cores, 4 GB RAM, NVMe SSD storage.

### 4.4 Network & DNS Prerequisites

- Static public IPv4/IPv6 address with matching Forward-Confirmed Reverse DNS (FCrDNS / PTR record).
- Authoritative DNS access for publishing MX, SPF (TXT), DKIM (TXT), and DMARC (TXT) records.
- Unrestricted outbound access on TCP port 25 for server-to-server relay.

---

## 5. Functional Requirements

1. **SMTP Relay Ingress (Port 25):** Implements RFC 5321 server state machine, accepts inbound relay traffic, supports ESMTP capabilities (`8BITMIME`, `SIZE`, `ENHANCEDSTATUSCODES`), and negotiates opportunistic STARTTLS (RFC 3207).
2. **Authenticated Message Submission (Port 587 / 465):** Implements RFC 6409 message submission with mandatory TLS and user authentication via SASL PLAIN/LOGIN (RFC 4954, RFC 4422, RFC 8314).
3. **MIME Streaming Parser:** Parses hierarchical RFC 2045-2049 message content, extracts attachments, decodes Base64 and Quoted-Printable payloads, and detects multipart trees.
4. **Email Authentication Pipeline:** Evaluates SPF (RFC 7208), DKIM (RFC 6376), and DMARC (RFC 7489) in-band during the SMTP transaction, returning `550 5.7.1` upon hard policy rejection.
5. **Durable Mail Storage:** Stores message content using the filesystem-based Maildir mailbox convention (with durability enforced via POSIX atomic rename and explicit `fsync`) and persists mailbox metadata, flags, and folder hierarchies using Maildir++ conventions and project-specific metadata sidecars.
6. **IMAP4rev2 Retrieval (Port 993):** Implements RFC 9051 base mailbox synchronization over TLS, supporting folder management, atomic flag updates, UID-based message fetching, and real-time push events via the IMAP `IDLE` extension capability (RFC 2177).
7. **Legacy POP3 Retrieval (Port 995):** Implements RFC 1939 download-and-delete access over TLS.
8. **Outbound Queue & Delivery:** Manages outbound job scheduling, MX record resolution, connection retry scheduling with exponential backoff, and generation of RFC 3464 Non-Delivery Reports (NDRs).

---

## 6. Non-Functional Requirements

1. **Crash Consistency:** Process termination (`kill -9`) or power failure at any instant MUST NOT corrupt mailboxes or leave messages in an unrecoverable state.
2. **Deterministic Error Typing:** Library crates MUST NOT panic or return untyped string errors; all failures must be represented as strongly typed enums.
3. **Bounded Latency:** In-band synchronous SMTP evaluation (Phase 1) MUST complete within 100 ms under normal DNS conditions. IMAP mailbox status queries MUST complete within 10 ms.
4. **Resource Ceilings:** Strict line length ceilings (1,000 octets per RFC 5321 §4.5.3.1.6) and MIME recursion limits ($D \le 10$) MUST prevent memory exhaustion attacks.
5. **Observability:** Every message transaction MUST be tracked with correlation and causation identifiers across structured JSON log spans.

---

## 7. High-Level Architecture

MeghaDūta enforces a **5-layer dependency architecture inspired by Clean Architecture**:

```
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

### Layer Constraints:

- **Layer 1 (Applications):** Composition roots that assemble dependencies and manage process lifecycles. Zero business logic.
- **Layer 2 (Protocols):** Thin network adapters that decode wire protocols and map commands to domain operations.
- **Layer 3 (Mail Platform):** Encapsulates the core domain entities, processor pipelines, and repository port traits.
- **Layer 4 (Platform Kernel):** Domain-agnostic runtime services providing lifecycle management, configuration, event bus dispatch, scheduling, and security primitives. Contains zero email concepts.
- **Layer 5 (Infrastructure Adapters):** Concrete implementations of Layer 3 repository traits and Layer 4 SPIs. Adapters depend _inward_ toward domain contracts, fulfilling the Dependency Inversion Principle.

---

## 8. Deployment Models

### 8.1 Model 1: Single-Node Monolith (v0.1.0 MVP Target)

For educational environments and small self-hosted deployments, all protocol listeners (SMTP, IMAP, POP3) and queue workers run as co-located daemons on a single host (or optionally within a unified single-process binary in future packaging). Message storage uses the local POSIX filesystem via `meghaduta-storage-maildir`.

```
+-------------------------------------------------------------------------+
| Single Host / OS Kernel (v0.1.0 MVP Deployment)                         |
|                                                                         |
|  [smtpd :25/:587/:465] [imapd :993]   [pop3d :995]   [worker daemon]    |
|         │                   │               │                 │         |
|         └───────────────────┼───────────────┼─────────────────┘         |
|                             ▼               ▼                           |
|              +─────────────────────────────────────────+                |
|              | Local POSIX Filesystem: /var/mail/      |                |
|              | ($MAILDIR/tmp, new, cur)                |                |
|              +─────────────────────────────────────────+                |
+-------------------------------------------------------------------------+
```

### 8.2 Model 2: Multi-Daemon Process Separation (v0.2.0+)

Protocol ingress daemons (`smtpd`, `imapd`, `pop3d`) run as isolated unprivileged processes communicating with the background `worker` through durable storage (Maildir storage and queue directory in v0.1.0; shared SQLite database in v0.2.0). Because `meghaduta-events` (`tokio::sync::broadcast`) is strictly in-process, when `worker` and `imapd` run as separate OS processes, `imapd` detects new deliveries via OS filesystem notifications (`notify`/polling on `$MAILDIR/new/`) or local IPC to trigger `IDLE` updates.

### 8.3 Model 3: Clustered Horizontal Deployment (Future Roadmap)

Ingress nodes operate statelessly behind TCP load balancers. Storage is decoupled into a relational database cluster (`meghaduta-storage-postgres`) for metadata and distributed object storage (S3-compatible) for raw message bodies.

---

## 9. Trust Boundaries

MeghaDūta establishes five concentric security trust boundaries:

```
[Untrusted Internet]
       │
═══════╪════════ Boundary 1: Network Ingress (TCP Handshake, TLS Termination, Rate Limits)
       ▼
[meghaduta-networking / SmtpCodec]
       │
═══════╪════════ Boundary 2: Protocol Framing (1000-Octet Line Limits, Bare-LF Rejection)
       ▼
[meghaduta-smtp State Machine]
       │
═══════╪════════ Boundary 3: Domain Authentication (SPF, DKIM, DMARC In-Band Validation)
       ▼
[meghaduta-domain Engine]
       │
═══════╪════════ Boundary 4: Content Inspection (MIME Tree Depth Caps, Antivirus Streaming)
       ▼
[meghaduta-storage]
       │
═══════╪════════ Boundary 5: Persistent Storage (Atomic POSIX Writes, Secret Zeroization)
       ▼
[Local Media / Storage Backend]
```

Untrusted input is progressively sanitized at each boundary before passing to inner layers.

---

## 10. Data Flow

### 10.1 Two-Phase Ingress Execution Model

To reconcile in-band policy rejections with high-throughput asynchronous delivery, MeghaDūta processes incoming mail in two distinct phases:

```
[Remote MTA]            [meghaduta-smtp]       [MailRepository]     [meghaduta-queue]      [Scheduler / Delivery]
     │                         │                      │                     │                       │
     │── 1. TCP Handshake ────>│                      │                     │                       │
     │── 2. EHLO / STARTTLS ──>│                      │                     │                       │
     │── 3. MAIL FROM/RCPT TO >│                      │                     │                       │
     │                         │── Check Policy ─────>│                     │                       │
     │<── 250 OK ──────────────│                      │                     │                       │
     │                         │                      │                     │                       │
     │── 4. DATA [Stream] ────>│                      │                     │                       │
     │                         │── Stage Buffer ─────>│                     │                       │
     │                         │                      │                     │                       │
     │========= PHASE 1: SYNCHRONOUS IN-BAND VALIDATION ====================│                       │
     │                         │                      │                     │                       │
     │                         │── SPF/DKIM/DMARC ───>│                     │                       │
     │                         │<─ Validation Verdict │                     │                       │
     │                         │   [If Reject: 550]   │                     │                       │
     │                         │                      │                     │                       │
     │========= PHASE 2: INGRESS DURABILITY & ASYNC YIELD ==================│                       │
     │                         │                      │                     │                       │
     │                         │── Persist Mail ─────>│                     │                       │
     │                         │   (POSIX tmp->new)   │                     │                       │
     │                         │<─ MailId Committed ──│                     │                       │
     │                         │                      │                     │                       │
     │                         │── Enqueue Job ────────────────────────────>│                       │
     │                         │   (ProcessingJob)    │                     │                       │
     │                         │<── Job Persisted ──────────────────────────│                       │
     │                         │                      │                     │                       │
     │<── 250 OK: Accepted ────│                      │                     │                       │
     │    (Custody Assumed)    │                      │                     │                       │
     │                         │                      │                     │── Dispatch Job ──────>│
     │                         │                      │                     │   (Sequential Exec)   │
     │                         │                      │                     │                       │
     │                         │                      │                     │                       │── Execute Processors
     │                         │                      │                     │                       │   (MIME, Metadata)
     │                         │                      │                     │                       │
     │                         │                      │                     │                       │── Assign MailboxRef
     │                         │                      │                     │                       │   & Record Metadata
     │                         │                      │                     │                       │
     │                         │                      │                     │                       │── Emit MailStored
     │                         │                      │                     │                       │   (Observation Fact)
```

1. **Phase 1 (Synchronous In-Band Validation):**
   - _Port 25 (Inbound Relay):_ Evaluates envelope syntax, reverse-path grammar, recipient existence, SPF DNS records, cryptographic DKIM signatures, and DMARC alignment during the live SMTP socket transaction. Hard policy violations return `550 5.7.1` in-band, leaving bounce generation to the sender.
   - _Port 587 / 465 (Authenticated Submission):_ Inbound SPF/DKIM/DMARC checks are bypassed; instead, Phase 1 enforces mandatory TLS, SASL authentication, and **sender authorization** (`MAIL FROM` and `From:` must belong to the authenticated account).
2. **Phase 2 (Ingress Durability Commit & Asynchronous Yield):** Upon passing validation, message content (`Mail`) is committed to `MailRepository` (`tmp/` $\to$ `new/` POSIX atomic delivery sequence), and a corresponding `ProcessingJob` referencing the `MailId` is durably enqueued into `meghaduta-queue`. The server returns `250 2.0.0 OK: Message accepted for delivery`, officially assuming custody. (If the process crashes between `MailRepository` commit and `QueueStorage` enqueue, `250 OK` is not returned and a background reconciliation sweep reclaims orphaned `Mail` entries.) The socket completes, and subsequent processing (MIME attachment parsing, analytical metadata recording, mailbox reference assignment, outbound DKIM signing, or outbound relaying) executes asynchronously under the Sequential Executor.

---

## 11. Component Overview

To maintain architectural integrity, MeghaDūta rejects the anti-pattern of modeling all system state inside a single monolithic aggregate. Instead, five distinct lifecycles are maintained:

```
+-------------------------------------------------------------------------+
| FIVE DECOUPLED LIFECYCLES                                               |
|                                                                         |
|  1. Mail: Immutable message content and transport envelope.            |
|  2. Mailbox: User-visible organization and mutable flag state.          |
|  3. Metadata: Derived analytical state produced by pipeline processing. |
|  4. Delivery: Outbound transmission lifecycle and retry schedules.      |
|  5. Search: Rebuildable derived index projection.                       |
+-------------------------------------------------------------------------+
```

### 11.1 Canonical Mail Model

`Mail` represents the message as accepted from the transport wire. Once committed, it is strictly immutable:

```
Mail
├── id: MailId
├── envelope: Envelope (reverse-path, forward-paths, parameters)
└── message: Message (headers, MIME structure, raw RFC 5322 payload)
```

### 11.2 Mailbox Model

A `Mailbox` represents a user's organized message store. It does **not** own raw message content; instead, it holds lightweight references:

```
Mailbox
  │
  └── MessageReference
        ├── mail_id: MailId
        ├── uid: Uid
        ├── flags: FlagSet (\Seen, \Flagged, \Answered)
        ├── labels: Vec<String>
        ├── folder: FolderId (INBOX, Sent, Archive)
        └── received_at: DateTime<Utc>
```

Message payloads are stored once. Multiple mailbox references can safely point to the same `MailId` without duplicating bytes on disk.

### 11.3 Metadata Model

Metadata represents derived analytical state produced by processing stages (e.g., spam scores, SPF/DKIM observations, language detection, attachment summaries). Metadata has its own lifecycle and persistence store (`MetadataRepository`), preventing mutation of raw message content.

### 11.4 Delivery Model

`Delivery` represents outbound transmission state per recipient:

```
Delivery
├── delivery_id: DeliveryId
├── mail_id: MailId
├── recipient: EmailAddress
├── destination_mx: Hostname
├── status: DeliveryStatus (Queued, Attempting, Delivered, TransientFailure, PermanentFailure)
├── attempts: u32
├── retry_schedule: RetryPolicy
└── last_smtp_response: Option<String>
```

Delivery state evolves independently as outbound attempts succeed, retry with backoff, or permanently fail.

### 11.5 Search Model

The search index is a rebuildable, derived projection (`Canonical Data` $\to$ `Index Builder` $\to$ `Search Index`). The search index is never the authoritative source of truth. If the index is deleted or corrupted, it can be regenerated by replaying stored messages.

---

## 12. Cargo Workspace

The documentation defines a 27-crate target workspace organized into a 5-layer dependency architecture inspired by Clean Architecture. The actual Cargo workspace and crate dependency graph will be verified during implementation:

```
meghaduta/
├── Cargo.toml                   (Workspace Root Manifest)
├── kernel/                      (Layer 4: Platform Kernel Crates)
│     ├── meghaduta-lifecycle/   Supervised 10-state lifecycle FSM & wave runner
│     ├── meghaduta-config/      Layered TOML loading & strict schema validation
│     ├── meghaduta-events/      In-process asynchronous Domain Event bus
│     ├── meghaduta-scheduler/   Execution engine (sequential in MVP; DAG in future)
│     ├── meghaduta-networking/  TCP listener abstraction, connection limits & TLS
│     ├── meghaduta-security/    Platform crypto policies & secret zeroization
│     ├── meghaduta-telemetry/   Structured tracing & OpenTelemetry metrics
│     └── meghaduta-plugins/     Dynamic capability discovery & SPI registry
├── mail/                        (Layer 3: Mail Platform Crates)
│     ├── meghaduta-domain/      Core domain entities, lifecycles, and port traits
│     ├── meghaduta-mime/        Hierarchical streaming RFC 2045-2049 parser
│     ├── meghaduta-mailbox/     Mailbox aggregate, folders, quotas, flags
│     ├── meghaduta-queue/       Durable work scheduling & job lifecycle
│     ├── meghaduta-delivery/    Outbound MX resolver & SMTP client transport
│     ├── meghaduta-storage/     Storage coordination / storage-facing abstractions
│     └── meghaduta-search/      Derived full-text search projection (Tantivy)
├── protocols/                   (Layer 2: Protocol Daemons)
│     ├── meghaduta-smtp/        RFC 5321 SMTP server with STARTTLS & SASL
│     ├── meghaduta-imap/        RFC 9051 IMAP4rev2 server with RFC 2177 IDLE push capability
│     └── meghaduta-pop3/        RFC 1939 POP3 legacy download-and-delete
├── infrastructure/              (Layer 5: Inward-Depending Adapters)
│     ├── meghaduta-storage-maildir/  POSIX atomic Maildir++ adapter & FilesystemDeliveryRepository
│     ├── meghaduta-storage-sqlite/   Embedded SQLite relational metadata backend
│     ├── meghaduta-storage-postgres/ Enterprise clustered PostgreSQL adapter
│     └── meghaduta-dns-hickory/      Hickory DNS resolver adapter
└── apps/                        (Layer 1: Binary Composition Roots)
      ├── smtpd/                 SMTP ingress daemon composition root
      ├── imapd/                 IMAP ingress daemon composition root
      ├── pop3d/                 POP3 access daemon composition root
      ├── worker/                Background queue delivery & processor daemon
      └── meghaduta-cli/         Administrative CLI management utility
```

---

## 13. Crate Architecture

Ten constitutional dependency invariants govern the workspace:

1. **Downstream Isolation:** Layer 4 (Platform Kernel) MUST NOT depend on Layer 3, Layer 2, Layer 1, or Layer 5 crates.
2. **Domain Purity:** `meghaduta-domain` MUST NOT depend on protocol ingress daemons or concrete infrastructure adapters.
3. **Inward Inversion:** Infrastructure adapters (Layer 5) MUST depend inward on domain contracts and kernel SPIs.
4. **Composition Root Authority:** Application binaries in `apps/` are the sole crates permitted to wire concrete infrastructure adapters to domain port traits.
5. **No Peer Coupling Between Protocols:** `meghaduta-smtp`, `meghaduta-imap`, and `meghaduta-pop3` MUST NOT depend on one another.
6. **No Cyclic Dependencies:** The crate graph is strictly a Directed Acyclic Graph.
7. **Workspace Dependency Inheritance:** Shared third-party crates (`tokio`, `serde`, `thiserror`, `tracing`) MUST be pinned at the workspace root.
8. **Explicit Feature Flags:** Optional components (e.g., SQLite vs. PostgreSQL) MUST be toggled via Cargo features without polluting default builds.
9. **Private Implementation Hiding:** Crate internals MUST be marked `pub(crate)`; public exports are limited to domain types and port traits.
10. **Zero Unchecked Unsafe:** Unsafe code is forbidden unless strictly isolated and accompanied by a `// SAFETY:` rationale.

---

## 14. Inter-Service Communication

Subsystems communicate in-process using strongly typed traits and an asynchronous **Domain Event Bus**:

```
[Inbound SMTP Ingress Session: correlation_id = c-9021]

Event: MailAccepted (event_id: e-101, causation_id: e-101)
  │
  ├──> Event: SpfVerified (event_id: e-102, causation_id: e-101)
  │
  ├──> Event: DkimVerified (event_id: e-103, causation_id: e-101)
  │      │
  │      └──> Event: DmarcEvaluated (event_id: e-104, causation_id: e-103)
  │             │
  │             └──> Event: MailStored (event_id: e-105, causation_id: e-104)
  │                    │
  │                    ├──> Event: MailIndexed (event_id: e-106, causation_id: e-105)
  │                    └──> Event: ClientNotified (event_id: e-107, causation_id: e-105)
```

### Event Bus Rules:

- **Facts, Not Commands:** Domain events describe past occurrences (`MailAccepted`, `MailStored`, `DeliveryFailed`). They cannot request actions or be rejected.
- **Observation, Not Control Flow:** The Event Bus is strictly an observation and notification mechanism for completed facts. It is NOT the primary mail-processing control flow; the Queue Service (`meghaduta-queue`) and Scheduler/Sequential Executor (`meghaduta-scheduler`) authoritatively drive mail processing.
- **Trace Propagation:** Every event carries a `trace_id`, `correlation_id`, `causation_id`, and `timestamp` to form a complete causal tree.
- **No Unverified Guarantees:** In v0.1.0, the event bus operates in-memory over `tokio::sync::broadcast`. Distributed delivery, exactly-once delivery, or guaranteed persistence are explicitly not claimed.

---

## 15. Mail Flow Pipeline

### 15.1 Processing Architecture

The processing pipeline operates between the queue and storage:

```
Mail Accepted
      │
      ▼
Queue Service (Durable Work Scheduling)
      │
      ▼
Scheduler / Executor
      │
      ├── Processor A (Validator)
      ├── Processor B (Enricher)
      ├── Processor C (Transformer)
      └── Processor D (Persistor)
```

The **Queue Service** owns job persistence and retry lifecycles. The **Scheduler/Executor** determines and coordinates processor execution. Individual **Processors** perform domain tasks without calling one another directly.

### 15.2 MVP Sequential Pipeline vs. Future DAG

- **v0.1.0 MVP Model:** A deterministic, sequential executor runs processors in topological order:
  $$\text{Queue} \to \text{Sequential Executor} \to P_1 \to P_2 \to P_3$$
  This avoids distributed-systems complexity and race conditions during initial release.
- **Future Evolutionary Model:** A concurrent wave-based DAG Scheduler executes independent processors in parallel using the Functional Output Pattern:
  $$\text{Queue} \to \text{DAG Scheduler} \to \{P_{\text{SPF}} \parallel P_{\text{DKIM}} \parallel P_{\text{MIME}}\} \to P_{\text{DMARC}} \to P_{\text{Storage}}$$

### 15.3 The Processor Model

Processors implement the `MailProcessor` trait:

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessorOutcome {
    Continue,
    Retry { backoff: Duration, reason: String },
    Reject { smtp_code: u16, enhanced_code: &'static str, message: String },
    Quarantine { reason: String },
    Skip { reason: String },
    Stop { reason: String },
}

#[async_trait]
pub trait MailProcessor: Send + Sync {
    fn id(&self) -> &'static str;
    fn dependencies(&self) -> Vec<&'static str>;
    async fn execute(
        &self,
        mail: Arc<Mail>,
        ctx: &ProcessingContext,
    ) -> Result<(ProcessorOutcome, ProcessorOutput), ProcessorError>;
}
```

Processors receive read-only `Arc<Mail>` references and return strongly typed outputs (`ProcessorOutput`), preserving memory safety under concurrent execution.

---

## 16. Storage Architecture

Persistence concerns are strictly partitioned across four dedicated repository contracts in `meghaduta-domain`:

```
+-------------------------------------------------------------------------+
| FOUR INDEPENDENT REPOSITORY PORTS (meghaduta-domain)                    |
|                                                                         |
|  1. MailRepository: Persists and loads immutable RFC 5322 payloads.     |
|  2. MailboxRepository: Manages user folders, flags, and references.     |
|  3. MetadataRepository: Persists spam scores, SPF/DKIM/DMARC results.   |
|  4. DeliveryRepository: Manages outbound transmission jobs and retries. |
+-------------------------------------------------------------------------+
```

### 16.1 Persistence Mapping in v0.1.0 MVP

To ensure the initial release remains implementable, transparent, and completely self-contained without requiring an external database daemon, v0.1.0 establishes an unambiguous persistence mapping:

1. **`MailRepository` (Immutable Message Content):** Defined in `meghaduta-domain` and implemented by `meghaduta-storage-maildir` (`MaildirMailRepository`). Raw RFC 5322 payload bytes and envelope metadata are stored as immutable files within the Maildir structure using the POSIX atomic delivery sequence (`tmp/` $\to$ file `fsync` $\to$ atomic `rename` $\to$ `new/` $\to$ directory `fsync`). Durability is achieved through filesystem synchronization calls rather than an inherent property of directory structures.
2. **`MailboxRepository` (User Organization & Mutable Flags):** Defined in `meghaduta-domain` and implemented by `meghaduta-storage-maildir` (`MaildirMailboxRepository`). Mailbox folders are mapped to Maildir++ folder directories (subdirectories prefixed with `.`, e.g. `.Sent/`, `.Drafts/`, `.Trash/`), message flags are mutated via standard filename suffix renames (`:2,S` for `\Seen`, `:2,F` for `\Flagged`), and IMAP UIDs and `UIDVALIDITY` are tracked per folder in a project-specific lightweight index file (`.uidlist`). This `.uidlist` bookkeeping is specific to MeghaDūta and is not a universal Maildir requirement.
3. **`MetadataRepository` (Derived Analytical Results):** Defined in `meghaduta-domain` and implemented by `meghaduta-storage-maildir` (`MaildirMetadataRepository`). Analytical observations (spam scores, SPF/DKIM/DMARC verdicts, language tags) are persisted as project-specific filesystem metadata sidecar files (JSON files under `$MAILDIR/metadata/<mail_id>.json`) and standard synthetic headers (`Authentication-Results`, `Received-SPF`), eliminating external database requirements for the MVP.
4. **`DeliveryRepository` (Outbound Transmission State):** Defined in `meghaduta-domain` (consumed by `meghaduta-delivery` business logic) and implemented for v0.1.0 by `meghaduta-storage-maildir` (`FilesystemDeliveryRepository`). Outbound transmission states (`Delivery` records tracking recipient, attempts, backoff deadline, remote MX responses, and status) are persisted as durable filesystem records under `$SPOOL_DIR/delivery/<delivery_id>.json`.
5. **`QueueStorage` (Work Scheduling & Processing Jobs):** Defined in `meghaduta-queue` and implemented in v0.1.0 by `meghaduta-storage-maildir` (`FilesystemQueueStorage`). Persists scheduled work units (`ProcessingJob` records tracking job status, atomic claim/lease state, retry backoffs, and execution parameters) under `$SPOOL_DIR/queue/<job_id>.json`. While physically co-located under the common `$SPOOL_DIR/` root, work scheduling (`ProcessingJob`) and delivery transport lifecycle (`Delivery`) remain conceptually and mechanically distinct.

### 16.2 Evolution to Relational Persistence (v0.2.0 & v0.3.0+)

- **Phase 2: v0.2.0 (Single-Server Relational Indexing):** `meghaduta-storage-sqlite` introduces `SqliteMailboxRepository` and `SqliteMetadataRepository`. Mailbox folder trees, flags, IMAP UIDs, and metadata observations are indexed in an embedded SQLite WAL database for fast indexed lookups, while raw message payloads remain in Maildir (hybrid storage architecture).
- **Phase 3: v0.3.0+ (Clustered Multi-Node Scale):** `meghaduta-storage-postgres` introduces `PostgresMailRepository`, `PostgresMailboxRepository`, `PostgresMetadataRepository`, and `PostgresDeliveryRepository` for clustered, horizontally scalable enterprise deployments.

### 16.3 Maildir Filesystem Mailbox Format / Convention

<a id="163-maildir-filesystem-mailbox-format-convention"></a>

Maildir is chosen as the initial storage format because it is a widely adopted filesystem mailbox storage convention that is simple, portable, inspectable with standard Unix utilities, and requires no external database daemon. Durability and crash consistency are not inherent to Maildir itself; they depend entirely on the explicit execution of atomic POSIX file operations and filesystem synchronization (`fsync`).

MeghaDūta adopts standard **Maildir++** conventions to support hierarchical folder trees:

- **Standard Maildir:** Defines three subdirectories: `tmp/` (in-progress uncommitted writes), `new/` (unread messages committed to the mailbox), and `cur/` (read/processed messages with flag suffixes). Lockless concurrency applies specifically to new message delivery via unique filenames and atomic POSIX `rename(2)`.
- **Maildir++ Conventions:** Subfolders reside as sibling directories within the root Maildir prefixed with a dot (e.g., `.Sent/`, `.Archive.2026/`), each possessing its own `tmp/`, `new/`, and `cur/` subdirectories and a `maildirfolder` marker file. Quota thresholds are maintained via `maildirsize`.
- **MeghaDūta Metadata Bookkeeping & Cross-Process Locking:** Project-specific sidecar files (`$MAILDIR/metadata/<mail_id>.json`), folder UID/UIDVALIDITY index files (`.uidlist`), and quota files (`maildirsize`) are implemented by MeghaDūta's storage adapters. While Maildir `tmp/` $\to$ `new/` message delivery is lockless, concurrent updates to `.uidlist`, `maildirsize`, and queue job claims MUST use advisory file locking (`flock`) paired with atomic temp-file write + `rename(2)` replacement. POP3 exclusive mailbox locks (`.pop3.lock`) prevent concurrent POP3 sessions without blocking Maildir `tmp/` $\to$ `new/` deliveries. These bookkeeping files are MeghaDūta-specific extensions and are not universal Maildir or Maildir++ requirements.

#### POSIX Atomic Delivery Sequence:

```
[Delivery Service]            [Filesystem tmp/]             [Filesystem new/]             [Filesystem cur/]
       │                              │                             │                             │
       │── 1. Generate Unique Name ──>│                             │                             │
       │── 2. Stream RFC 5322 Bytes ─>│                             │                             │
       │── 3. File fsync() ──────────>│                             │                             │
       │── 4. POSIX rename() ─────────┴────────────────────────────>│                             │
       │   [Atomic Directory Link]                                  │                             │
       │── 5. Directory fsync() ───────────────────────────────────>│                             │
       │                                                            │── 6. IMAP Flag Update ─────>│
       │                                                            │   rename() to cur/          │
       │                                                            │   appends flags ":2,S" ────>│
```

1. **Unique Name Generation:** The filename incorporates timestamp, PID, microsecond counter, and hostname:
   $$\text{Filename} = \langle\text{timestamp}\rangle.\text{M}\langle\mu s\rangle\text{P}\langle\text{pid}\rangle\_\langle\text{seq}\rangle.\langle\text{hostname}\rangle$$
2. **Staging Write:** Bytes stream into `$MAILDIR/tmp/<filename>`.
3. **Filesystem Durability:** The worker calls `sync_all()` on the file descriptor to flush dirty OS page cache pages to disk.
4. **Atomic Rename:** The worker invokes POSIX `rename("tmp/<filename>", "new/<filename>")`. Readers never see partial writes.
5. **Directory Durability:** The worker invokes `sync_all()` on the parent directory (`new/`) to ensure the directory entry is durable.
6. **Flag Mutation:** Updating flags renames the file into `cur/` with flag suffixes (e.g., `:2,S` for `\Seen`), modifying zero payload bytes.

### 16.4 IMAP UID & UIDVALIDITY Invariants

- **Strict Monotonicity:** UIDs are 32-bit unsigned integers that strictly increase per mailbox.
- **Non-Reusability:** A UID is never reassigned within a mailbox, even after deletion.
- **Cache Invalidation:** If storage is rebuilt or restored from backup resetting UID sequences, `UIDVALIDITY` MUST be incremented, forcing connected IMAP clients to invalidate local caches per RFC 9051 §2.3.1.1.

### 16.5 Maildir Limitations

Maildir directory scans degrade linearly when a folder exceeds a benchmarking threshold of ~100,000 files. For enterprise scale, relational metadata indexing (`meghaduta-storage-sqlite` in v0.2.0 or `meghaduta-storage-postgres` in v0.3.0) is planned to provide fast indexed lookups.

---

## 17. Network Architecture

### 17.1 Tokio Asynchronous Network Reactor

Network daemons run over non-blocking Tokio TCP listeners. Connections are accepted asynchronously and driven by session actors.

<a id="172-wire-framing--framing-invariants"></a>

### 17.2 Wire Framing & Framing Invariants

Framing is handled by `SmtpCodec` enforcing RFC 5321 rules:

- **1,000-Octet Line Ceiling:** Per RFC 5321 §4.5.3.1.6, command and data lines must not exceed 1,000 octets (998 characters plus `<CRLF>`). Violations trigger an immediate syntax error.
- **Bare `<LF>` Rejection:** Lines must terminate strictly in `<CRLF>`. Bare `<LF>` sequences are rejected to prevent SMTP line-smuggling vulnerabilities.
- **Dot-Stuffing & Dot-Unstuffing:**
  - When transmitting: if a line begins with `.`, an extra `.` is prepended (`.` $\to$ `..`).
  - When receiving: if a line begins with `..`, the leading `.` is stripped (`..` $\to$ `.`).
  - The sequence `<CRLF>.<CRLF>` strictly terminates the message body.

---

## 18. Security Architecture

<a id="181-platform-security-vs-email-authentication"></a>

### 18.1 Platform Security vs. Email-Domain Authentication & Policy

MeghaDūta strictly distinguishes between two categories of security:

```
+------------------------------------+    +------------------------------------+
| PLATFORM SECURITY                  |    | EMAIL-DOMAIN AUTHENTICATION/POLICY |
| Scope: Host, transport, and user.  |    | Scope: Domain-level trust policies.|
|                                    |    |                                    |
| - SASL PLAIN / LOGIN (RFC 4954)    |    | - SPF: Sender Policy (RFC 7208)    |
| - Argon2id Password Hashing        |    | - DKIM: Cryptographic Signatures   |
| - TLS 1.3 / 1.2 Cipher Profiles    |    |   (RFC 6376)                       |
| - Secret Zeroization (secrecy)     |    | - DMARC: Identifier Alignment      |
| - Connection Concurrency Limits    |    |   (RFC 7489)                       |
+------------------------------------+    +------------------------------------+
```

<a id="182-parser-bomb-mitigations"></a>

### 18.2 Parser Bomb Mitigations

| Attack Vector                      | Exploit Mechanism                                    | MeghaDūta Invariant (RFC 2119)                                                                                       |
| :--------------------------------- | :--------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------- |
| **MIME Nesting Bomb**              | Thousands of nested `multipart/*` containers         | MIME recursion depth MUST NOT exceed 10 levels.                                                                      |
| **Part Multiplying Bomb**          | Tens of thousands of tiny MIME parts                 | Total MIME parts MUST NOT exceed 1,000 per message.                                                                  |
| **Line-Buffer Overflow**           | Stream of bytes without `<CRLF>`                     | Line length MUST NOT exceed 1,000 octets (RFC 5321 §4.5.3.1.6).                                                      |
| **Header Flooding**                | Megabytes of repeated header lines                   | Total header block MUST NOT exceed 65,536 bytes (64 KB).                                                             |
| **Slowloris DoS**                  | Transmitting 1 byte every 29 seconds                 | Connection inactivity timeout MUST abort session at 30 seconds; total session/`DATA` duration MUST also be bounded.  |
| **Message / Recipient Bomb**       | Multi-gigabyte `DATA` or thousands of `RCPT TO`      | `SIZE` MUST be capped (default 35 MB / 36,700,160 bytes) and `RCPT TO` capped (default 100 per transaction).         |
| **SMTP Smuggling & Multi-`From:`** | Bare `<CR>`/`<LF>`, `BDAT` desync, duplicate `From:` | Reject bare `<LF>`, bare `<CR>`, `NUL` (`0x00`), and duplicate `From:` headers; disable `BDAT`/`CHUNKING` in v0.1.0. |

### 18.3 Threat Model & Defensive Guardrails

Beyond parser ceilings, MeghaDūta enforces the following security invariants across trust boundaries:

- **Outbound SSRF Prevention:** `meghaduta-delivery` MUST reject MX/A/AAAA targets resolving to loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, or RFC 1918 private addresses, and prevent self-MX delivery loops.
- **Path Traversal Prevention:** `FolderId`, `MailId`, and `DeliveryId` MUST be strictly validated (rejecting `/`, `\`, `..`, `\0`, and control characters) before constructing Maildir++ or sidecar filesystem paths.
- **Authentication & Abuse Controls:** Enforce per-IP/per-account auth rate limiting, constant-time credential verification, sender authorization on Port 587/465, `VRFY`/`EXPN` disabled on Port 25, disconnection after consecutive `5xx` syntax/auth errors, and automatic redaction of SASL credentials in logs/traces.
- **DNS & DKIM Hardening:** Enforce SPF 10-lookup and 2-void-lookup limits (RFC 7208 §4.6.4), reject weak DKIM keys ($< 1024$-bit RSA per RFC 8301), and disallow/flag risky `l=` body-length tags.

### 18.4 Secret Zeroization

All passwords, SASL credentials, and private keys are wrapped in `secrecy::Secret<T>` and explicitly zeroed out of memory upon drop using the `zeroize` crate.

---

## 19. Configuration System

`meghaduta-config` provides layered configuration management:

1. **Source Precedence:** CLI overrides $\to$ Environment variables (`MEGHADUTA__*`) $\to$ Configuration file (`config.toml`) $\to$ Default values.
2. **Schema Versioning:** Configuration files must declare `version = 1`. Unknown keys trigger startup validation errors.
3. **Hot Reloading:** Safe runtime properties (log levels, rate limits) can be reloaded via `reconfigure()` without dropping active TCP connections.

```toml
# Minimal v0.1.0 config.toml schema reference
version = 1

[server]
hostname = "mx1.meghaduta.dev"
max_message_size_bytes = 36700160
inactivity_timeout_secs = 30

[smtp]
relay_listen = "0.0.0.0:25"
submission_listen = "0.0.0.0:587"
submissions_listen = "0.0.0.0:465"

[storage]
backend = "maildir"
maildir_root = "/var/mail/meghaduta"
spool_dir = "/var/spool/meghaduta"

[tls]
cert_path = "/etc/meghaduta/tls/fullchain.pem"
key_path = "/etc/meghaduta/tls/privkey.pem"
```

---

<a id="20-logging--observability"></a>

## 20. Logging & Observability

- **Structured Tracing:** All components emit structured JSON events via `tracing`.
- **Context Propagation:** `trace_id` (W3C standard), `correlation_id`, and `causation_id` are attached to every asynchronous task span.
- **Metrics:** `meghaduta-telemetry` provides OpenTelemetry counters and histograms tracking active connections, queue depth, message latencies, and authentication outcomes.

---

## 21. Testing Strategy

MeghaDūta employs a 4-tier testing pyramid:

```
                    ┌─────────────────────────┐
                    │ Tier 4: End-to-End RFC  │  Full client-server live testing
                    │ (Thunderbird, Postfix)  │  (Port 25, 587, 993)
                    ├─────────────────────────┤
                    │ Tier 3: Subsystem Ingr. │  Multi-crate data flow tests
                    │ (Two-Phase Ingress)     │  (Mock DNS, local filesystem)
                    ├─────────────────────────┤
                    │ Tier 2: Contract Tests  │  Repository trait validations
                    │ (MailRepository suites) │  (Maildir, SQLite implementations)
                    ├─────────────────────────┤
                    │ Tier 1: Pure Unit Tests │  Grammars, state machines, codecs
                    │ (Acyclic, deterministic)│  (Zero network or disk I/O)
                    └─────────────────────────┘
```

---

## 22. Performance Goals

For the v0.1.0 educational release, architectural correctness and predictability take precedence over raw throughput:

| Dimension                        | Target Metric        | Engineering Justification                                                                 |
| :------------------------------- | :------------------- | :---------------------------------------------------------------------------------------- |
| **In-Band SMTP Latency**         | $< 100\text{ ms}$    | Synchronous Phase 1 policy evaluation must not stall sender connections.                  |
| **IMAP Status Query**            | $< 10\text{ ms}$     | Mailbox status must respond quickly to prevent client UI freezes.                         |
| **Idle Memory Footprint**        | $< 64\text{ MB}$ RSS | Allows lightweight self-hosting on resource-constrained virtual servers.                  |
| **Storage Write Latency Target** | $< 5\text{ ms}$      | Performance target for atomic POSIX `fsync` and `rename` operations on local SSD storage. |

---

## 23. Scalability Roadmap

```
+-------------------------------------------------------------------------+
| FOUR EVOLUTIONARY MILESTONES                                            |
|                                                                         |
|  Phase 1: v0.1.0 MVP (Current Scope)                                    |
|  - Single-node server, Maildir storage, sequential pipeline, IMAP4rev2. |
|                                                                         |
|  Phase 2: v0.2.0 (Relational Metadata & Full-Text Search)               |
|  - SQLite metadata backend, in-process Tantivy search, connection pools.|
|                                                                         |
|  Phase 3: v0.3.0 (Clustered Scale & DAG Concurrency)                    |
|  - Clustered PostgreSQL adapter, concurrent wave DAG Scheduler.         |
|                                                                         |
|  Phase 4: v1.0.0 (Enterprise Federation)                                |
|  - Automated ACME TLS, S3 blob storage, DANE (RFC 7672) & MTA-STS.      |
+-------------------------------------------------------------------------+
```

---

## 24. Architectural Decision Records

| ADR                                                | Title                                                         | Status       | Scope & Decision                                                                                                                |
| :------------------------------------------------- | :------------------------------------------------------------ | :----------- | :------------------------------------------------------------------------------------------------------------------------------ |
| **[ADR-001](adr/ADR-001_rust_language.md)**        | Rust as Primary Systems Programming Language                  | **Accepted** | Adopt Rust (Edition 2021, 1.80+) for all workspace crates to eliminate memory corruption and data races.                        |
| **[ADR-002](adr/ADR-002_clean_architecture.md)**   | 5-Layer Dependency Architecture (Clean Architecture-Inspired) | **Accepted** | Enforce 5 concentric layers with inward dependency inversion and composition roots in `apps/`.                                  |
| **[ADR-003](adr/ADR-003_decoupled_lifecycles.md)** | Decoupled Domain Lifecycles vs Monolithic Aggregate           | **Accepted** | Partition domain state into five independent lifecycles (`Mail`, `Mailbox`, `Metadata`, `Delivery`, `Search`).                  |
| **[ADR-004](adr/ADR-004_two_phase_ingress.md)**    | Two-Phase Ingress Execution Model                             | **Accepted** | Perform synchronous in-band SPF/DKIM/DMARC validation on socket, followed by atomic durability commit and async yield.          |
| **[ADR-005](adr/ADR-005_parse_dont_validate.md)**  | "Parse, Don't Validate" & Parser Bomb Guardrails              | **Accepted** | Construct strongly typed domain Value Objects at boundaries; enforce strict RFC 2119 resource ceilings.                         |
| **[ADR-006](adr/ADR-006_dag_scheduler.md)**        | DAG Scheduler vs. Sequential Pipeline                         | **Accepted** | Implement sequential pipeline executor for v0.1.0 MVP; design processor interfaces to support future concurrent DAG scheduling. |
| **[ADR-007](adr/ADR-007_tokio.md)**                | Tokio Asynchronous Runtime                                    | **Accepted** | Use multi-threaded Tokio runtime for asynchronous I/O and task scheduling.                                                      |
| **[ADR-008](adr/ADR-008_storage.md)**              | Maildir as Reference Storage Adapter                          | **Accepted** | Use POSIX Maildir++ as initial persistence backend; decouple Mail, Mailbox, Metadata, and Delivery repositories.                |
| **[ADR-009](adr/ADR-009_toml.md)**                 | TOML as Configuration Format                                  | **Accepted** | Use TOML for human-readable, schema-validated configuration.                                                                    |
| **[ADR-010](adr/ADR-010_serde.md)**                | serde for Serialization                                       | **Accepted** | Use serde framework for configuration and structured telemetry serialization.                                                   |
| **[ADR-011](adr/ADR-011_rustls.md)**               | rustls for Transport Layer Security                           | **Accepted** | Adopt pure-safe Rust `rustls` for TLS 1.3 / 1.2 across all protocol listeners and outbound clients.                             |
| **[ADR-012](adr/ADR-012_event_bus.md)**            | In-Process Domain Event Bus via tokio::sync::broadcast        | **Accepted** | Implement asynchronous publish-subscribe event bus for observation facts; keep primary mail flow driven by queue.               |
| **[ADR-013](adr/ADR-013_dns_resolver.md)**         | Hickory DNS as Asynchronous DNS & MX Resolver                 | **Accepted** | Adopt `hickory-dns` behind `DnsResolver` trait for non-blocking asynchronous MX, SPF, DKIM, and DMARC resolution.               |
| **[ADR-014](adr/ADR-014_error_handling.md)**       | Strongly Typed Error Architecture with thiserror and anyhow   | **Accepted** | Mandate `thiserror` for strongly typed library error enums with transient/permanent flags; restrict `anyhow` to `apps/*`.       |

---

## 25. Future Architecture

Capabilities reserved for future milestones include:

1. **Parallel Wave DAG Scheduler:** Replacing the sequential executor with parallel task dispatch across topological waves.
2. **Clustered PostgreSQL Backend:** Offloading metadata, flags, and delivery tracking to an external relational cluster.
3. **Object Storage Engine:** Storing immutable message bodies in S3-compatible object stores with local disk caching.
4. **Automated ACME TLS Provisioning:** Dynamic issuance and renewal of Let's Encrypt certificates via RFC 8555.
5. **Distributed Queue Architecture (Future):** Decoupling protocol listeners from queue workers using external durable message brokers.
