# Glossary

This glossary defines the normative vocabulary of MeghaDūta. Every term listed here has a precise meaning that applies throughout the codebase and documentation. When a term has multiple common meanings in the broader industry, this glossary specifies which meaning applies here.

Terms marked **[RFC]** are defined by an IETF standard. The referenced RFC is authoritative; this glossary provides a summary.

---

## A

**Application Binaries**  
Executable crates residing in `apps/` that serve as the Composition Roots of MeghaDūta: `smtpd`, `imapd`, `pop3d`, `worker`, and `meghaduta-cli`. They contain zero business logic and are solely responsible for CLI parsing, configuration loading, adapter instantiation, dependency injection, and lifecycle supervision.

**ARC** (Authenticated Received Chain) **[RFC 8617]**  
A mechanism for preserving email authentication results across forwarding boundaries. A future capability; not in scope for v0.1.0.

**Attachment**  
A binary or structured content object associated with a message, encoded as a MIME part with a `Content-Disposition: attachment` header. An Attachment is a structured node within the Message MIME tree, not an anonymous raw byte sequence. See also: MIME Part.

**Audit Log**  
An append-only record of domain events and state transitions describing processing actions applied to mail entities, mailboxes, or delivery jobs. Audit records are immutable facts.

**Authentication (Platform vs. Email)**

- **Platform Security / User Authentication:** Mechanisms that identify and authorize human users or API clients to access services or submit messages. Examples: SMTP AUTH [RFC 4954], SASL mechanisms (PLAIN [RFC 4616], SCRAM), IMAP/POP3 authentication credentials, and TLS client certificates.
- **Email-Domain Authentication and Policy:** Domain-level identity and policy verification mechanisms published in DNS to prevent spoofing and verify message integrity in transit: SPF [RFC 7208], DKIM [RFC 6376], and DMARC [RFC 7489]. Email authentication MUST NOT be termed "user authentication."

---

## B

**Bounce**  
A delivery failure notification returned by a receiving SMTP server to the originating sender when a message cannot be delivered. MeghaDūta generates well-formed bounce messages (RFC 3464 DSNs) when outbound delivery permanently fails.

---

## C

**Causation ID**  
An identifier attached to every Domain Event that records which event or action directly caused this event to be emitted. Distinct from Correlation ID. Used to reconstruct causal chains during tracing and debugging.

**Composition Root**  
The single location in an application crate where concrete service implementations are constructed and dependencies are wired together. No library crate performs construction. Only application crates are Composition Roots.

**Clean Architecture (Dependency Architecture)**  
A 5-layer software dependency architecture inspired by Clean Architecture and the Dependency Inversion Principle, organizing the workspace into Applications (Layer 1), Protocols (Layer 2), Mail Platform (Layer 3), Platform Kernel (Layer 4), and Infrastructure Adapters (Layer 5). Outer layers depend inward on domain contracts; inner layers have zero knowledge of outer layers.

**Correlation ID**  
An identifier shared by all Domain Events and log entries belonging to the same end-to-end operation across subsystems.

---

## D

**DAG** (Directed Acyclic Graph)  
An execution graph structure where nodes represent processors and directed edges represent explicit data dependencies. Cycles are strictly prohibited and detected at build/validation time. In MeghaDūta, a DAG Scheduler is the planned post-v0.1.0 evolutionary model for concurrent processor execution; v0.1.0 uses a deterministic Sequential Executor.

**Delivery**  
The independent conceptual model and state machine representing outbound message transport. Contains `DeliveryId`, `MailId`, `Recipient`, `Destination`, `Status` (Queued, Attempting, Delivered, TransientFailure, PermanentFailure), `Attempts`, `RetrySchedule`, and `LastSmtpResponse`. Delivery state evolves independently while the referenced `Mail` remains strictly immutable. Persisted via `DeliveryRepository`.

**DKIM** (DomainKeys Identified Mail) **[RFC 6376]**  
An email domain authentication mechanism where the signing domain attaches an asymmetric cryptographic signature over designated headers and body hash. Recipient servers verify the signature against the sender domain's public key published in DNS.

**DMARC** (Domain-based Message Authentication, Reporting, and Conformance) **[RFC 7489]**  
An email domain policy framework requiring SPF or DKIM validation results to align with the visible RFC 5322 `From:` header domain. DMARC defines sender policies (`none`, `quarantine`, `reject`) and reporting mechanisms.

**Domain Event**  
An immutable record of a domain fact that has already occurred within the platform. Events represent completed occurrences, never commands or requests. Examples: `MailAccepted`, `MailStored`, `MailboxCreated`, `MessageMoved`, `DeliverySucceeded`, `DeliveryFailed`.

---

## E

**Envelope**  
The SMTP transport information: the reverse-path (`MAIL FROM`) and forward-paths (`RCPT TO`), along with negotiated ESMTP parameters (e.g., `BODY=8BITMIME`, `SIZE`). The Envelope is distinct from and independent of RFC 5322 Message content. **[RFC 5321 §2.3.1]**

**Event Bus**  
The in-process publish-subscribe mechanism through which Domain Events are broadcast to subscribers within a single process. Not an external message broker.

**Extension Point**  
A documented trait or interface where concrete implementations can be swapped or plugged in without modifying core contracts. Examples: `MailRepository`, `MailboxRepository`, `DnsResolver`, `TlsProvider`.

---

## H

**Header**  
A structured field in an RFC 5322 message, appearing before the message body, in the form `Name: Value`. Standard headers have defined semantics (e.g., `From:`, `To:`, `Subject:`, `Date:`, `Message-ID:`). Modeled as structured, typed domain objects rather than an untyped string map.

---

## I

**IMAP** (Internet Message Access Protocol) **[RFC 3501, RFC 9051]**  
A family of base protocol specifications for client mailbox synchronization where the server acts as the authoritative store. IMAP4rev2 is specified in RFC 9051; its predecessor IMAP4rev1 is specified in RFC 3501. Supports multi-folder navigation, flag synchronization, partial fetching, and concurrent client access.

**IMAP IDLE** **[RFC 2177]**  
An optional protocol extension/capability implemented alongside the base IMAP4rev1/IMAP4rev2 protocol, allowing clients to receive real-time server-push event notifications of mailbox changes without periodic polling.

**IMAP UID** (Unique IDentifier) **[RFC 3501 §2.3.1.1, RFC 9051 §2.3.1.1]**  
A 32-bit unsigned integer assigned sequentially to each message within a specific mailbox folder. Strictly monotonically increasing and immutable per folder across client sessions.

**Infrastructure Adapter**  
A Layer 5 crate implementing platform or domain contracts using concrete external technologies (e.g., `meghaduta-storage-maildir`, `meghaduta-storage-sqlite`, `meghaduta-dns-hickory`). Infrastructure adapters contain no domain business logic and depend inward toward domain traits.

---

## L

**Lifecycle**  
The standardized state sequence governing Managed Services across its 10-state lifecycle FSM: Discovered → Registered → Configured → Validated → Initialized → Running → Degraded → Stopping → Stopped, with terminal error state Failed.

---

## M

**Mail**  
The canonical domain entity representing immutable message content and transport envelope information. Formally structured as:

```text
Mail
├── MailId
├── Envelope
└── Message
```

Once accepted by the server, `Mail` content is strictly immutable. It does not contain mailbox folders, delivery retry counters, or mutable flags.

**Mail Platform**  
The collection of Layer 3 email-specific domain crates: `meghaduta-domain`, `meghaduta-mime`, `meghaduta-mailbox`, `meghaduta-queue`, `meghaduta-delivery`, `meghaduta-storage`, `meghaduta-search`. Depends strictly on the Platform Kernel (Layer 4).

**Mailbox**  
The domain entity representing a user's organized message repository, composed of hierarchical folders (e.g., `INBOX`, `Sent`, `Trash`, custom folders). Mailbox does not own or duplicate message content; it references messages via `MessageReference`.

**Maildir**  
A widely adopted filesystem-based mailbox storage convention (not an Internet protocol) that organizes messages into three subdirectories (`tmp/`, `new/`, and `cur/`) with unique filenames. When combined with explicit filesystem synchronization operations (`fsync`) and atomic POSIX renames, it provides crash-resilient message delivery without requiring global write locks for new messages.

**Maildir++ Conventions**  
De facto conventions extending Maildir to support hierarchical folder trees (subdirectories prefixed with a dot, such as `.Sent/` or `.Drafts/`, containing sibling `tmp/`, `new/`, and `cur/` folders) and mailbox size quotas via `maildirsize`.

**MeghaDūta Metadata**  
Project-specific filesystem sidecar storage (`$MAILDIR/metadata/<mail_id>.json`) and folder UID/UIDVALIDITY index bookkeeping (`.uidlist`), which are specific to MeghaDūta's storage adapters rather than universal Maildir or Maildir++ requirements.

**Managed Service**  
Any long-running component implementing the `ManagedService` lifecycle contract for deterministic startup, health checking, and graceful shutdown.

**Message**  
The RFC 5322 email representation, comprising structured headers and body content, parsed hierarchically into a MIME tree. A constituent component of `Mail`.

**MessageReference**  
A lightweight pointer within a `Mailbox` folder that binds a specific `MailId` to mutable mailbox state:

```text
MessageReference
├── MailId
├── Uid (IMAP folder-scoped)
├── Flags (\Seen, \Answered, \Flagged, etc.)
├── Labels / Keywords
├── Folder
└── ReceivedAt
```

Multiple mailboxes or folders may hold distinct `MessageReference` records pointing to the same immutable `MailId`.

**Metadata**  
Derived analytical state produced by pipeline processors during mail processing (e.g., spam scores, SPF/DKIM/DMARC verification results, detected language, virus scan results, processing execution duration). Metadata has its own lifecycle, distinct from immutable `Mail` content, mutable `Mailbox` state, and ephemeral `Delivery` state. Persisted via `MetadataRepository`.

**MIME** (Multipurpose Internet Mail Extensions) **[RFC 2045-2049]**  
Specifications extending RFC 5322 to support non-ASCII characters, multi-part structured bodies, and binary attachments.

**MIME Part**  
A node in the hierarchical MIME body tree containing Content-Type, Content-Transfer-Encoding, optional headers, and decoded payload or child parts.

**MX Record** (Mail Exchange) **[RFC 5321 §5]**  
A DNS resource record designating mail servers responsible for accepting inbound email for a domain, with preference weighting.

---

## P

**Pipeline**  
The logical sequence of processor stages applied to an accepted message. In v0.1.0, executed sequentially; generalized post-v0.1.0 to topological DAG waves.

**Platform Kernel**  
The collection of Layer 4 domain-agnostic runtime infrastructure crates: `meghaduta-lifecycle`, `meghaduta-config`, `meghaduta-events`, `meghaduta-scheduler`, `meghaduta-networking`, `meghaduta-security`, `meghaduta-telemetry`, `meghaduta-plugins`. Contains zero email-specific logic.

**Plugins**  
In v0.1.0, processors and platform extensions are statically compiled into the Rust binary. Dynamic shared-library (`.so` / `.dll`) runtime loading via `meghaduta-plugins` is a planned post-v0.1.0 evolutionary milestone.

**POP3** (Post Office Protocol version 3) **[RFC 1939]**  
A legacy message retrieval protocol that downloads and typically expunges messages from a single mailbox. Supported for standards completeness.

**ProcessingJob**  
A durable unit of scheduled work managed by the Queue Service (`meghaduta-queue`). Contains a `JobId`, `MailId`, target workflow identifier, attempt count, backoff deadline, and execution parameters.

**Processor**  
A focused, deterministic, independently testable component executing one stage of mail analysis or transformation. Receives inputs and a `ProcessingContext`, and produces a typed `ProcessorOutput` and control signal `ProcessorOutcome`. Processors do not invoke one another directly.

**Processor Outcome**  
The deterministic control signal returned by a processor (`Continue`, `Retry`, `Reject`, `Quarantine`, `Skip`, `Stop`).

**Processor Output**  
A strongly typed value produced by a processor representing derived results (e.g., `SpfEvaluated`, `DkimEvaluated`, `MimeParsed`), collected and recorded without mutably aliasing the mail entity.

**Processing Context**  
Transient execution state supplied to a processor (trace IDs, cancellation tokens, deadline timer, scoped logger, telemetry recorder). Discarded after execution.

**Protocol Ingress**  
The Layer 2 network protocol crates (`meghaduta-smtp`, `meghaduta-imap`, `meghaduta-pop3`) that parse wire protocols, manage sessions, enforce RFC framing, and translate commands into domain operations.

---

## Q

**Queue (Queue Service)**  
The durable work scheduling and job lifecycle subsystem (`meghaduta-queue`). Manages `ProcessingJob` state across process restarts, enforcing transactional enqueuing, priority scheduling, and exponential backoff retry policies. The Queue Service does not own canonical message content; it coordinates work referencing `MailId`.

---

## R

**Relay**  
Server-to-server SMTP transfer (typically on port 25). Uses DNS MX lookups, opportunistic or enforced TLS, and domain authentication (SPF/DKIM/DMARC). Does not utilize user password authentication.

**Repository**  
An architectural pattern abstracting persistent storage behind domain-oriented trait contracts. All four canonical repository port traits are defined in `meghaduta-domain` (Layer 3) and implemented by storage adapters:

- `MailRepository`: Persists and retrieves immutable `Mail` content (`MailId`, `Envelope`, raw RFC 5322 payload). Defined in `meghaduta-domain`; in v0.1.0, implemented by `meghaduta-storage-maildir`.
- `MailboxRepository`: Persists and mutates mailbox hierarchies, folder listings, and `MessageReference` records (flags, UIDs). Defined in `meghaduta-domain`; in v0.1.0, implemented by `meghaduta-storage-maildir` via Maildir++ folders and MeghaDūta project-specific `.uidlist` index bookkeeping; in v0.2.0, implemented by `meghaduta-storage-sqlite` (`SqliteMailboxRepository`).
- `MetadataRepository`: Persists and retrieves derived processing results (spam scores, authentication verdicts). Defined in `meghaduta-domain`; in v0.1.0, implemented by `meghaduta-storage-maildir` via filesystem metadata sidecars; in v0.2.0, implemented by `meghaduta-storage-sqlite` (`SqliteMetadataRepository`).
- `DeliveryRepository`: Persists and tracks outbound transmission records, recipient delivery attempts, and retry schedules. Defined in `meghaduta-domain` (consumed by `meghaduta-delivery` business logic) and implemented in v0.1.0 by `meghaduta-storage-maildir` (`FilesystemDeliveryRepository` under `$SPOOL_DIR/delivery/`). Distinct from `QueueStorage` (defined in `meghaduta-queue` and implemented in v0.1.0 by `meghaduta-storage-maildir` as `FilesystemQueueStorage` under `$SPOOL_DIR/queue/`), which persists `ProcessingJob` work scheduling units.

---

## S

**Scheduler (Executor)**  
The execution engine (`meghaduta-scheduler`) responsible for determining and executing processor work dispatched by the Queue. In v0.1.0, implemented as a Sequential Executor running a linear pipeline. Designed to evolve post-v0.1.0 into a concurrent DAG Scheduler.

**Search (Projection)**  
A non-authoritative, rebuildable derived projection indexing mail text and metadata (`meghaduta-search`). Canonical data is the sole source of truth; the search index can be completely purged and rebuilt from storage at any time. Search is not required for the v0.1.0 MVP.

**SMTP** (Simple Mail Transfer Protocol) **[RFC 5321]**  
The core transport protocol for transferring mail between hosts on the Internet.

**Submission** **[RFC 6409]**  
Client-to-server email submission (typically on port 587 or implicit TLS port 465), requiring mandatory client authentication (SMTP AUTH) and TLS encryption.

---

## T

**TLS** (Transport Layer Security)  
Cryptographic transport protocol providing hop-by-hop encryption and server authentication. In email, negotiated via STARTTLS or implicit TLS wrappers.

---

## U

**UIDVALIDITY** **[RFC 3501 §2.3.1.1]**  
A 32-bit unsigned integer associated with an IMAP folder verifying the persistent validity of its UID sequence across sessions.

---

## V

**Value Object**  
An immutable domain object identified solely by its properties, with no persistent identity lifecycle. Examples: `Envelope`, `Header`, `MimePart`.

---

## W

**Worker**  
A headless background daemon (`apps/worker`) serving strictly as an Application Composition Root. It contains zero business logic; it consumes work from `meghaduta-queue`, invokes the `meghaduta-scheduler` Sequential Executor to run pipeline processors, and drives outbound relay delivery via `meghaduta-delivery`.

---

## RFC Reference

| RFC             | Topic                                           | Implementing Subsystem / Crate                       |
| :-------------- | :---------------------------------------------- | :--------------------------------------------------- |
| RFC 5321        | Simple Mail Transfer Protocol                   | `meghaduta-smtp`                                     |
| RFC 5322        | Internet Message Format                         | `meghaduta-mime`                                     |
| RFC 2045-2049   | MIME Framework & Media Types                    | `meghaduta-mime`                                     |
| RFC 3501 / 9051 | IMAP4rev1 / IMAP4rev2                           | `meghaduta-imap`                                     |
| RFC 1939        | Post Office Protocol 3                          | `meghaduta-pop3`                                     |
| RFC 7208        | Sender Policy Framework (SPF)                   | `meghaduta-smtp` (inbound verification)              |
| RFC 6376        | DomainKeys Identified Mail (DKIM)               | `meghaduta-smtp` / `meghaduta-delivery`              |
| RFC 7489        | DMARC Policy Verification                       | `meghaduta-smtp` (inbound evaluation)                |
| RFC 8617        | Authenticated Received Chain (ARC)              | Post-v0.1.0 capability                               |
| RFC 4954        | SMTP Service Extension for Authentication       | `meghaduta-smtp` (Platform Security)                 |
| RFC 4616        | PLAIN SASL Mechanism                            | `meghaduta-smtp`, `meghaduta-imap`                   |
| RFC 3207        | SMTP Service Extension for Secure SMTP over TLS | `meghaduta-smtp`                                     |
| RFC 8314        | Cleartext Considered Obsolete                   | `meghaduta-smtp`, `meghaduta-imap`, `meghaduta-pop3` |
| RFC 6409        | Message Submission for Mail                     | `meghaduta-smtp` (Ports 587 / 465)                   |
| RFC 3463        | Enhanced Mail System Status Codes               | `meghaduta-smtp`, `meghaduta-delivery`               |
| RFC 3464        | Delivery Status Notifications (DSN)             | `meghaduta-delivery`                                 |
| RFC 2047        | MIME Encoded-Word Header Extensions             | `meghaduta-mime`                                     |
| RFC 2177        | IMAP4 IDLE Command                              | `meghaduta-imap`                                     |
| RFC 2449        | POP3 Extension Mechanism (`CAPA`, line limits)  | `meghaduta-pop3`                                     |
| RFC 4422        | SASL Framework                                  | `meghaduta-smtp`, `meghaduta-security`               |
| RFC 8301        | Cryptographic Algorithm Requirements for DKIM   | `meghaduta-domain`                                   |
