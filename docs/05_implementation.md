# Document 5 - Implementation, Engineering Standards & Roadmap

This document establishes the engineering standards, testing architecture, continuous verification gates, and roadmap milestones for MeghaDūta. It addresses the foundational question: **How do we build, test, verify, deploy, and phase MeghaDūta from MVP to production?**

<a id="chapter-1--engineering-standards--idiomatic-rust"></a>

## Chapter 1 - Engineering Standards & Idiomatic Rust

### Introduction

A reliable messaging server must operate continuously without memory leaks, deadlocks, or unexpected crashes. Developing software in Rust requires adhering to strict coding idioms, disciplined error modeling, and defensive resource management.

```
+-------------------------------------------------------------------------+
| RUST ENGINEERING INVARIANTS                                             |
|                                                                         |
|  1. Explicit Error Enums: thiserror for libraries; anyhow for binaries. |
|  2. Zero Unchecked Panics: Zero unwrap()/expect() in library crates.    |
|  3. Safe Rust Mandate: unsafe isolated with // SAFETY: justifications.  |
|  4. Zero Memory Leaks: Deterministic RAII and Drop zeroization.         |
|  5. Allocation Discipline: Borrowed slices & Bytes over cloned Strings. |
+-------------------------------------------------------------------------+
```

<a id="11-error-handling-architecture"></a>

### 1.1 Error Handling Architecture

MeghaDūta enforces a strict boundary between library crates and application binaries:

- **Library & Domain Crates (`kernel/`, `mail/`, `protocols/`, `infrastructure/`):**
  - MUST define strongly typed, domain-specific error enums using the `thiserror` crate.
  - MUST NOT use untyped strings or dynamic trait objects (`Box<dyn Error>`).
  - MUST explicitly implement `std::error::Error` for all error types.
  - Every error variant MUST document its causality and whether it represents a transient (retryable) or permanent failure.

```rust
#[derive(Debug, thiserror::Error)]
pub enum SmtpError {
    #[error("Client line exceeded maximum RFC 5321 length of 1000 octets")]
    LineTooLong,
    #[error("Protocol syntax violation: bare LF encountered without preceding CR")]
    BareLfNotAllowed,
    #[error("I/O error during socket stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("In-band policy rejection: {code} {enhanced_status} {message}")]
    PolicyRejected {
        code: u16,
        enhanced_status: &'static str,
        message: String,
    },
}
```

- **Application Binaries (`apps/`):**
  - MAY use `anyhow::Result` at top-level `main()` entry points to attach operational context to error chains (`.context("Failed to bind port 25")`).

### 1.2 The Safe Rust Invariant & `unsafe` Policy

1. **Default Rule:** 100% safe Rust across all domain, protocol, and storage code.
2. **`unsafe` Restrictions:** The use of `unsafe` is strictly prohibited except where interacting with operating system FFI (e.g., POSIX filesystem flags). Where `unsafe` is unavoidable:
   - It MUST be isolated in a dedicated internal module.
   - It MUST be preceded by an explicit `// SAFETY:` comment explaining why the invariants required by the unsafe block are upheld.
   - It MUST be covered by dedicated unit tests exercising boundary failure conditions.

### 1.3 Memory Allocation & Secret Zeroization

- **Streaming Payloads:** Message bodies and binary attachments MUST be passed using the `bytes::Bytes` reference-counted buffer type, preventing multi-megabyte heap allocations when traversing processors.
- **Secret Zeroization:** Passwords, TLS private keys, and DKIM signing keys MUST be wrapped in `secrecy::Secret<T>`. Sensitive memory buffers MUST be automatically wiped with zeros upon drop via `zeroize::Zeroize`.

### Summary

MeghaDūta enforces disciplined error handling via `thiserror`, eliminates panics in library crates, and safeguards cryptographic keys with memory zeroization.

---

## Chapter 2 - Testing Architecture & Verification Strategy

### Introduction

A mail server cannot be validated solely through unit tests. Correctness requires verifying byte-level protocol framing, multi-component transaction flows, storage crash consistency, and adherence to RFC specifications.

```
+-------------------------------------------------------------------------+
| THE MEGHADŪTA TESTING PYRAMID                                           |
|                                                                         |
|                / \                                                      |
|               /   \      Tier 4: RFC Compliance & Fuzzing Suites        |
|              /     \     (MIME parser fuzzing, external MTA testbeds)   |
|             /-------\                                                   |
|            /         \   Tier 3: End-to-End Integration Tests           |
|           /           \  (Multi-component in-memory SMTP -> Maildir)    |
|          /-------------\                                                |
|         /               \  Tier 2: Repository Contract Test Suites      |
|        /                 \ (Verifies all repository adapters match)     |
|       /-------------------\                                             |
|      /                     \ Tier 1: Deterministic Unit Tests          |
|     /                       \(Domain value objects, parsers, codecs)    |
|    +-------------------------+                                          |
+-------------------------------------------------------------------------+
```

### 2.1 Testing Tiers

#### Tier 1: Deterministic Unit Tests

- Fast, in-memory tests verifying isolated value objects (`EmailAddress`, `Envelope`), MIME decoding, and state transitions.
- _Determinism Rule:_ Tests must not access the real network, external DNS, or the system clock. Non-determinism is injected via mock traits.

#### Tier 2: Repository Contract Tests

- Generic test suites located in `tests/contract/` that run against every implementation of `MailRepository`, `MailboxRepository`, `MetadataRepository`, and `DeliveryRepository`.
- _Guarantee:_ Asserts that all storage backends produce identical behavior for message persistence, flag updates, and UID allocation.

#### Tier 3: End-to-End Integration Tests

- Spawns in-process SMTP listeners using `tokio::net::TcpListener`, connects mock clients, transmits complete RFC 5321 sessions, and verifies that messages are written correctly to Maildir storage.

#### Tier 4: RFC Compliance & Fuzzing

- **MIME Fuzzing:** Continuous fuzz testing of `meghaduta-mime` using `cargo-fuzz` (libFuzzer) to guarantee that malformed or malicious MIME inputs cannot trigger panics or OOM crashes.
- **Protocol Compliance:** Automated verification against standard RFC test cases (e.g., dot-stuffing boundary cases, 1000-octet line limits).

### Summary

The testing pyramid combines fast deterministic unit tests, generic storage contract suites, end-to-end integration reactors, and continuous parser fuzzing to guarantee RFC compliance and zero regressions.

---

## Chapter 3 - Continuous Integration & Quality Gates

### Introduction

To maintain engineering quality across contributions, MeghaDūta enforces automated quality gates on every pull request. No code merges into `main` without passing all CI checks.

```
+-------------------------------------------------------------------------+
| AUTOMATED CI VERIFICATION PIPELINE                                      |
|                                                                         |
|  [PR Submit]                                                            |
|      │                                                                  |
|      ├── Gate 1: Code Formatting (`cargo fmt --check`)                  |
|      ├── Gate 2: Static Analysis (`cargo clippy -D warnings`)           |
|      ├── Gate 3: Test Suite (`cargo test --workspace`)                  |
|      ├── Gate 4: Documentation Completeness (`cargo doc --no-deps`)     |
|      └── Gate 5: Security & Licensing Audit (`cargo audit && deny`)     |
|      │                                                                  |
|      ▼                                                                  |
|  [Merge Approved]                                                       |
+-------------------------------------------------------------------------+
```

### 3.1 The Five Quality Gates

1. **Formatting Gate:** `cargo fmt --workspace --check` enforces standard Rust style.
2. **Clippy Gate:** `cargo clippy --workspace --all-targets -- -D warnings` treats all linter warnings as fatal compilation errors.
3. **Test Suite Gate:** `cargo test --workspace` executes all unit, contract, and integration suites with zero allowable failures.
4. **Documentation Gate:** `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` guarantees that all public structs, traits, functions, and error variants are fully documented.
5. **Security & License Audit Gate:** `cargo audit` and `cargo deny check` scan the `Cargo.lock` dependency graph against the RustSec Advisory Database and verify license/ban compliance.

### Summary

The CI pipeline guarantees that every commit adheres to rustfmt style, produces zero Clippy warnings, passes all automated test suites, and contains zero vulnerable dependencies.

---

<a id="chapter-4--v010-mvp-scope-implementation-order--exit-criteria"></a>

## Chapter 4 - v0.1.0 MVP Scope, Implementation Order & Exit Criteria

### Introduction

The v0.1.0 release establishes an **educational, standards-oriented, functional mail server**. It delivers a working email server capable of:

- accepting mail via SMTP,
- parsing message envelopes and MIME content,
- persisting mail durably using Maildir,
- retrieving mail via IMAP4rev2 and POP3,
- maintaining mailbox state and flags,
- surviving process restart without message loss,
- sending outbound mail,
- handling basic delivery failures,
- exposing useful structured logs,
- passing automated integration tests.

```
+-------------------------------------------------------------------------+
| v0.1.0 MVP CORE CAPABILITY MATRIX                                       |
|                                                                         |
|  Ingress Protocol  ──> RFC 5321 SMTP on 25 (relay), 587/465 (submission)  |
|  Transport Sec.   ──> STARTTLS & Implicit TLS via rustls (TLS 1.3 / 1.2)   |
|  Email Domain Auth/Policy──> In-band SPF (RFC 7208), DKIM (6376), DMARC (7489) |
|  User Authentication─> SASL PLAIN / LOGIN over TLS (RFC 4954, RFC 4616) |
|  MIME Parser      ──> RFC 2045-2049 streaming parser with Base64/QP     |
|  Message Storage  ──> POSIX Maildir++ conventions with atomic rename delivery|
|  Retrieval Access ──> RFC 9051 IMAP4rev2 server with RFC 2177 IDLE push     |
|  Execution Model  ──> Sequential DAG-compatible pipeline executor       |
+-------------------------------------------------------------------------+
```

### 4.1 Canonical MVP Implementation Order

To avoid circular engineering blockers, implementation MUST follow this strict 10-step sequence:

```
1. Cargo Workspace Manifest & Platform Crates Layout
      ↓
2. Platform Kernel (lifecycle, config, events, telemetry, networking, security)
      ↓
3. Domain (meghaduta-domain: Mail, Mailbox, Metadata, Delivery, Port Traits: MailRepository, MailboxRepository, MetadataRepository, DeliveryRepository)
      ↓
4. MIME (meghaduta-mime: streaming RFC 2045-2049 parser)
      ↓
5. Maildir Storage (meghaduta-storage-maildir: MailRepository, MailboxRepository, MetadataRepository adapters)
      ↓
6. Minimal Queue & Delivery Spool (meghaduta-queue: ProcessingJob lifecycle & QueueStorage trait; meghaduta-storage-maildir: FilesystemQueueStorage & FilesystemDeliveryRepository adapters)
      ↓
7. SMTP (meghaduta-smtp: RFC 5321 server state machine & Two-Phase Ingress)
      ↓
8. IMAP (meghaduta-imap: RFC 9051 IMAP4rev2 server with RFC 2177 IDLE push capability)
      ↓
9. Outbound Delivery (meghaduta-delivery: DNS MX resolver & client transport)
      ↓
10. POP3 (meghaduta-pop3: RFC 1939 legacy retrieval daemon)
```

> **Scope Boundary:** Search (`meghaduta-search`), advanced security processors, clustered database adapters, and dynamic plugin infrastructure are explicitly NOT required for the v0.1.0 MVP.

### 4.2 Explicit MVP Exit Criteria

Before tagging `v0.1.0`, the implementation MUST satisfy all of the following verification criteria:

1. **SMTP Relay Ingress:** The system MUST accept and buffer email conforming to RFC 5321 from external MTAs (Postfix, Gmail, Exim) on port 25.
2. **Authenticated Submission:** The system MUST authenticate users via SASL PLAIN/LOGIN over TLS on port 587 and accept valid outbound messages for routing.
3. **Cryptographic Verification:** The ingress pipeline MUST evaluate SPF (RFC 7208), DKIM (RFC 6376), and DMARC (RFC 7489) on inbound mail, and MUST reject forged mail violating strict policy with `550 5.7.1` in-band during the SMTP transaction.
4. **Crash-Consistent Storage:** The storage engine MUST atomically write messages into `$MAILDIR/tmp/`, issue `fsync`, and atomically rename into `$MAILDIR/new/`. Unclean process termination (`kill -9`) at any point during delivery MUST NOT produce corrupted or partially visible messages.
5. **IMAP Client Interoperability:** The IMAP service MUST synchronize mailboxes, persist flag transitions (`\Seen`, `\Flagged`), and push real-time notifications via `IDLE` (RFC 2177) to standards-compliant clients (Thunderbird, Apple Mail, mobile MUAs).
6. **Zero Clippy Warnings & Workspace Hygiene:** The workspace MUST compile cleanly under `cargo clippy --all-targets -- -D warnings`, and all public items MUST provide comprehensive rustdoc documentation.

### Summary

The v0.1.0 release establishes an educational, standards-oriented, functional mail server supporting SMTP ingress, cryptographic validation, Maildir storage, and IMAP4rev2 access, validated against normative RFC 2119 exit criteria.

---

## Chapter 5 - Evolutionary Phasing & Roadmap

### Introduction

MeghaDūta follows a phased evolutionary roadmap. The architectural separation between the Platform Kernel, Domain Engine, and Infrastructure Adapters allows advanced capabilities (database storage, search clustering, and distributed queues) to be introduced incrementally without modifying existing protocol logic.

```
+-------------------------------------------------------------------------+
| EVOLUTIONARY ROADMAP MILESTONES                                         |
|                                                                         |
|  Phase 1: v0.1.0 MVP (Core Foundation) [MUST]                           |
|  - Working SMTP ingress, SPF/DKIM/DMARC, Maildir storage, IMAP4rev2.    |
|                                                                         |
|  Phase 2: v0.2.0 (Relational Metadata & Full-Text Search) [TARGET]      |
|  - Embedded SQLite metadata store, Tantivy full-text search, caching.   |
|                                                                         |
|  Phase 3: v0.3.0 (Clustered Scale & Parallel DAG Engine) [FUTURE]       |
|  - Clustered PostgreSQL backend, concurrent wave DAG Scheduler, S3.     |
|                                                                         |
|  Phase 4: v1.0.0 (Enterprise Federation & Hardening) [FUTURE]           |
|  - Automated ACME TLS, DANE (RFC 7672), MTA-STS, OpenPGP plugins.       |
+-------------------------------------------------------------------------+
```

### 5.1 Roadmap Phase Details

#### Phase 1: v0.1.0 (MVP Foundation) [MUST]

- Delivers the core email server running on single-node POSIX filesystems.
- Focus: Correctness, RFC compliance, educational clarity, and clean architectural boundaries.
- Status: **MUST** be fully implemented for initial release.

#### Phase 2: v0.2.0 (Relational Metadata & Full-Text Search) [TARGET]

- Implements `meghaduta-storage-sqlite` (`SqliteMailboxRepository`, `SqliteMetadataRepository`) targeting low-latency (< 5ms) IMAP metadata and UID queries.
- Activates `meghaduta-search` with in-process Tantivy inverted indexing.
- Introduces connection pooling and attachment deduplication.
- Status: **TARGET** design milestone; not an MVP correctness requirement.

#### Phase 3: v0.3.0 (Horizontal Scale & Concurrency) [FUTURE]

- Replaces the sequential pipeline executor with the concurrent wave-based DAG Scheduler.
- Implements `meghaduta-storage-postgres` for multi-node database clusters.
- Separates worker nodes from protocol ingress listeners via distributed queues.
- Status: **FUTURE** architectural evolution; not active in v0.1.0.

#### Phase 4: v1.0.0 (Enterprise Federation & Production Hardening) [FUTURE]

- Automated Let's Encrypt TLS certificate provisioning via ACME (RFC 8555).
- DNS-based transport security: DANE (RFC 7672) and MTA-STS (RFC 8461).
- Plugin framework supporting dynamic antivirus scanners and server-side OpenPGP decryption.
- Status: **FUTURE** enterprise milestone.

### Summary

MeghaDūta evolves gracefully from a single-node educational server (v0.1.0) to an enterprise-grade clustered communication platform (v1.0.0), preserving domain boundaries and architectural invariants across all milestones.
