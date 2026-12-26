# Document 5 - Implementation, Engineering Standards & Roadmap

This document establishes the engineering standards, testing architecture, continuous verification gates, and roadmap milestones for MeghaDūta. It addresses the foundational question: **How do we build, test, verify, deploy, and phase MeghaDūta from MVP to production?**

<a id="chapter-1--engineering-standards--idiomatic-rust"></a>

## Chapter 1 - Engineering Standards & Idiomatic Rust

### Introduction

A reliable messaging server must operate continuously without memory leaks, deadlocks, or unexpected crashes. Developing software in Rust requires adhering to strict coding idioms, disciplined error modeling, and defensive resource management.

```mermaid
flowchart LR
    subgraph Invariants["RUST ENGINEERING INVARIANTS"]
        direction TB
        E1["1. Explicit Error Enums: thiserror for libs; anyhow for bins"]
        E2["2. Zero Unchecked Panics: zero unwrap()/expect() in libs"]
        E3["3. Safe Rust Mandate: unsafe_code = forbid workspace-wide"]
        E4["4. Zero Memory Leaks: deterministic RAII & Drop zeroization"]
        E5["5. Allocation Discipline: borrowed slices & Bytes"]
    end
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

1. **Default Rule:** 100% safe Rust across the entire workspace, enforced globally via `unsafe_code = "forbid"` in the root `Cargo.toml`.
2. **`unsafe` Restrictions:** The use of `unsafe` is strictly prohibited except where interacting with operating system FFI (e.g., POSIX filesystem flags). Where `unsafe` is unavoidable:
   - It MUST be isolated in a dedicated internal module.
   - It MUST be preceded by an explicit `// SAFETY:` comment explaining why the invariants required by the unsafe block are upheld.
   - It MUST be covered by dedicated unit tests exercising boundary failure conditions.

### 1.3 Memory Allocation & Secret Zeroization

- **Streaming Payloads:** Message bodies and binary attachments MUST be passed using the `bytes::Bytes` reference-counted buffer type, preventing multi-megabyte heap allocations when traversing processors.
- **Secret Zeroization:** Passwords, TLS private keys, and DKIM signing keys MUST be wrapped in `secrecy::SecretString` / `secrecy::SecretBox<T>` (aliased as `meghaduta_security::Secret<T>`). Sensitive memory buffers MUST be automatically wiped with zeros upon drop via `zeroize::Zeroize`.

### Summary

MeghaDūta enforces disciplined error handling via `thiserror`, eliminates panics in library crates, and safeguards cryptographic keys with memory zeroization.

---

## Chapter 2 - Testing Architecture & Verification Strategy

### Introduction

A mail server cannot be validated solely through unit tests. Correctness requires verifying byte-level protocol framing, multi-component transaction flows, storage crash consistency, and adherence to RFC specifications.

```mermaid
flowchart TB
    T4["Tier 4: RFC Compliance & Fuzzing\n(MIME fuzzing, external MTA testbeds)"]
    T3["Tier 3: End-to-End Integration\n(SMTP -> Queue -> Maildir -> IMAP -> POP3)"]
    T2["Tier 2: Repository Contract Tests\n(All storage adapters match contracts)"]
    T1["Tier 1: Deterministic Unit Tests\n(Value objects, parsers, codecs)"]

    T4 --> T3 --> T2 --> T1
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

```mermaid
flowchart TD
    PR["PR Submit"]
    G1["Gate 1: cargo fmt --all -- --check"]
    G2["Gate 2: cargo clippy --workspace --all-targets -- -D warnings"]
    G3["Gate 3: cargo test --workspace"]
    G4["Gate 4: RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps"]
    G5["Gate 5: cargo audit & cargo deny check"]
    OK["Merge Approved"]

    PR --> G1 --> G2 --> G3 --> G4 --> G5 --> OK
```

### 3.1 The Five Quality Gates

1. **Formatting Gate:** `cargo fmt --all -- --check` enforces standard Rust style.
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

```mermaid
flowchart LR
    subgraph Matrix["v0.1.0 MVP CORE CAPABILITY MATRIX"]
        direction TB
        C1["Ingress: RFC 5321 SMTP on 25 (relay), 587/465 (submission)"]
        C2["Transport Sec: STARTTLS & Implicit TLS via rustls (TLS 1.3/1.2)"]
        C3["Domain Auth: SPF (7208), fail-closed DKIM (6376), DMARC (7489)"]
        C4["User Auth: SASL PLAIN / LOGIN over TLS (RFC 4954, 4616)"]
        C5["MIME Parser: RFC 2045-2049 bounded parser with Base64/QP"]
        C6["Storage: POSIX Maildir++ conventions with atomic rename"]
        C7["Access: RFC 9051 IMAP4rev2 + RFC 2177 IDLE, RFC 1939 POP3"]
        C8["Execution: Sequential DAG-compatible pipeline executor"]
    end
```

### 4.1 Canonical MVP Implementation Order

To avoid circular engineering blockers, implementation MUST follow this strict 10-step sequence:

```mermaid
flowchart TD
    S1["1. Cargo Workspace Manifest & Platform Crates Layout"]
    S2["2. Platform Kernel (lifecycle, config, events, telemetry, networking, security)"]
    S3["3. Domain (meghaduta-domain: models & repository port traits)"]
    S4["4. MIME (meghaduta-mime: bounded RFC 2045-2049 parser)"]
    S5["5. Maildir Storage (MailRepository, MailboxRepository, MetadataRepository)"]
    S6["6. Queue & Delivery Spool (QueueStorage & FilesystemDeliveryRepository)"]
    S7["7. SMTP (meghaduta-smtp: RFC 5321 & Two-Phase Ingress)"]
    S8["8. IMAP (meghaduta-imap: RFC 9051 & RFC 2177 IDLE)"]
    S9["9. Outbound Delivery (meghaduta-delivery: MX relay & DSNs)"]
    S10["10. POP3 (meghaduta-pop3: RFC 1939 legacy retrieval)"]

    S1 --> S2 --> S3 --> S4 --> S5 --> S6 --> S7 --> S8 --> S9 --> S10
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

```mermaid
flowchart LR
    P1["Phase 1: v0.1.0 MVP [MUST]\nSMTP, SPF/DKIM/DMARC,\nMaildir, IMAP4rev2"]
    P2["Phase 2: v0.2.0 [TARGET]\nSQLite WAL metadata,\nTantivy search, caching"]
    P3["Phase 3: v0.3.0 [FUTURE]\nClustered PostgreSQL,\nparallel DAG Scheduler, S3"]
    P4["Phase 4: v1.0.0 [FUTURE]\nACME TLS, DANE (7672),\nMTA-STS, OpenPGP plugins"]

    P1 --> P2 --> P3 --> P4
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

---

## Chapter 6 - v0.1.0 Implementation Architecture, Shortcomings & Resolution Plan

### 6.1 How v0.1.0 Was Achieved

Every crate in the 27-crate workspace was implemented following the Canonical 10-Step MVP Implementation Order:

| Layer                           | Crates                                                                                         | How It Was Achieved                                                                                                                                                                                                                                                                              | Why This Approach                                                                                                                                       |
| :------------------------------ | :--------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Layer 4 (`kernel/`)**         | `lifecycle`, `config`, `events`, `scheduler`, `networking`, `security`, `telemetry`, `plugins` | 10-state FSM with topological wave shutdown; `deny_unknown_fields` TOML v1 loader; `tokio::sync::broadcast` causal event bus; `rustls` TLS 1.2+ & RAII `ConnectionLimiter`; Argon2id `FileAuthVerifier` & `secrecy::SecretString`.                                                               | Isolates runtime mechanics from email logic so domain and protocol crates remain deterministic and testable without network or disk side effects.       |
| **Layer 3 (`mail/`)**           | `domain`, `mime`, `mailbox`, `queue`, `delivery`, `storage`, `search`                          | "Parse, Don't Validate" value objects (`EmailAddress`, `Hostname`, `FolderId`); 5 decoupled lifecycles; bounded RFC 2045-2049 parser (1,000-octet line, 64 KB header, 10 depth, 1,000 parts); SSRF & self-MX guardrails; RFC 3464 DSNs; in-band `SpfProcessor`/`DkimProcessor`/`DmarcProcessor`. | Eliminates parser differentials and DoS bombs at ingress, preserves DKIM payload immutability, and isolates outbound delivery from local mailbox state. |
| **Layer 2 (`protocols/`)**      | `smtp`, `imap`, `pop3`                                                                         | `SmtpCodec` (dot-unstuffing, bare-LF/CR/NUL rejection), `STARTTLS`, SASL `PLAIN`/`LOGIN`, Two-Phase Ingress; `ImapSession` + RFC 2177 `IDLE` push; `Pop3Session` + `Pop3LockManager` exclusive locking.                                                                                          | Thin, isolated protocol adapters that translate RFC wire commands into domain port calls without sharing mutable state across protocols.                |
| **Layer 5 (`infrastructure/`)** | `storage-maildir`, `dns-hickory`, `storage-sqlite` (stub), `storage-postgres` (stub)           | POSIX atomic `tmp/` -> `sync_all()` -> `rename()` -> `new/`; Maildir++ `.uidlist` & `:2,DFRST` flags; `$SPOOL_DIR/queue/` & `$SPOOL_DIR/delivery/` JSON stores; `HickoryDnsResolver` with 5s timeout.                                                                                            | Zero external database dependencies for v0.1.0, transparent on-disk inspection, and crash-consistent writes.                                            |
| **Layer 1 (`apps/`)**           | `smtpd`, `imapd`, `pop3d`, `worker`, `meghaduta-cli`                                           | Composition roots wiring `ServerConfig`, `TlsConfig`, `FileAuthVerifier`, Maildir/DNS adapters, `worker` MIME + local `INBOX` delivery + outbound relay, and `meghaduta-cli` (`config-check`, `hash-password`, `user-add`, `mailbox-list`).                                                      | Keeps `anyhow` and concrete adapter selection exclusively at binary boundaries.                                                                         |

### 6.2 Known v0.1.0 Shortcomings & Resolution Roadmap

| Shortcoming in v0.1.0                                                                                                                     | Why Accepted for v0.1.0                                                                                                              | How & When It Will Be Resolved                                                                                                                                |
| :---------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **O(N) directory scans in Maildir & JSON spool** (`list_references`, `claim_next`, `list_due`)                                            | Avoids external DB setup so v0.1.0 is self-contained on POSIX filesystems.                                                           | **v0.2.0:** Replace metadata/UID/queue scans with indexed ACID queries in `meghaduta-storage-sqlite` (WAL mode).                                              |
| **In-process `Mutex` / `Pop3LockManager`** instead of OS `flock`                                                                          | Workspace enforces `unsafe_code = "forbid"`, and v0.1.0 targets single-process or non-contending access.                             | **v0.2.0:** Multi-process coordination via SQLite transactions and/or an isolated OS advisory `flock` module.                                                 |
| **In-process `EventBus` (`tokio::sync::broadcast`)** does not cross OS process boundaries                                                 | Zero-dependency in-process `IDLE` push works cleanly in single-process / E2E tests.                                                  | **v0.2.0:** Cross-process `IDLE` wakeup via filesystem `notify` / polling on `$MAILDIR/new/` or local IPC.                                                    |
| **Sequential `worker` pipeline** instead of parallel DAG waves                                                                            | Eliminates concurrent reduction complexity while keeping the `MailProcessor` dependency interface forward-compatible.                | **v0.3.0:** Enable concurrent wave-based execution in `meghaduta-scheduler::DagScheduler`.                                                                    |
| **Partial DKIM/SPF evaluation** (`DkimProcessor` checks key presence/size & `l=` tag; `SpfProcessor` checks `ip4:`/`all` & 10-lookup cap) | Establishes the in-band `MailProcessor` pipeline and `550 5.7.1` DMARC rejection path without heavy crypto/recursive DNS complexity. | **v0.1.x / v0.2.0:** Add full RSA-SHA256 / Ed25519 DKIM body/header canonicalization verification and recursive SPF `include:`/`a`/`mx` expansion.            |
| **Plain TCP outbound relay** in `OutboundRelayEngine`                                                                                     | Prioritizes RFC 5321 dot-stuffed relay, SSRF blocking, backoff, and DSN generation first.                                            | **v0.1.x:** Add opportunistic outbound `STARTTLS`; **v1.0.0:** Add DANE (RFC 7672) and MTA-STS (RFC 8461).                                                    |
| **Core IMAP/POP3 command subset** (`BODYSTRUCTURE`, partial byte-range `FETCH`, and `SEARCH` date/header predicates omitted)              | Covers core MUA sync (`SELECT`, `FETCH`, `STORE`, `EXPUNGE`, `IDLE`) cleanly within MVP scope.                                       | **v0.2.0:** Expand `meghaduta-imap` `FETCH`/`SEARCH` grammar and wire `meghaduta-search` (Tantivy).                                                           |
| **Windows Smart App Control (`os error 4551`)** blocks local `target/debug/build/*.exe` on host `C:\`                                     | Host OS security policy blocks unsigned build-script binaries outside a Dev Drive.                                                   | **Resolved operationally:** Run `cargo test` and `cargo doc` inside the `rust:1-slim` Docker container (or on a Windows Dev Drive / GitHub Actions Linux CI). |
