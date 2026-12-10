# MeghaDūta

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Rust: 1.80+](https://img.shields.io/badge/Rust-1.80%2B-orange.svg)](https://www.rust-lang.org)
[![Architecture: 5-Layer Dependency](https://img.shields.io/badge/Architecture-5--Layer%20Dependency-emerald.svg)](docs/03_architecture.md)
[![Standards: RFC-Informed](https://img.shields.io/badge/Standards-RFC--Informed-purple.svg)](docs/01_understanding_email.md)
[![Version: 0.1.0-alpha](https://img.shields.io/badge/Version-0.1.0--alpha-informational.svg)](CHANGELOG.md)

An educational, standards-oriented, functional Internet email server built from first principles in Rust.

---

## Dual Mandate & Educational Philosophy

MeghaDūta is engineered to fulfill two clear missions:

1. **An Educational, Standards-Oriented, Functional Mail Server:** A modular, standards-oriented email engine designed against applicable RFC specifications, built from first principles in Rust, enforcing memory safety, crash consistency, clear lifecycle separation, and defense-in-depth security.
2. **An Authoritative Systems Learning Resource:** A pedagogical resource detailing how modern mail systems are designed and implemented. The documentation provides a deep technical examination of **IETF RFC standards**, **Tokio async runtime patterns**, **filesystem durability invariants**, and **distributed mail transport concepts**.

> Every major architectural decision in this repository is accompanied by its underlying motivation, concrete failure modes, and evaluated alternatives.

---

## Architectural Topology

MeghaDūta enforces a **5-layer dependency architecture inspired by Clean Architecture**. Applications and adapters depend on lower-level contracts and services according to the dependency graph. Domain contracts remain independent of protocol and infrastructure implementations, while infrastructure adapters implement domain-defined ports. Infrastructure adapters depend **inward** on domain contracts, satisfying the Dependency Inversion Principle.

```text
                   External Network (Internet, Clients, MTAs, DNS)
                                          │
    ┌─────────────────────────────────────┼─────────────────────────────────────┐
    │ Port 25 (Relay)         Port 587/465 (Submission)         Port 993 (IMAP) │
    ▼                                     ▼                                     ▼
  ┌───────────────────────────────────────────────────────────────────────────────┐
  │ Layer 1 & 2: Applications & Protocol Servers (apps/*, protocols/*)            │
  │   • smtpd (RFC 5321, STARTTLS, SMTP AUTH)                                     │
  │   • imapd (RFC 9051 IMAP4rev2, RFC 2177 IDLE)                                 │
  │   • pop3d (RFC 1939)                                                          │
  └───────────────────────────────────────┬───────────────────────────────────────┘
                                          │ Mail Entity / Protocol Commands
                                          ▼
  ┌───────────────────────────────────────────────────────────────────────────────┐
  │ Layer 3: Mail Platform (mail/*)                                               │
  │   • meghaduta-domain       Domain entities (Mail, Mailbox, Metadata, Delivery)│
  │   • meghaduta-mime         Hierarchical RFC 2045-2049 tree parser             │
  │   • meghaduta-mailbox      Folder hierarchies, quotas, IMAP namespaces        │
  │   • meghaduta-queue        Durable work scheduling & job lifecycle            │
  │   • meghaduta-delivery     Outbound MX resolver & SMTP client transport       │
  │   • meghaduta-storage      Storage coordinator & storage-facing abstractions  │
  │   • meghaduta-search       Derived full-text index projection (post-v0.1.0)   │
  └───────────────────────────────────────┬───────────────────────────────────────┘
                                          │ Runtime Services & Repository Contracts
                                          ▼
  ┌───────────────────────────────────────────────────────────────────────────────┐
  │ Layer 4: Platform Kernel (kernel/*) [Domain-Agnostic]                         │
  │   • lifecycle (FSM)        • config (layered TOML)   • events (in-process bus)│
  │   • scheduler (executor)   • networking (TLS/TCP)    • security (crypto)      │
  │   • telemetry (tracing)    • plugins (discovery)                              │
  └───────────────────────────────────────┬───────────────────────────────────────┘
                                          ▲
                                          │ Implements Traits / Contracts (Inward)
  ┌───────────────────────────────────────┴───────────────────────────────────────┐
  │ Layer 5: Infrastructure Adapters (infrastructure/*)                           │
  │   • storage-maildir (POSIX)• storage-sqlite (ACID)   • storage-postgres (SQL) │
  │   • dns-hickory (async DNS resolver)                                          │
  └───────────────────────────────────────────────────────────────────────────────┘
```

---

## Canonical Documentation Suite

Documentation is organized into a **5-document single-question hierarchy**, supported by Architectural Decision Records:

| Document                                                         | Primary Architectural Question Answered                         | Target Audience                                                        |
| :--------------------------------------------------------------- | :-------------------------------------------------------------- | :--------------------------------------------------------------------- |
| **[`01 - Understanding Email`](docs/01_understanding_email.md)** | _How does Internet email work across networks today?_           | Systems engineers learning RFC-compliant email mechanics.              |
| **[`02 - History of Email Protocols`](docs/02_history.md)**      | _Why did email systems evolve into their current form?_         | Engineers seeking first-principles rationale for protocol constraints. |
| **[`03 - System Architecture`](docs/03_architecture.md)**        | _How is MeghaDūta architected as a modular Rust mail system?_   | Software architects and contributors understanding platform design.    |
| **[`04 - Crate Architecture & Contracts`](docs/04_crates.md)**   | _What does each Rust crate do, and what are its boundaries?_    | Developers implementing, modifying, or reviewing specific Rust crates. |
| **[`05 - Implementation & Roadmap`](docs/05_implementation.md)** | _How do we actually build, test, and verify the v0.1.0 system?_ | Contributors writing Rust code, running tests, and preparing PRs.      |

### Governance & Standards References

- **[`docs/INDEX.md`](docs/INDEX.md):** Master reading paths, document responsibilities, and protocol-to-document cross-reference table.
- **[`GLOSSARY.md`](GLOSSARY.md):** Canonical Ubiquitous Language (60+ normative terms in alphabetical order) and RFC index.
- **[`CONTRIBUTING.md`](CONTRIBUTING.md):** Contributor pre-code checklist, code style, testing requirements, and PR workflow.
- **[`SECURITY.md`](SECURITY.md):** Security policies, platform security vs email authentication, and parser guardrails.
- **[`CHANGELOG.md`](CHANGELOG.md):** SemVer release history adhering to Keep a Changelog.
- **[`docs/adr/`](docs/adr/):** Architectural Decision Records (ADR-001 through ADR-014).

---

## Recommended Reading Order

For all contributors and students, follow the canonical sequence:

```text
1. 01 Understanding Email
          ↓
2. 02 History of Email Protocols
          ↓
3. 03 System Architecture (25 Canonical Sections)
          ↓
4. 04 Crate Architecture & Contracts
          ↓
5. 05 Implementation Guide & Roadmap
          ↓
6. Architectural Decision Records (docs/adr/)
```

---

## Canonical Domain & Lifecycle Model

MeghaDūta separates mail concerns into distinct lifecycles:

- **`Mail`:** Immutable message content and transport envelope (`MailId`, `Envelope`, `Message`). Once accepted, `Mail` is immutable.
- **`Mailbox`:** User-visible organization and mutable mailbox state. Does not own message content; stores `MessageReference` pointing to `MailId` with folder-scoped flags and UIDs.
- **`Metadata`:** Derived analytical information produced during processing (spam scores, SPF/DKIM/DMARC verdicts). Has an independent lifecycle and is persisted via `MetadataRepository`.
- **`Delivery`:** Outbound transmission lifecycle (`DeliveryId`, `MailId`, recipient, status, attempts, retry schedule, last response).
- **`Search`:** Non-authoritative, rebuildable derived projection (`Canonical Data` $\to$ `Index Builder` $\to$ `Search Index`). Not required for v0.1.0 MVP.

### v0.1.0 Storage Persistence Mapping

All four repository port traits are canonical persistence abstractions defined in `meghaduta-domain`:

```text
meghaduta-domain
├── MailRepository
├── MailboxRepository
├── MetadataRepository
└── DeliveryRepository
```

Business logic resides in the corresponding platform crates (`meghaduta-mailbox`, `meghaduta-delivery`, `meghaduta-queue`), while concrete persistence implementations belong to storage adapters. To avoid external database dependencies during early development, the v0.1.0 MVP maps all persistence ports to the local filesystem:

- `MailRepository` & `MailboxRepository` & `MetadataRepository`: Implemented by `meghaduta-storage-maildir` (POSIX atomic delivery sequence, Maildir++ folder naming conventions, filename flag suffixes, MeghaDūta project-specific `.uidlist` index bookkeeping, and metadata sidecars under `$MAILDIR/`).
- `DeliveryRepository`: Defined in `meghaduta-domain` (consumed by `meghaduta-delivery` business logic) and implemented for v0.1.0 by `meghaduta-storage-maildir` (`FilesystemDeliveryRepository` persisting outbound delivery state under `$SPOOL_DIR/delivery/`).
- `QueueStorage`: Defined in `meghaduta-queue` and implemented in v0.1.0 by `meghaduta-storage-maildir` (`FilesystemQueueStorage`, persisting `ProcessingJob` work items under `$SPOOL_DIR/queue/`). Physical co-location under `$SPOOL_DIR/` does not couple work scheduling with the delivery lifecycle, and `meghaduta-queue` contains zero concrete disk I/O or delivery business logic.
- Relational metadata indexing (`meghaduta-storage-sqlite` with `SqliteMailboxRepository` and `SqliteMetadataRepository`) is scheduled for Phase 2 (v0.2.0).

---

## Workspace Layout (27 Crates)

> **Implementation Note:** The documentation defines a 27-crate target workspace. The actual Cargo workspace and crate dependency graph will be verified during implementation.

MeghaDūta is organized as a Cargo multi-crate workspace across five directories:

```text
meghaduta/
├── Cargo.toml                              (Workspace Root Manifest)
├── kernel/                                 (Layer 4: Platform Kernel Crates - 8 Crates)
│     ├── meghaduta-lifecycle/              Supervised lifecycle state machine
│     ├── meghaduta-config/                 Layered TOML loading & strict schema validation
│     ├── meghaduta-events/                 In-process asynchronous Domain Event bus
│     ├── meghaduta-scheduler/              Sequential executor (v0.1.0) & DAG engine
│     ├── meghaduta-networking/             TCP listener abstraction, connection limits & TLS
│     ├── meghaduta-security/               Platform security: crypto policy, secrets & zeroization
│     ├── meghaduta-telemetry/              Structured tracing & OpenTelemetry metric export
│     └── meghaduta-plugins/                Dynamic capability discovery & SPI registry
├── mail/                                   (Layer 3: Mail Platform Crates - 7 Crates)
│     ├── meghaduta-domain/                 Canonical entity models, Value Objects, Repository traits
│     ├── meghaduta-mime/                   Recursive RFC 2045-2049 streaming parser
│     ├── meghaduta-mailbox/                Folder tree management & storage quotas
│     ├── meghaduta-queue/                  Durable work scheduling & job lifecycle
│     ├── meghaduta-delivery/               Outbound MX resolver, MTA client & DSN generator
│     ├── meghaduta-storage/                Storage coordination / storage-facing abstractions
│     └── meghaduta-search/                 Full-text search index projection (post-v0.1.0)
├── protocols/                              (Layer 2: Protocol Ingress Crates - 3 Crates)
│     ├── meghaduta-smtp/                   Port 25 Relay / 587 & 465 Submission (RFC 5321/6409)
│     ├── meghaduta-imap/                   Port 993 (143 STARTTLS) IMAP4rev2 (RFC 9051) & IDLE (RFC 2177)
│     └── meghaduta-pop3/                   Port 995 (110 STLS) POP3 Access Daemon (RFC 1939)
├── infrastructure/                         (Layer 5: Inward-Depending Adapters - 4 Crates)
│     ├── meghaduta-storage-maildir/        POSIX atomic filesystem adapter & FilesystemDeliveryRepository
│     ├── meghaduta-storage-sqlite/         Embedded relational ACID metadata engine
│     ├── meghaduta-storage-postgres/       Clustered enterprise SQL persistence backend
│     └── meghaduta-dns-hickory/            Asynchronous DNS resolver (MX, SPF, DKIM)
└── apps/                                   (Layer 1: Binary Composition Roots - 5 Binaries)
      ├── smtpd/                            Standalone SMTP ingress daemon
      ├── imapd/                            Standalone IMAP4rev2 access daemon
      ├── pop3d/                            Standalone POP3 access daemon
      ├── worker/                           Background queue & processing composition root
      └── meghaduta-cli/                    Operator administrative command-line utility
```

---

## Implementation Status & Roadmap

**Current Status:** Pre-implementation design phase (`v0.1.0-alpha`). Documentation, architectural contracts, and test specifications are fully aligned.

### Canonical 10-Step MVP Implementation Order

The authoritative build order for the v0.1.0 MVP is:

```text
1. Workspace Setup
      ↓
2. Platform Kernel (lifecycle, config, events, telemetry, networking, security)
      ↓
3. Domain (meghaduta-domain: Mail, Mailbox, Metadata, Delivery models & traits)
      ↓
4. MIME Engine (meghaduta-mime: RFC 5322/2045 streaming parser)
      ↓
5. Maildir Storage (meghaduta-storage-maildir: POSIX atomic persistence)
      ↓
6. Minimal Queue & Scheduler (meghaduta-queue, meghaduta-scheduler: sequential pipeline)
      ↓
7. SMTP Ingress (meghaduta-smtp: RFC 5321 relay & submission)
      ↓
8. IMAP Server (meghaduta-imap: RFC 3501/9051 mailbox sync & IDLE)
      ↓
9. Delivery Subsystem (meghaduta-delivery: outbound MX transport & DSNs)
      ↓
10. POP3 Server (meghaduta-pop3: RFC 1939 download and delete)
```

Search, DAG scheduling, dynamic plugins, and distributed databases are post-v0.1.0 evolutionary milestones.

### Evolutionary Version Roadmap

The platform evolves across four major milestones:

- **Phase 1: v0.1.0 MVP (Core Functional System):** Single-node POSIX Maildir storage convention, SMTP relay/submission, in-band SPF/DKIM/DMARC policy verification, RFC 9051 IMAP4rev2 with RFC 2177 IDLE push extension, sequential processor pipeline.
- **Phase 2: v0.2.0 (Single-Server Performance & Search):** Embedded SQLite metadata store, in-process Tantivy full-text search projection, connection pooling.
- **Phase 3: v0.3.0 (Clustered Scale & Parallel DAG Engine):** Clustered PostgreSQL backend, concurrent wave-based DAG Scheduler, distributed queue workers.
- **Phase 4: v1.0.0 (Production Hardening):** Automated ACME TLS (RFC 8555), DANE (RFC 7672), MTA-STS (RFC 8461), and dynamic plugin support.

For comprehensive milestone exit criteria, see [`docs/05_implementation.md §4`](docs/05_implementation.md#chapter-4--v010-mvp-scope-implementation-order--exit-criteria).

---

## Development & Quality Gates

MeghaDūta enforces 5 automated CI quality gates on all pull requests:

```bash
# 1. Format verification
cargo fmt --workspace --check

# 2. Strict static analysis (zero warnings allowed)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Unit, contract, and integration tests
cargo test --workspace

# 4. Documentation correctness & completeness
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

# 5. Security & license dependency audit
cargo audit
cargo deny check
```

---

## Contributing

We welcome contributions that adhere to our dual mandate: code must be **standards-compliant and functional**, while remaining **pedagogically clear and maintainable**.

Please review [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`GLOSSARY.md`](GLOSSARY.md) before opening issues or submitting pull requests.

---

## License

MeghaDūta is open-source software licensed under the [Apache License, Version 2.0](LICENSE) (see [http://www.apache.org/licenses/LICENSE-2.0](http://www.apache.org/licenses/LICENSE-2.0)).
