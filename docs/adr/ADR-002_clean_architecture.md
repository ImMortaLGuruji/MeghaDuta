# ADR-002 - 5-Layer Dependency Architecture Inspired by Clean Architecture

## Status

**Accepted**

---

## Context

Mail servers coordinate heterogeneous domains: low-level asynchronous network sockets, streaming protocol decoders (SMTP, IMAP, POP3), business logic and email domain authentication/policy (SPF, DKIM, DMARC), work queues, and storage backends (Maildir, SQLite, PostgreSQL).

Without strict boundaries, mail systems routinely suffer from architectural degradation:

- Direct coupling between network listeners and persistence layers (e.g., an SMTP command handler writing directly to disk or SQL), causing event loops to block during disk I/O.
- Leakage of protocol framing into domain logic, making it impossible to reuse mailbox or authentication logic across SMTP, IMAP, and administrative tools.
- Circular dependencies between domain models, queue engines, and storage formats.

A modular architecture is required that isolates concerns, maintains testability, and supports evolutionary storage backends without modifying protocol logic.

---

## Decision

**Organize the MeghaDūta workspace into a 5-layer dependency architecture inspired by Clean Architecture with Inward Dependency Inversion:**

1. **Layer 1: Applications (`apps/`):** Composition roots (`smtpd`, `imapd`, `pop3d`, `worker`, `meghaduta-cli`) that instantiate adapters, inject dependencies, and manage process lifecycles. Zero business logic.
2. **Layer 2: Protocols (`protocols/`):** Thin network adapters (`meghaduta-smtp`, `meghaduta-imap`, `meghaduta-pop3`) that decode wire formats and map commands to domain operations.
3. **Layer 3: Mail Platform (`mail/`):** Core domain entities (`Mail`, `Mailbox`, `Metadata`, `Delivery`), MIME parser, storage coordination abstractions (`meghaduta-storage`), and repository port traits. Zero knowledge of concrete storage drivers or network servers.
4. **Layer 4: Platform Kernel (`kernel/`):** Domain-agnostic runtime primitives (lifecycle, config, events, scheduler, networking, security, telemetry). Zero knowledge of email.
5. **Layer 5: Infrastructure Adapters (`infrastructure/`):** Concrete implementations of domain repository ports and kernel SPIs (`meghaduta-storage-maildir` including `FilesystemDeliveryRepository` and `FilesystemQueueStorage`, `meghaduta-storage-sqlite`, `meghaduta-dns-hickory`). Adapters depend **inward** on Layer 3 and Layer 4 traits.

---

## Rationale & Alternatives

| Architecture Pattern                                              | Evaluation                                                                                                                                                                                                                                                                        | Decision                 |
| :---------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------- |
| **5-Layer Dependency Architecture (Clean Architecture-Inspired)** | Enforces the Dependency Inversion Principle; domain logic is completely isolated from storage formats and socket runtimes; enables swappable storage adapters (Maildir in v0.1.0 $\to$ SQLite in v0.2.0 $\to$ PostgreSQL in v0.3.0) with zero changes to domain or protocol code. | **Accepted**             |
| **Monolithic Single-Crate**                                       | Simpler initial setup, but rapid accumulation of tight coupling, global mutable state, and untestable spaghetti code.                                                                                                                                                             | Rejected                 |
| **Traditional 3-Tier Layered**                                    | Database/Storage at the bottom with higher layers depending downward. Rejected because it couples domain logic directly to concrete database drivers and schemas.                                                                                                                 | Rejected                 |
| **Microservices / Process-Per-Component**                         | Overkill for a single-node educational server in v0.1.0; introduces inter-process communication serialization overhead, distributed failure modes, and operational complexity.                                                                                                    | Deferred to future scale |

---

## Consequences & References

### Positive

- **Swappable Infrastructure:** Changing from Maildir to SQLite or PostgreSQL requires creating a new adapter crate without touching `meghaduta-domain` or `meghaduta-smtp`.
- **Deterministic Testability:** Domain logic and protocol state machines can be tested in pure unit tests with mocked repository ports.
- **Strict Dependency Invariants:** Ten constitutional rules prevent cyclic imports, peer-coupling between protocols, and domain leakage.

### Constraints

- **Dependency Direction:** Layer 4 (Platform Kernel) MUST NOT depend on Layers 3, 2, 1, or 5. Layer 3 MUST NOT depend on Layers 2, 1, or 5.
- **Composition Root Rule:** Application binaries in `apps/` are the sole crates authorized to instantiate concrete adapters and wire them to domain traits.
- **No Peer Protocol Coupling:** `meghaduta-smtp`, `meghaduta-imap`, and `meghaduta-pop3` MUST NOT depend on one another.

### Cross-References

- [System Architecture §2.1 (5-Layer Dependency Architecture Inspired by Clean Architecture)](../03_architecture.md#21-clean-architecture--inward-dependency-inversion)
- [System Architecture §7 (High-Level Architecture)](../03_architecture.md#7-high-level-architecture)
- [System Architecture §12 (Cargo Workspace)](../03_architecture.md#12-cargo-workspace)
- [System Architecture §13 (Crate Architecture)](../03_architecture.md#13-crate-architecture)
- [Crate Architecture §1 (Workspace Organization & Crate Conventions)](../04_crates.md#chapter-1--workspace-organization--crate-conventions)
