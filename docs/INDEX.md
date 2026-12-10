# Documentation Index - MeghaDūta

This index maps every document in the repository to its purpose, audience, dependencies, and position in the canonical curriculum. If you are exploring the system, start here.

---

## The Canonical 5-Document Suite

| Document                                                  | Purpose                                                                                                                                          | Target Audience                                                             | Recommended Order | Dependencies     |
| :-------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------- | :---------------- | :--------------- |
| **[01 - Understanding Email](01_understanding_email.md)** | Explains how Internet email works (MUA, MSA, MTA, MDA, MAA, SMTP, IMAP, POP3, MIME, DNS, SPF/DKIM/DMARC, TLS). Educational and protocol-focused. | Systems engineers learning RFC-compliant email mechanics.                   | **1st**           | None             |
| **[02 - History of Email Protocols](02_history.md)**      | Explains why email protocols, headers, encodings, and authentication mechanisms evolved into their current form.                                 | Engineers seeking first-principles rationale for historical constraints.    | **2nd**           | Document 01      |
| **[03 - System Architecture](03_architecture.md)**        | Definitive 25-section system architecture specification detailing MeghaDūta's design, domain model, lifecycle separation, and platform topology. | Software architects and core contributors understanding platform design.    | **3rd**           | Documents 01, 02 |
| **[04 - Crate Architecture & Contracts](04_crates.md)**   | Definitive per-crate specifications: purpose, responsibilities, non-responsibilities, public interfaces, dependencies, invariants, and tests.    | Developers implementing, modifying, or reviewing specific Rust crates.      | **4th**           | Document 03      |
| **[05 - Implementation & Roadmap](05_implementation.md)** | Practical implementation guide: canonical 10-step MVP build sequence, testing pyramid, quality gates, and honest v0.1.0 exit criteria.           | Contributors writing Rust code, running tests, and preparing pull requests. | **5th**           | Documents 03, 04 |

---

## Canonical Reading Order

For all contributors, students, and reviewers, follow this strict sequential path:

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

## Governance & Root Documents

| Document                                                 | Purpose                                                                                                                            | Target Audience                     |
| :------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------- |
| **[README.md](../README.md)**                            | Project overview, educational mission, 5-layer topology, workspace layout, and MVP roadmap.                                        | All visitors and contributors.      |
| **[GLOSSARY.md](../GLOSSARY.md)**                        | Canonical Ubiquitous Language (normative definitions for Mail, Mailbox, Metadata, Delivery, Queue, Scheduler, etc.) and RFC index. | All contributors and reviewers.     |
| **[CONTRIBUTING.md](../CONTRIBUTING.md)**                | Pull request workflow, commit conventions, pre-code checklist, and code style.                                                     | Active code contributors.           |
| **[SECURITY.md](../SECURITY.md)**                        | Vulnerability reporting protocol, platform security boundaries, and parser defense guardrails.                                     | Security researchers and operators. |
| **[CHANGELOG.md](../CHANGELOG.md)**                      | Semantic Versioning release history adhering to Keep a Changelog.                                                                  | Users and maintainers.              |
| **[CRATE_README_TEMPLATE.md](CRATE_README_TEMPLATE.md)** | Standard per-crate documentation contract template for new workspace crates.                                                       | Workspace developers.               |

---

## Architectural Decision Records (ADRs)

| ADR                                            | Title                                                         | Status                                                                 | Primary Architecture Section Reference                                                                                                                                                   |
| :--------------------------------------------- | :------------------------------------------------------------ | :--------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **[001](adr/ADR-001_rust_language.md)**        | Rust as Primary Systems Language                              | **Accepted**                                                           | [03_architecture.md §2](03_architecture.md#2-architectural-philosophy) & [§24](03_architecture.md#24-architectural-decision-records)                                                     |
| **[002](adr/ADR-002_clean_architecture.md)**   | 5-Layer Dependency Architecture (Clean Architecture-Inspired) | **Accepted**                                                           | [03_architecture.md §7](03_architecture.md#7-high-level-architecture), [§13](03_architecture.md#13-crate-architecture) & [§24](03_architecture.md#24-architectural-decision-records)     |
| **[003](adr/ADR-003_decoupled_lifecycles.md)** | Decoupled Domain Lifecycles vs Monolithic Aggregate           | **Accepted**                                                           | [03_architecture.md §11](03_architecture.md#11-component-overview) & [§24](03_architecture.md#24-architectural-decision-records)                                                         |
| **[004](adr/ADR-004_two_phase_ingress.md)**    | Two-Phase Ingress Execution Model                             | **Accepted**                                                           | [03_architecture.md §10](03_architecture.md#10-data-flow) & [§24](03_architecture.md#24-architectural-decision-records)                                                                  |
| **[005](adr/ADR-005_parse_dont_validate.md)**  | "Parse, Don't Validate" & Parser Guardrails                   | **Accepted**                                                           | [03_architecture.md §2](03_architecture.md#2-architectural-philosophy), [§18](03_architecture.md#18-security-architecture) & [§24](03_architecture.md#24-architectural-decision-records) |
| **[006](adr/ADR-006_dag_scheduler.md)**        | DAG Scheduler vs Sequential Pipeline                          | **Accepted** (Sequential for v0.1.0 MVP; DAG for post-v0.1.0)          | [03_architecture.md §15](03_architecture.md#15-mail-flow-pipeline) & [§24](03_architecture.md#24-architectural-decision-records)                                                         |
| **[007](adr/ADR-007_tokio.md)**                | Tokio as Async Runtime                                        | **Accepted**                                                           | [03_architecture.md §2](03_architecture.md#2-architectural-philosophy), [§17](03_architecture.md#17-network-architecture) & [§24](03_architecture.md#24-architectural-decision-records)  |
| **[008](adr/ADR-008_storage.md)**              | Maildir as Initial Storage Backend                            | **Accepted** (Initial single-node backend; separate repository traits) | [03_architecture.md §16](03_architecture.md#16-storage-architecture) & [§24](03_architecture.md#24-architectural-decision-records)                                                       |
| **[009](adr/ADR-009_toml.md)**                 | TOML as Configuration Format                                  | **Accepted**                                                           | [03_architecture.md §19](03_architecture.md#19-configuration-system) & [§24](03_architecture.md#24-architectural-decision-records)                                                       |
| **[010](adr/ADR-010_serde.md)**                | Serde for Serialization                                       | **Accepted**                                                           | [03_architecture.md §14](03_architecture.md#14-inter-service-communication) & [§24](03_architecture.md#24-architectural-decision-records)                                                |
| **[011](adr/ADR-011_rustls.md)**               | rustls for Transport Layer Security                           | **Accepted**                                                           | [03_architecture.md §17](03_architecture.md#17-network-architecture), [§18](03_architecture.md#18-security-architecture) & [§24](03_architecture.md#24-architectural-decision-records)   |
| **[012](adr/ADR-012_event_bus.md)**            | In-Process Domain Event Bus                                   | **Accepted**                                                           | [03_architecture.md §14](03_architecture.md#14-inter-service-communication) & [§24](03_architecture.md#24-architectural-decision-records)                                                |
| **[013](adr/ADR-013_dns_resolver.md)**         | Hickory DNS for Asynchronous Resolution                       | **Accepted**                                                           | [03_architecture.md §10](03_architecture.md#10-data-flow), [§17](03_architecture.md#17-network-architecture) & [§24](03_architecture.md#24-architectural-decision-records)               |
| **[014](adr/ADR-014_error_handling.md)**       | Strongly Typed Error Architecture                             | **Accepted**                                                           | [03_architecture.md §3](03_architecture.md#3-design-principles) & [§24](03_architecture.md#24-architectural-decision-records)                                                            |

---

## Protocol-to-Document Cross-Reference

| Protocol / Standard           | Educational & RFC Reference                                    | Historical Context & Evolution    | MeghaDūta Architecture & Crates                                                                                                                                   |
| :---------------------------- | :------------------------------------------------------------- | :-------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **SMTP (RFC 5321)**           | [01_understanding_email.md §3 & §4](01_understanding_email.md) | [02_history.md §3](02_history.md) | [03_architecture.md §11, §15, §17](03_architecture.md) & [`meghaduta-smtp`](04_crates.md#1-meghaduta-smtp)                                                        |
| **Message Format (RFC 5322)** | [01_understanding_email.md §2](01_understanding_email.md)      | [02_history.md §2](02_history.md) | [03_architecture.md §10, §16](03_architecture.md) & [`meghaduta-domain`](04_crates.md#1-meghaduta-domain)                                                         |
| **MIME (RFC 2045-2049)**      | [01_understanding_email.md §6](01_understanding_email.md)      | [02_history.md §4](02_history.md) | [03_architecture.md §11, §16](03_architecture.md) & [`meghaduta-mime`](04_crates.md#2-meghaduta-mime)                                                             |
| **SPF (RFC 7208)**            | [01_understanding_email.md §5.1](01_understanding_email.md)    | [02_history.md §7](02_history.md) | [03_architecture.md §15, §18](03_architecture.md) & [`meghaduta-smtp`](04_crates.md#1-meghaduta-smtp)                                                             |
| **DKIM (RFC 6376)**           | [01_understanding_email.md §5.2](01_understanding_email.md)    | [02_history.md §7](02_history.md) | [03_architecture.md §15, §18](03_architecture.md) & [`meghaduta-smtp`](04_crates.md#1-meghaduta-smtp) / [`meghaduta-delivery`](04_crates.md#5-meghaduta-delivery) |
| **DMARC (RFC 7489)**          | [01_understanding_email.md §5.3](01_understanding_email.md)    | [02_history.md §7](02_history.md) | [03_architecture.md §15, §18](03_architecture.md) & [`meghaduta-smtp`](04_crates.md#1-meghaduta-smtp)                                                             |
| **IMAP4rev2 (RFC 9051)**      | [01_understanding_email.md §7](01_understanding_email.md)      | [02_history.md §5](02_history.md) | [03_architecture.md §11, §16](03_architecture.md) & [`meghaduta-imap`](04_crates.md#2-meghaduta-imap)                                                             |
| **IMAP IDLE (RFC 2177)**      | [01_understanding_email.md §7](01_understanding_email.md)      | [02_history.md §5](02_history.md) | [03_architecture.md §11, §17](03_architecture.md) & [`meghaduta-imap`](04_crates.md#2-meghaduta-imap)                                                             |
| **POP3 (RFC 1939)**           | [01_understanding_email.md §7](01_understanding_email.md)      | [02_history.md §5](02_history.md) | [03_architecture.md §11, §16](03_architecture.md) & [`meghaduta-pop3`](04_crates.md#3-meghaduta-pop3)                                                             |
| **TLS (RFC 3207 / 8314)**     | [01_understanding_email.md §4](01_understanding_email.md)      | [02_history.md §8](02_history.md) | [03_architecture.md §17, §18](03_architecture.md) & [`meghaduta-networking`](04_crates.md#5-meghaduta-networking)                                                 |
