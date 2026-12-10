# Changelog

All notable changes to the **MeghaDūta** project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0-alpha] - 2026-12-11

### Added

- **Architectural Specification & System Design:**
  - Completed canonical 5-document curriculum (`01_understanding_email.md`, `02_history.md`, `03_architecture.md`, `04_crates.md`, `05_implementation.md`).
  - Formulated 14 Architectural Decision Records (`ADR-001` through `ADR-014`) covering language choice, 5-layer dependency architecture inspired by Clean Architecture, decoupled domain lifecycles, two-phase ingress, parser defense, async runtime, Maildir storage, TOML, Serde, rustls, in-process event bus, Hickory DNS, and strongly typed errors.
  - Formulated the 27-crate target workspace architecture across `kernel/` (8 crates), `mail/` (7 crates), `protocols/` (3 crates), `infrastructure/` (4 crates), and `apps/` (5 binaries).
  - Specified five decoupled domain lifecycles: `Mail` (immutable content), `Mailbox` (mutable organization/flags), `Metadata` (derived analytical state), `Delivery` (outbound transmission lifecycle), and `Search` (rebuildable derived projection).
  - Formulated the Two-Phase Ingress execution model combining synchronous in-band domain authentication (SPF/DKIM/DMARC) with atomic durability commits and asynchronous queue dispatch.
  - Formulated the four canonical domain repository port traits (`MailRepository`, `MailboxRepository`, `MetadataRepository`, `DeliveryRepository`) and their v0.1.0 POSIX Maildir++ and filesystem spool mapping.
- **Repository Governance & Standards:**
  - Established Ubiquitous Language with normative definitions in `GLOSSARY.md`.
  - Established contributor guidelines and pre-code checklist in `CONTRIBUTING.md`.
  - Established vulnerability reporting protocol and parser guardrails in `SECURITY.md`.
  - Established standardized per-crate documentation contract template in `docs/CRATE_README_TEMPLATE.md`.
  - Established master documentation index and protocol cross-reference table in `docs/INDEX.md`.

### Status

- Pre-implementation architecture and specification phase. Target workspace layout, domain contracts, and testing pyramid defined; implementation-ready for Cargo workspace initialization.
