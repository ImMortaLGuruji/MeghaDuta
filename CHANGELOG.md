# Changelog

All notable changes to the **MeghaDūta** project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] - 2026-12-26

### Added

- **Workspace & Platform Kernel (`kernel/`):**
  - Scaffolded 27-crate 5-layer Clean Architecture Cargo workspace (`Cargo.toml`) enforcing workspace-wide `unsafe_code = "forbid"`, `missing_docs = "warn"`, `unwrap_used = "deny"`, and `expect_used = "deny"`.
  - Implemented `meghaduta-lifecycle` (10-state FSM + topological wave startup and bounded 30s reverse-wave shutdown), `meghaduta-config` (layered `version = 1` TOML + `MEGHADUTA__*` env overrides + `server.local_domains` + `deny_unknown_fields`), `meghaduta-events` (`tokio::sync::broadcast` causal event bus), `meghaduta-scheduler` (topological `SequentialExecutor` + `DagScheduler`), `meghaduta-networking` (TLS 1.2+ `rustls` supporting PKCS#8/PKCS#1/SEC1 PEM keys + RAII `ConnectionLimiter`), `meghaduta-security` (Argon2id + timing-equalized `FileAuthVerifier` + atomic `upsert_user_file` + `CryptoPolicy` + `secrecy`/`zeroize`), `meghaduta-telemetry`, and `meghaduta-plugins`.
- **Mail Platform & Domain (`mail/`):**
  - Implemented `meghaduta-domain` ("Parse, Don't Validate" value objects including `Hostname::parse_dns_record_name` for `_dmarc`/`_domainkey` TXT queries, five decoupled lifecycles, path-traversal-safe IDs, repository and DNS ports, `MailProcessor`, fail-closed `DkimProcessor` with `DkimSignatureVerifier` port, IPv4/IPv6 `SpfProcessor` with lookup/void limits, and relaxed/strict `DmarcProcessor`).
  - Implemented `meghaduta-mime` (bounded RFC 2045-2049 parser with 1,000-octet line ceiling, 64 KB header ceiling, 10-level depth limit, 1,000-part limit, Base64/QP/RFC 2047 decoding, and smuggling defenses).
  - Implemented `meghaduta-mailbox`, `meghaduta-storage`, `meghaduta-queue`, and `meghaduta-delivery` (SSRF blocking including IPv4-mapped IPv6 + self-MX loop prevention, MX planner with `4xx` fallback across targets, dot-stuffed SMTP client relay, and RFC 3464 `multipart/report` DSN generator scheduling bounce deliveries).
- **Protocol Daemons & Infrastructure (`protocols/`, `infrastructure/`, `apps/`):**
  - Implemented `meghaduta-smtp` (RFC 5321/6409 state machine, `STARTTLS`, SASL `PLAIN`/`LOGIN`, anti-open-relay `local_domains` enforcement, domain-aware `MAIL FROM`/`From:` sender authorization, in-band duplicate `From:` rejection, `SIZE=` + 300s `DATA` limits, `AUTH` brute-force counting, `Quarantine` hook, and fail-closed Two-Phase Ingress returning `451 4.3.0` on queue enqueue failure).
  - Implemented `meghaduta-imap` (RFC 9051 IMAP4rev2 + RFC 2177 `IDLE` push scoped by `user` and `folder` with clean exit on closed bus, `LOGINDISABLED` over plaintext, exact `EXPUNGE` sequence numbering, `.SILENT`, `BODY[]`/`BODY.PEEK[]`, and strict `SEARCH` rejection for unsupported criteria).
  - Implemented `meghaduta-pop3` (RFC 1939/2449, auth-required `NOOP`, buffered dot-stuffed `RETR`, and exclusive mailbox lock).
  - Implemented `meghaduta-storage-maildir` (atomic POSIX `tmp/` -> `fsync` -> `rename` -> `new/`, Maildir++ `.uidlist`, `:2,DFRST` flags, metadata sidecars, `FilesystemQueueStorage` with lease-expiration checks and corrupt-file resilience, `FilesystemDeliveryRepository`) and `meghaduta-dns-hickory` (mapping `NoRecordsFound` to `Ok(vec![])` for implicit MX fallback and `AuthVerdict::None`).
  - Wired all five composition root binaries (`smtpd`, `imapd`, `pop3d`, `worker` using `SequentialExecutor` + `LifecycleSupervisor` + `server.local_domains`, and `meghaduta-cli` with `--password-stdin`) plus missing-TLS/users warnings.
- **Self-Contained Learning Handbook & Tooling:**
  - Added [`config.example.toml`](config.example.toml), [`deny.toml`](deny.toml), `cargo deny check` in CI, `docs/00_start_here/` (quickstart + 4 guided reading tracks), 8 chapters in `docs/deep_dives/`, 5 hands-on labs in `docs/labs/`, 3 single-source references in `docs/reference/`, `ADR-015` & `ADR-016`, and upgraded all 27 crate `README.md` files (5,389 lines across 73 Markdown files, 0 broken local links).

### Status

- **v0.1.0 Release Ready:** All 27 workspace crates compile cleanly, pass `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (58 passed), and `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`.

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
