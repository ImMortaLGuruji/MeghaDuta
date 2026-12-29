# Changelog

All notable changes to the **MeghaDūta** project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.3.0] - 2026-12-29

### Added

- **Opportunistic & Strict Outbound `STARTTLS` (`mail/meghaduta-delivery`):**
  - Extended `OutboundRelayEngine` with RFC 3207 `EHLO` capability parsing, `STARTTLS` upgrade via `rustls`/`tokio-rustls` + embedded `webpki-roots`, post-TLS `EHLO` reset, `OutboundTlsPolicy` (`enabled`, `require_tls`), anti-downgrade handling after `220 Ready`, and `TlsSessionInfo` (`protocol_version`, `cipher_suite`, `server_name`) telemetry on `RelayOutcome::Delivered`.
  - Added duplex TLS upgrade and `require_tls` rejection tests (with dev-only `rcgen`).
- **Dual RSA-SHA256 / Ed25519 DKIM Signing (`mail/meghaduta-domain`, `mail/meghaduta-delivery`, `apps/worker`):**
  - Added `DkimSigner` (`DkimAlgorithm::RsaSha256` / `Ed25519Sha256`) using `ring` with zeroized `secrecy::SecretBox<Vec<u8>>` PKCS#8 key storage, redacted `Debug`, `relaxed/relaxed` canonicalization shared with `RingDkimVerifier`, DNS TXT formatting, and multi-selector `sign_and_prepend_all()`.
  - Wired `[[dkim.keys]]` into `DeliveryService` and `worker`.
- **Real Public Suffix List (PSL) for DMARC (`mail/meghaduta-domain`):**
  - Replaced the 2-label `organizational_domain()` heuristic with the compiled zero-allocation Mozilla PSL (`psl` crate) covering `.co.uk`, `.com.au`, `.gov.in`, and private suffixes like `github.io`.
- **Boundary `Authentication-Results` (RFC 8601) (`mail/meghaduta-domain`, `protocols/meghaduta-smtp`):**
  - Added `AuthenticationResults`, `strip_forged_auth_results()`, and `prepend_auth_results()` neutralizing forged headers claiming our `authserv-id` (including folded lines) on Port 25 relay ingress while preserving other upstream relays.
- **ARC Validation & Sealing (RFC 8617) (`mail/meghaduta-domain`):**
  - Added `ArcValidator` (contiguous `1..=N` up to `MAX_ARC_INSTANCE = 50`, `cv=` checks, `ARC-Seal` chain verification, latest `ARC-Message-Signature` verification) and `ArcSealer` using `ring` (RSA-SHA256 & Ed25519).
- **DMARC Aggregate (`rua`) & Forensic (`ruf`) Reporting (`mail/meghaduta-domain`):**
  - Added `DmarcReportCollector`, strictly XML-escaped RFC 7489 `<feedback>` XML serialization, pure-Rust `flate2` gzip compression, standard `org!domain!begin!end.xml.gz` naming, and ARF-style forensic report builder.
- **Full `SMTPUTF8` (RFC 6532) & IDNA (`mail/meghaduta-domain`, `protocols/meghaduta-smtp`, `mail/meghaduta-delivery`):**
  - Added `EmailAddress::parse_smtputf8()` with UTS #46 punycode normalization (`idna`) and mixed-script homograph detection warnings (`is_mixed_script_homograph()`).
  - Updated `SmtpCommand::parse_with_utf8()` and `SmtpSession` to track per-transaction `SMTPUTF8`, and forwarded `SMTPUTF8` on outbound relay when needed and advertised.
- **Batched Tantivy Commits & Config (`mail/meghaduta-search`, `kernel/meghaduta-config`, `apps/worker`):**
  - Added `CommitPolicy::{Immediate, Batched { max_docs, max_interval }}`, `flush()`, `pending_count()`, and `spawn_flush_task()` in `TantivySearchIndex`, wired to `storage.search_commit_max_docs` and `storage.search_commit_interval_secs` with graceful shutdown flush.
  - Added `[outbound]`, `[dkim]`, and `[dmarc]` config sections and matching `MEGHADUTA__*` overrides.
- **Handbook, Lab & ADR:**
  - Added [Chapter 16 - Outbound Trust, DKIM Signing, PSL & ARC](docs/handbook/part6_verification/ch16_outbound_trust_dkim_signing_and_arc.md), [Lab 7 - Dual RSA/Ed25519 DKIM Key Generation, Rotation & ARC](docs/labs/lab_07_dkim_key_rotation_and_arc.md), and [ADR-018](docs/adr/ADR-018_outbound_trust_psl_arc_and_batched_search.md).

---

## [0.2.0] - 2026-12-27

### Added

- **SQLite WAL Storage Adapter (`infrastructure/meghaduta-storage-sqlite`):**
  - Added `rusqlite` `0.43` (bundled, MSRV `1.88`) and implemented `SqliteDatabase` with WAL mode, `synchronous = FULL`, `foreign_keys = ON`, `busy_timeout = 5000`, `schema_migrations` (`v2`), serialized writer connection, bounded round-robin read-only reader pool (default `4`), and `tokio::task::spawn_blocking` offloading.
  - Implemented `SqliteMailboxRepository` (`MailboxRepository` + `list_folders` + `folder_watermark`), `SqliteMetadataRepository` (`MetadataRepository`), `SqliteQueueStorage` (`QueueStorage` with `BEGIN IMMEDIATE` atomic claims, numeric Unix-ms comparisons, and stale-lease recovery), `SqliteDeliveryRepository` (`DeliveryRepository`), `SqliteAttachmentStore` (`attachment_blobs`), and `SqliteMailboxLockRepository` (`pop3_locks`).
- **Content-Addressed Attachment Deduplication (`mail/meghaduta-domain`, `infrastructure/meghaduta-storage-maildir`, `apps/worker`):**
  - Added `BlobStore` and `AttachmentBlobRef` ports in `meghaduta-domain`.
  - Implemented `FilesystemBlobStore` using `ring::digest::SHA256` (`blobs/<2-hex>/<sha256>.bin`) with atomic `tmp -> fsync -> rename` writes, skipping duplicate writes across messages.
  - Wired MIME leaf part deduplication into `worker`'s `MimeParseTask` and persisted deduplicated references in SQLite `attachment_blobs` when `backend = "sqlite"`.
- **Cryptographic DKIM & Recursive SPF (`mail/meghaduta-domain`, `apps/smtpd`):**
  - Added `ring` `0.17` (already in `Cargo.lock`) and implemented `RingDkimVerifier` (`a=rsa-sha256` with ASN.1 `SubjectPublicKeyInfo` unwrapping and `a=ed25519-sha256`), RFC 6376 `simple`/`relaxed` header and body canonicalization, SHA-256 `bh=` digest verification, and `DmarcProcessor::with_verifier`.
  - Wired `RingDkimVerifier` into `smtpd` ingress while keeping `DkimProcessor::new` fail-closed when no verifier is supplied.
  - Upgraded `SpfProcessor` to async recursive evaluation supporting `include:`, `a`, `mx`, `ip4:`, `ip6:`, `redirect=`, and `all` with shared 10-lookup / 2-void-lookup budgets and cycle detection.
- **Tantivy Full-Text Search Projection (`mail/meghaduta-search`):**
  - Added `tantivy` `0.27` (MSRV `1.88`) and implemented `SearchIndex`, `TantivySearchIndex` (`MmapDirectory` + RAM mode), `extract_search_document()`, and `rebuild_user_folder()`.
  - Enforced strictly non-authoritative rebuildability, idempotent `doc_key` upserts/deletes, lenient query parsing, and mandatory per-user `Occur::Must` filtering.
- **IMAP & POP3 Enhancements (`protocols/meghaduta-imap`, `protocols/meghaduta-pop3`):**
  - Added optional Tantivy-backed `SEARCH` (`FROM`, `TO`, `SUBJECT`, `BODY`, `TEXT`, `ANSWERED`, `DRAFT`) intersecting hits against live mailbox references (with direct-scan fallback when search is disabled), plus RFC 9051 date/size predicates (`SINCE`, `BEFORE`, `ON`, `LARGER`, `SMALLER`).
  - Added `FETCH` support for `BODY[HEADER]`/`BODY.PEEK[HEADER]`, byte-range partials (`BODY.PEEK[]<offset.count>`), and baseline `BODYSTRUCTURE`.
  - Added cross-process `IDLE` wakeup via configurable `(count, max_uid)` watermark polling (`2s` default).
  - Added `MailboxLockRepository` distributed lease support to `Pop3Server`/`Pop3Session`, backed by `SqliteMailboxLockRepository` in `pop3d` when `backend = "sqlite"`.
- **Config, Daemon & CLI Wiring:**
  - Extended `StorageSection` with `backend = "maildir" | "sqlite"`, `sqlite_path`, `search_enabled`, `search_index_path`, and matching `MEGHADUTA__STORAGE__*` environment overrides.
  - Wired SQLite WAL, blob deduplication, distributed POP3 locks, and Tantivy search into `smtpd`, `imapd`, `pop3d`, `worker`, and `meghaduta-cli` (`mailbox-list --sqlite-path`, `search-rebuild`, `search-query`).
  - Added end-to-end integration test `apps/smtpd/tests/e2e_sqlite_search.rs`.
- **v0.2.0 Unified Handbook & Learning Content:**
  - Redesigned the entire handbook into a single sequential **6-Part, 15-Chapter** textbook under [`docs/handbook/`](docs/INDEX.md) (2,455 lines, 28 verified Mermaid diagrams, Prev/Next navigation, and narrative chapter bridges), replacing the previous split `docs/01..05` and `docs/deep_dives/` directories.
  - Added [`docs/labs/lab_06_sqlite_wal_and_search_rebuild.md`](docs/labs/lab_06_sqlite_wal_and_search_rebuild.md), expanded Labs 1-5 with expected outputs and answer keys, and added [`docs/adr/ADR-017_sqlite_wal_and_tantivy_search.md`](docs/adr/ADR-017_sqlite_wal_and_tantivy_search.md).
  - Updated `config.example.toml`, `docs/reference/*`, `docs/00_start_here/*`, `docs/INDEX.md`, `CONTRIBUTING.md`, `SECURITY.md`, `GLOSSARY.md`, `README.md`, `ADR-001..017`, and all 27 crate `README.md`s.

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
