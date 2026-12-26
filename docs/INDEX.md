# Documentation Index - MeghaDūta Self-Contained Learning Handbook

This index maps every document in the repository to its purpose, audience, dependencies, and reading path. Everything needed to understand Internet email protocols, systems fundamentals, Rust architecture, and MeghaDūta's implementation lives right here.

---

## Start Here

| Document                                                     | Purpose                                                                                                                      |
| :----------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| **[Quickstart Guide](00_start_here/quickstart.md)**          | Generate certs & Argon2id users, validate `config.example.toml`, run all 4 daemons, and send/read email over SMTP/IMAP/POP3. |
| **[Guided Reading Tracks](00_start_here/reading_tracks.md)** | 4 structured curricula (Email Internals, Systems Engineering, Rust Contributor, Quick Reference).                            |

---

## Core 5-Document Spine

| Document                                                  | Primary Question Answered                                     | Order |
| :-------------------------------------------------------- | :------------------------------------------------------------ | :---: |
| **[01 - Understanding Email](01_understanding_email.md)** | _How does Internet email work across networks today?_         |  1st  |
| **[02 - History of Email Protocols](02_history.md)**      | _Why did email systems evolve into their current form?_       |  2nd  |
| **[03 - System Architecture](03_architecture.md)**        | _How is MeghaDūta architected as a modular Rust mail system?_ |  3rd  |
| **[04 - Crate Architecture & Contracts](04_crates.md)**   | _What does each Rust crate do, and what are its boundaries?_  |  4th  |
| **[05 - Implementation & Roadmap](05_implementation.md)** | _How do we build, test, verify, and evolve the system?_       |  5th  |

---

## Deep-Dive Textbook Chapters (`docs/deep_dives/`)

Self-contained technical manuals so learners never have to leave this repository:

| Chapter                                                                                        | Topics Covered                                                                                                                                     |
| :--------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------- |
| **[01 - RFC 5322 & SMTP/Submission Reference](deep_dives/01_rfc5322_and_smtp_reference.md)**   | ABNF, header folding, `addr-spec`, Port 25/587/465, commands, RFC 3463 codes, SMTP smuggling, outbound MX fallback & retries.                      |
| **[02 - MIME & Encodings Deep Dive](deep_dives/02_mime_and_encodings_deep_dive.md)**           | RFC 2045-2049 & 2047, bit-level Base64 & Quoted-Printable math, multipart boundaries, parser-bomb ceilings.                                        |
| **[03 - SPF, DKIM, DMARC & ARC](deep_dives/03_spf_dkim_dmarc_arc_deep_dive.md)**               | RFC 7208/6376/7489/8301/8617, 10-lookup/2-void limits, `simple` vs `relaxed` canonicalization, verification algorithm, alignment, forwarding/ARC.  |
| **[04 - IMAP4rev2, IDLE, POP3 & DSNs](deep_dives/04_imap_pop3_and_dsn_deep_dive.md)**          | State machines, sequence vs UID vs `UIDVALIDITY`, `EXPUNGE` numbering, `.SILENT`, `BODY.PEEK[]`, `IDLE`, POP3 locking, RFC 3464 DSNs.              |
| **[05 - POSIX Durability & Storage Engines](deep_dives/05_posix_durability_and_storage.md)**   | Page cache, `fsync(2)`, `rename(2)`, parent dir sync, crash matrix, `mbox` vs `Maildir++` vs SQLite WAL vs Postgres, `flock` vs `fcntl` vs leases. |
| **[06 - Tokio, TLS/PKI, DNSSEC & Crypto](deep_dives/06_tokio_tls_dns_and_crypto.md)**          | Async reactors, `select!` cancellation safety, PEM/DER/PKCS#1/#8/SEC1, TLS 1.2 vs 1.3, Argon2id, timing leaks, `zeroize`, `NXDOMAIN` vs `NODATA`.  |
| **[07 - Rust Idioms & Code Walkthroughs](deep_dives/07_rust_idioms_and_code_walkthroughs.md)** | Newtypes, `Bytes`, ports, `thiserror`/`anyhow`, RAII guards, and end-to-end traces of `smtpd`, `worker`, `delivery`, `imapd`, and `pop3d`.         |
| **[08 - Annotated Wire-Trace Cookbook](deep_dives/08_wire_trace_cookbook.md)**                 | Byte-accurate transcripts for SMTP relay, `STARTTLS`+`AUTH`, smuggling/DMARC rejections, IMAP `FETCH`/`STORE`/`EXPUNGE`/`IDLE`, and POP3.          |

---

## Hands-On Labs (`docs/labs/`)

| Lab                                                                                 | What You Practice                                                                                 |
| :---------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------ |
| **[Lab 1 - Raw SMTP & Framing](labs/lab_01_raw_smtp_and_framing.md)**               | Dot-stuffing, open-relay denial, bare-`<LF>` rejection, `BDAT`, consecutive error disconnect.     |
| **[Lab 2 - SPF, DKIM & DMARC Audit](labs/lab_02_spf_dkim_dmarc_audit.md)**          | Live DNS queries, 10-lookup budget counting, alignment truth tables, forged-DKIM test inspection. |
| **[Lab 3 - Crash Consistency & Maildir](labs/lab_03_crash_consistency_maildir.md)** | On-disk layout, orphan `tmp/` files, `:2,FS` flag transitions, parent directory `fsync`.          |
| **[Lab 4 - MIME Bombs & SSRF](labs/lab_04_mime_bomb_and_ssrf.md)**                  | Line/header/depth/part ceilings and IPv4-mapped IPv6 SSRF defense.                                |
| **[Lab 5 - Build a Custom Processor](labs/lab_05_build_custom_processor.md)**       | Implement and register a `SchedulableTask` in `worker`'s `SequentialExecutor`.                    |

---

## Single-Source Reference Tables (`docs/reference/`)

| Reference                                                        | Contents                                                                       |
| :--------------------------------------------------------------- | :----------------------------------------------------------------------------- |
| **[RFC Digest](reference/rfc_digest.md)**                        | 38 RFCs with year, key sections, and exact MeghaDūta status.                   |
| **[Protocol Status Codes](reference/status_codes.md)**           | SMTP 3-digit + RFC 3463 enhanced codes, IMAP responses, POP3 replies.          |
| **[Configuration & CLI Reference](reference/config_and_cli.md)** | Every `config.toml` key, `MEGHADUTA__*` env override, and CLI flag/subcommand. |

---

## Governance & Root Documents

- **[README.md](../README.md)** - Project overview, architecture topology, roadmap, CI gates.
- **[config.example.toml](../config.example.toml)** - Annotated starter configuration.
- **[GLOSSARY.md](../GLOSSARY.md)** - Normative Ubiquitous Language and RFC table.
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** - Pre-code checklist, CI gates, PR workflow.
- **[SECURITY.md](../SECURITY.md)** - Vulnerability reporting, parser guardrails, secret hygiene.
- **[CHANGELOG.md](../CHANGELOG.md)** - Release history.
- **[CRATE_README_TEMPLATE.md](CRATE_README_TEMPLATE.md)** - Per-crate README contract template.

---

## Architectural Decision Records (`docs/adr/`)

| ADR                                                       | Title                                                 | Status                          |
| :-------------------------------------------------------- | :---------------------------------------------------- | :------------------------------ |
| **[001](adr/ADR-001_rust_language.md)**                   | Rust as Primary Systems Language                      | Accepted                        |
| **[002](adr/ADR-002_clean_architecture.md)**              | 5-Layer Dependency Architecture                       | Accepted                        |
| **[003](adr/ADR-003_decoupled_lifecycles.md)**            | Decoupled Domain Lifecycles vs Monolithic Aggregate   | Accepted                        |
| **[004](adr/ADR-004_two_phase_ingress.md)**               | Two-Phase Ingress Execution Model                     | Accepted                        |
| **[005](adr/ADR-005_parse_dont_validate.md)**             | "Parse, Don't Validate" & Parser Guardrails           | Accepted                        |
| **[006](adr/ADR-006_dag_scheduler.md)**                   | DAG Scheduler vs Sequential Pipeline                  | Accepted (Sequential in v0.1.x) |
| **[007](adr/ADR-007_tokio.md)**                           | Tokio as Async Runtime                                | Accepted                        |
| **[008](adr/ADR-008_storage.md)**                         | Maildir as Initial Storage Backend                    | Accepted (Single-node v0.1.x)   |
| **[009](adr/ADR-009_toml.md)**                            | TOML as Configuration Format                          | Accepted                        |
| **[010](adr/ADR-010_serde.md)**                           | Serde for Serialization                               | Accepted                        |
| **[011](adr/ADR-011_rustls.md)**                          | rustls for Transport Layer Security                   | Accepted                        |
| **[012](adr/ADR-012_event_bus.md)**                       | In-Process Domain Event Bus                           | Accepted                        |
| **[013](adr/ADR-013_dns_resolver.md)**                    | Hickory DNS (`hickory-resolver`) for Async Resolution | Accepted                        |
| **[014](adr/ADR-014_error_handling.md)**                  | Strongly Typed Error Architecture                     | Accepted                        |
| **[015](adr/ADR-015_fail_closed_auth_and_open_relay.md)** | Fail-Closed Domain Auth & Open-Relay Prevention       | Accepted (v0.1.0)               |
| **[016](adr/ADR-016_rfc3464_dsn_and_cross_process.md)**   | RFC 3464 DSNs & Cross-Process Notification Boundaries | Accepted (v0.1.0)               |
