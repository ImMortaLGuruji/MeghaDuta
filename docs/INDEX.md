# The MeghaDūta Handbook - Master Table of Contents

A single, sequential, self-contained **6-Part, 17-Chapter** systems engineering textbook covering Internet email protocols, cryptography, OS durability, SQLite WAL, Tantivy full-text search, outbound trust, deep IMAP/Sieve/LMTP, and MeghaDūta's 27-crate Rust implementation (`v0.4.0`).

Every chapter begins with **Previous / Next** links and ends with a narrative bridge into the next chapter so you can read cover-to-cover without juggling external tabs or jumping between duplicate docs.

---

## Start Here

| Document                                                     | Purpose                                                                                                                      |
| :----------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------- |
| **[Quickstart Guide](00_start_here/quickstart.md)**          | Generate certs & Argon2id users, validate `config.example.toml`, run all 4 daemons, and send/read email over SMTP/IMAP/POP3. |
| **[Guided Reading Tracks](00_start_here/reading_tracks.md)** | 4 curated tracks tailored to email learners, systems engineers, Rust contributors, and quick debugging.                      |

---

## Part I - Foundations & Evolution

| Chapter                                                                                                       | What You Learn                                                                                                             |
| :------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------------------------------- |
| **[Ch 01 - Anatomy of Internet Email](handbook/part1_foundations/ch01_anatomy_of_internet_email.md)**         | MUA/MSA/MTA/MDA/MAA, store-and-forward custody, envelope vs headers vs body, end-to-end message trace.                     |
| **[Ch 02 - History & Protocol Evolution](handbook/part1_foundations/ch02_history_and_protocol_evolution.md)** | ARPANET `@` (1971), RFC 821 assumptions, MIME (1992), POP3 vs IMAP, spam crisis & Port 587, SPF/DKIM/DMARC/ARC, smuggling. |

## Part II - Protocols on the Wire

| Chapter                                                                                                            | What You Learn                                                                                                                                         |
| :----------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------- |
| **[Ch 03 - Message Format & SMTP](handbook/part2_protocols/ch03_message_format_and_smtp.md)**                      | RFC 5322 ABNF & header folding, RFC 5321/6409 state machine, dot-stuffing, smuggling defenses, open-relay denial, RFC 3463 codes.                      |
| **[Ch 04 - MIME, Encodings & Parser Defense](handbook/part2_protocols/ch04_mime_encodings_and_parser_defense.md)** | RFC 2045-2049 & 2047, bit-level Base64 & Quoted-Printable math, multipart trees, parser-bomb ceilings, zero-copy `Bytes`.                              |
| **[Ch 05 - Outbound Delivery, DNS & DSNs](handbook/part2_protocols/ch05_outbound_delivery_dns_and_dsn.md)**        | MX priority, implicit `A`/`AAAA` fallback, DNSSEC, SSRF & IPv4-mapped IPv6 blocking, exponential backoff, RFC 3464 DSN bounces.                        |
| **[Ch 06 - IMAP4rev2, IDLE & POP3](handbook/part2_protocols/ch06_imap_idle_and_pop3.md)**                          | State machines, `seq` vs `UID` vs `UIDVALIDITY`, exact `EXPUNGE` math, `FETCH` partials, Tantivy/date/size `SEARCH`, cross-process `IDLE`, POP3 locks. |

## Part III - Trust, Cryptography & Security

| Chapter                                                                                                       | What You Learn                                                                                                                       |
| :------------------------------------------------------------------------------------------------------------ | :----------------------------------------------------------------------------------------------------------------------------------- |
| **[Ch 07 - Transport Security, TLS & Secrets](handbook/part3_security/ch07_transport_crypto_and_secrets.md)** | `STARTTLS` stripping vs Implicit TLS (RFC 8314), TLS 1.2/1.3, `rustls`, PEM/DER/SPKI/SEC1, Argon2id, timing equalization, `zeroize`. |
| **[Ch 08 - SPF, DKIM, DMARC & ARC](handbook/part3_security/ch08_spf_dkim_dmarc_and_arc.md)**                  | Recursive SPF (10-lookup/2-void limits), RFC 6376 canonicalization, `RingDkimVerifier` (RSA-SHA256 & Ed25519), DMARC alignment, ARC. |

## Part IV - Storage, Durability & Full-Text Search

| Chapter                                                                                                         | What You Learn                                                                                                                          |
| :-------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- |
| **[Ch 09 - POSIX Durability & Maildir++](handbook/part4_storage/ch09_posix_durability_and_maildir.md)**         | Page cache, `fsync(2)`, `rename(2)`, parent dir sync, `mbox` vs `Maildir++`, `.uidlist`, SHA-256 content-addressed attachment dedup.    |
| **[Ch 10 - SQLite WAL & Connection Pooling](handbook/part4_storage/ch10_sqlite_wal_and_connection_pooling.md)** | Hybrid Maildir+SQLite, WAL frames, `BEGIN IMMEDIATE`, numeric timestamps, `spawn_blocking` reader pool, schema `v2` ER diagram, leases. |
| **[Ch 11 - Full-Text Search with Tantivy](handbook/part4_storage/ch11_full_text_search_with_tantivy.md)**       | Inverted index, FST dictionary, Okapi BM25 formula, immutable segments, `doc_key`, multi-tenant `Occur::Must`, rebuildability.          |

## Part V - Architecture, Concurrency & Rust Implementation

| Chapter                                                                                                                             | What You Learn                                                                                                                                  |
| :---------------------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------- |
| **[Ch 12 - System Architecture & Decoupled Lifecycles](handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)**    | 5-layer Clean Architecture, 5 lifecycles, Two-Phase Ingress, fail-closed `451 4.3.0`, deployment models, config layering, telemetry.            |
| **[Ch 13 - Workspace Crates, Tokio Async & Lifecycle FSM](handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)** | Complete 27-crate catalog, Tokio reactor, `select!` cancellation safety, 10-state `LifecycleSupervisor`, `SequentialExecutor` / `DagScheduler`. |
| **[Ch 14 - Rust Idioms & End-to-End Code Walkthroughs](handbook/part5_architecture/ch14_rust_idioms_and_code_walkthroughs.md)**     | Newtypes, `thiserror`/`anyhow`, zero panics, RAII guards, and line-by-line traces of `smtpd`, `worker`, `delivery`, `imapd`, and `pop3d`.       |

## Part VI - Wire Traces, Verification & Evolution

| Chapter                                                                                                                  | What You Learn                                                                                                                            |
| :----------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------- |
| **[Ch 15 - Wire Traces, Testing, CI & Roadmap](handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)** | Byte-accurate SMTP/IMAP/POP3 transcripts, 4-tier testing pyramid, 5 CI quality gates, `v0.2.0` exit checklist, `v0.3.0`/`v1.0.0` roadmap. |
| **[Ch 16 - Outbound Trust, DKIM Signing, PSL & ARC](handbook/part6_verification/ch16_outbound_trust_dkim_signing_and_arc.md)** | Outbound `STARTTLS`, dual RSA/Ed25519 DKIM signing, real PSL, `Authentication-Results`, ARC, DMARC reports, `SMTPUTF8`, batched Tantivy. |
| **[Ch 17 - Deep IMAP Synchronization, Sieve & LMTP](handbook/part6_verification/ch17_deep_imap_sieve_and_lmtp.md)** | Full IMAP4rev2, recursive `BODYSTRUCTURE`, boolean `SEARCH` AST, `CONDSTORE`/`QRESYNC`, POP3 `STLS`/`TOP`, Sieve, LMTP. |

---

## Hands-On Labs (`docs/labs/`)

| Lab                                                                                     | Companion Chapter | Focus                                                                               |
| :-------------------------------------------------------------------------------------- | :---------------- | :---------------------------------------------------------------------------------- |
| **[Lab 1 - Raw SMTP & Framing](labs/lab_01_raw_smtp_and_framing.md)**                   | Ch 03             | Dot-stuffing, open-relay denial, bare-`<LF>` smuggling rejection, error disconnect. |
| **[Lab 2 - SPF, DKIM & DMARC Audit](labs/lab_02_spf_dkim_dmarc_audit.md)**              | Ch 08             | Live DNS queries, 10-lookup budget counting, Ed25519 signing/tampering tests.       |
| **[Lab 3 - Crash Consistency & Maildir++](labs/lab_03_crash_consistency_maildir.md)**   | Ch 09             | On-disk layout, `:2,ST` renames, `.uidlist` monotonicity, SHA-256 blob dedup.       |
| **[Lab 4 - MIME Bombs & SSRF](labs/lab_04_mime_bomb_and_ssrf.md)**                      | Ch 04, Ch 05      | Parser-bomb ceilings and IPv4-mapped IPv6 SSRF defenses.                            |
| **[Lab 5 - Build a Custom Processor](labs/lab_05_build_custom_processor.md)**           | Ch 13, Ch 14      | Implement and register a `SchedulableTask` in `worker`.                             |
| **[Lab 6 - SQLite WAL & Search Rebuild](labs/lab_06_sqlite_wal_and_search_rebuild.md)** | Ch 10, Ch 11      | Run hybrid SQLite+Tantivy, inspect WAL tables, wipe & rebuild the search index.     |
| **[Lab 7 - DKIM Key Rotation & ARC](labs/lab_07_dkim_key_rotation_and_arc.md)**         | Ch 16             | Generate dual RSA/Ed25519 PKCS#8 keys, configure rotation, verify ARC & auth tests. |
| **[Lab 8 - `imaptest`, Boolean Search & Sieve](labs/lab_08_imaptest_and_sieve.md)**     | Ch 17             | Run IMAP4rev2 tests, sandboxed `default.sieve` vacation rules, and Dovecot `imaptest`. |

---

## Single-Source Reference Tables (`docs/reference/`)

| Reference                                                        | Contents                                                                       |
| :--------------------------------------------------------------- | :----------------------------------------------------------------------------- |
| **[RFC Digest](reference/rfc_digest.md)**                        | 40 RFCs with year, key sections, and exact MeghaDūta status.                   |
| **[Protocol Status Codes](reference/status_codes.md)**           | SMTP 3-digit + RFC 3463 enhanced codes, IMAP responses, POP3 replies.          |
| **[Configuration & CLI Reference](reference/config_and_cli.md)** | Every `config.toml` key, `MEGHADUTA__*` env override, and CLI flag/subcommand. |

---

## Architectural Decision Records (`docs/adr/`)

| ADR                                                       | Title                                                 | Status                             |
| :-------------------------------------------------------- | :---------------------------------------------------- | :--------------------------------- |
| **[001](adr/ADR-001_rust_language.md)**                   | Rust as Primary Systems Language                      | Accepted                           |
| **[002](adr/ADR-002_clean_architecture.md)**              | 5-Layer Dependency Architecture                       | Accepted                           |
| **[003](adr/ADR-003_decoupled_lifecycles.md)**            | Decoupled Domain Lifecycles vs Monolithic Aggregate   | Accepted                           |
| **[004](adr/ADR-004_two_phase_ingress.md)**               | Two-Phase Ingress Execution Model                     | Accepted                           |
| **[005](adr/ADR-005_parse_dont_validate.md)**             | "Parse, Don't Validate" & Parser Guardrails           | Accepted                           |
| **[006](adr/ADR-006_dag_scheduler.md)**                   | DAG Scheduler vs Sequential Pipeline                  | Accepted (Sequential in v0.2.0)    |
| **[007](adr/ADR-007_tokio.md)**                           | Tokio as Async Runtime                                | Accepted                           |
| **[008](adr/ADR-008_storage.md)**                         | Maildir as Initial Storage Backend                    | Accepted (Hybrid SQLite in v0.2.0) |
| **[009](adr/ADR-009_toml.md)**                            | TOML as Configuration Format                          | Accepted                           |
| **[010](adr/ADR-010_serde.md)**                           | Serde for Serialization                               | Accepted                           |
| **[011](adr/ADR-011_rustls.md)**                          | rustls for Transport Layer Security                   | Accepted                           |
| **[012](adr/ADR-012_event_bus.md)**                       | In-Process Domain Event Bus                           | Accepted                           |
| **[013](adr/ADR-013_dns_resolver.md)**                    | Hickory DNS (`hickory-resolver`) for Async Resolution | Accepted                           |
| **[014](adr/ADR-014_error_handling.md)**                  | Strongly Typed Error Architecture                     | Accepted                           |
| **[015](adr/ADR-015_fail_closed_auth_and_open_relay.md)** | Fail-Closed Domain Auth & Open-Relay Prevention       | Accepted (v0.1.0)                  |
| **[016](adr/ADR-016_rfc3464_dsn_and_cross_process.md)**   | RFC 3464 DSNs & Cross-Process Notification Boundaries | Accepted (v0.1.0)                  |
| **[017](adr/ADR-017_sqlite_wal_and_tantivy_search.md)**   | Hybrid SQLite WAL Storage & Tantivy Search Projection | Accepted (v0.2.0)                  |
| **[018](adr/ADR-018_outbound_trust_psl_arc_and_batched_search.md)** | Outbound Trust, PSL, ARC, Auth-Results & Batched Search | Accepted (v0.3.0) |
| **[019](adr/ADR-019_imap4rev2_condstore_sieve_and_lmtp.md)** | IMAP4rev2, `CONDSTORE`/`QRESYNC`, Sieve & LMTP | Accepted (v0.4.0) |

---

## Root Governance Documents

- **[README.md](../README.md)** - Project overview, architecture topology, roadmap, CI gates.
- **[config.example.toml](../config.example.toml)** - Annotated starter configuration.
- **[GLOSSARY.md](../GLOSSARY.md)** - Normative Ubiquitous Language and RFC index.
- **[CONTRIBUTING.md](../CONTRIBUTING.md)** - Pre-code checklist, CI gates, PR workflow.
- **[SECURITY.md](../SECURITY.md)** - Vulnerability reporting, parser guardrails, secret hygiene.
- **[CHANGELOG.md](../CHANGELOG.md)** - Release history.
- **[CRATE_README_TEMPLATE.md](CRATE_README_TEMPLATE.md)** - Per-crate README contract template.
