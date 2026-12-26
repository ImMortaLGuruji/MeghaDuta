# Guided Reading Tracks

MeghaDūta is written as a **self-contained systems handbook**: every protocol grammar, RFC invariant, OS durability guarantee, cryptographic primitive, and Rust idiom used in the codebase is explained inside this repository so you do not have to juggle ten browser tabs.

Pick the track that matches your goal.

---

## Track 1: "I Want to Understand How Internet Email Works" (No Rust Required)

Estimated time: **6-8 hours** across 4 sessions.

| Session                       | Read                                                                                                                                                                           | Hands-On Exercise                                                                                            |
| :---------------------------- | :----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------- |
| **1. The Big Picture**        | [`01_understanding_email.md`](../01_understanding_email.md), [`02_history.md`](../02_history.md)                                                                               | Trace your own email headers from your inbox (find `Received:`, `Return-Path:`, `From:`, `DKIM-Signature:`). |
| **2. Wire Protocols**         | [`01_rfc5322_and_smtp_reference.md`](../deep_dives/01_rfc5322_and_smtp_reference.md), [`02_mime_and_encodings_deep_dive.md`](../deep_dives/02_mime_and_encodings_deep_dive.md) | [`lab_01_raw_smtp_and_framing.md`](../labs/lab_01_raw_smtp_and_framing.md)                                   |
| **3. Authentication & Trust** | [`03_spf_dkim_dmarc_arc_deep_dive.md`](../deep_dives/03_spf_dkim_dmarc_arc_deep_dive.md)                                                                                       | [`lab_02_spf_dkim_dmarc_audit.md`](../labs/lab_02_spf_dkim_dmarc_audit.md)                                   |
| **4. Retrieval & Bounces**    | [`04_imap_pop3_and_dsn_deep_dive.md`](../deep_dives/04_imap_pop3_and_dsn_deep_dive.md), [`08_wire_trace_cookbook.md`](../deep_dives/08_wire_trace_cookbook.md)                 | Compare IMAP vs POP3 commands in [`quickstart.md`](quickstart.md).                                           |

---

## Track 2: "I Am a Systems Engineer Learning Storage, Networking & Security"

Estimated time: **8-10 hours**.

1. [`05_posix_durability_and_storage.md`](../deep_dives/05_posix_durability_and_storage.md) - page cache, `fsync(2)`, `rename(2)`, parent directory sync, Maildir vs SQLite WAL vs Postgres.
2. [`06_tokio_tls_dns_and_crypto.md`](../deep_dives/06_tokio_tls_dns_and_crypto.md) - Tokio reactors, cancellation safety, TLS 1.2/1.3, Argon2id, constant-time equality, DNSSEC.
3. [`03_architecture.md`](../03_architecture.md) - trust boundaries, Two-Phase Ingress, decoupled lifecycles, parser bomb mitigations.
4. [`docs/adr/`](../adr/ADR-001_rust_language.md) - read `ADR-001` through `ADR-016` to see tradeoffs and rejected alternatives.
5. Labs: [`lab_03_crash_consistency_maildir.md`](../labs/lab_03_crash_consistency_maildir.md) and [`lab_04_mime_bomb_and_ssrf.md`](../labs/lab_04_mime_bomb_and_ssrf.md).

---

## Track 3: "I Want to Read and Contribute to MeghaDūta's Rust Code"

Estimated time: **5-6 hours**.

1. [`quickstart.md`](quickstart.md) - build and run all 4 daemons locally.
2. [`04_crates.md`](../04_crates.md) - 5-layer dependency constitution and crate contracts.
3. [`07_rust_idioms_and_code_walkthroughs.md`](../deep_dives/07_rust_idioms_and_code_walkthroughs.md) - line-by-line trace of inbound, worker, outbound, and access paths.
4. [`05_implementation.md`](../05_implementation.md) - quality gates, testing pyramid, and known shortcomings.
5. [`CONTRIBUTING.md`](../../CONTRIBUTING.md) + [`config_and_cli.md`](../reference/config_and_cli.md).
6. Hands-on: [`lab_05_build_custom_processor.md`](../labs/lab_05_build_custom_processor.md).

---

## Track 4: "Quick Reference While Coding or Debugging"

Bookmark these single-source lookup tables:

- [`rfc_digest.md`](../reference/rfc_digest.md) - every RFC implemented or planned, section-by-section.
- [`status_codes.md`](../reference/status_codes.md) - SMTP 3-digit + RFC 3463 enhanced status codes, IMAP responses, POP3 replies.
- [`config_and_cli.md`](../reference/config_and_cli.md) - every TOML key, `MEGHADUTA__*` env var, and CLI flag.
- [`08_wire_trace_cookbook.md`](../deep_dives/08_wire_trace_cookbook.md) - copy-pasteable wire dialogs.
- [`GLOSSARY.md`](../../GLOSSARY.md) - normative Ubiquitous Language definitions.
