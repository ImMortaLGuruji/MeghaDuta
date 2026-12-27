# Guided Reading Tracks

The MeghaDūta Handbook is designed as a single sequential **6-Part, 15-Chapter** book ([Master Table of Contents](../INDEX.md)). Every chapter connects smoothly into the next, so you can read straight from Chapter 1 to Chapter 15 - or pick the focused track matching your goal below.

---

## Track 1: Cover-to-Cover Email Internals (No Rust Required)

Estimated time: **6-8 hours**.

1. **[Ch 01 - Anatomy of Internet Email](../handbook/part1_foundations/ch01_anatomy_of_internet_email.md)**
2. **[Ch 02 - History & Protocol Evolution](../handbook/part1_foundations/ch02_history_and_protocol_evolution.md)**
3. **[Ch 03 - Message Format & SMTP](../handbook/part2_protocols/ch03_message_format_and_smtp.md)** -> [Lab 1](../labs/lab_01_raw_smtp_and_framing.md)
4. **[Ch 04 - MIME, Encodings & Parser Defense](../handbook/part2_protocols/ch04_mime_encodings_and_parser_defense.md)**
5. **[Ch 05 - Outbound Delivery, DNS & DSNs](../handbook/part2_protocols/ch05_outbound_delivery_dns_and_dsn.md)**
6. **[Ch 06 - IMAP4rev2, IDLE & POP3](../handbook/part2_protocols/ch06_imap_idle_and_pop3.md)**
7. **[Ch 08 - SPF, DKIM, DMARC & ARC](../handbook/part3_security/ch08_spf_dkim_dmarc_and_arc.md)** -> [Lab 2](../labs/lab_02_spf_dkim_dmarc_audit.md)
8. **[Ch 15 - Wire Traces (§15.1)](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)**

---

## Track 2: Systems Engineer (Storage, Security & Search)

Estimated time: **8-10 hours**.

1. **[Ch 07 - Transport Security, TLS & Secrets](../handbook/part3_security/ch07_transport_crypto_and_secrets.md)**
2. **[Ch 08 - SPF, DKIM, DMARC & ARC](../handbook/part3_security/ch08_spf_dkim_dmarc_and_arc.md)**
3. **[Ch 09 - POSIX Durability & Maildir++](../handbook/part4_storage/ch09_posix_durability_and_maildir.md)** -> [Lab 3](../labs/lab_03_crash_consistency_maildir.md)
4. **[Ch 10 - SQLite WAL & Connection Pooling](../handbook/part4_storage/ch10_sqlite_wal_and_connection_pooling.md)**
5. **[Ch 11 - Full-Text Search with Tantivy](../handbook/part4_storage/ch11_full_text_search_with_tantivy.md)** -> [Lab 6](../labs/lab_06_sqlite_wal_and_search_rebuild.md)
6. **[Lab 4 - MIME Bombs & SSRF](../labs/lab_04_mime_bomb_and_ssrf.md)**
7. **[ADRs 001-017](../adr/ADR-001_rust_language.md)**

---

## Track 3: Rust Contributor Track

Estimated time: **5-6 hours**.

1. **[Quickstart Guide](quickstart.md)** - build and run all 4 daemons locally.
2. **[Ch 12 - System Architecture & Decoupled Lifecycles](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)**
3. **[Ch 13 - Workspace Crates, Tokio Async & Lifecycle FSM](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)**
4. **[Ch 14 - Rust Idioms & End-to-End Code Walkthroughs](../handbook/part5_architecture/ch14_rust_idioms_and_code_walkthroughs.md)** -> [Lab 5](../labs/lab_05_build_custom_processor.md)
5. **[Ch 15 - Wire Traces, Testing, CI & Roadmap](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)**
6. **[CONTRIBUTING.md](../../CONTRIBUTING.md)** & **[Configuration & CLI Reference](../reference/config_and_cli.md)**

---

## Track 4: Quick Reference While Debugging

- **[RFC Digest](../reference/rfc_digest.md)** - 38 RFCs with exact status.
- **[Protocol Status Codes](../reference/status_codes.md)** - SMTP, RFC 3463, IMAP, POP3.
- **[Configuration & CLI Reference](../reference/config_and_cli.md)** - every TOML key, env var, and CLI flag.
- **[Ch 15 §15.1 Wire-Trace Cookbook](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)**
- **[GLOSSARY.md](../../GLOSSARY.md)** - normative Ubiquitous Language definitions.
