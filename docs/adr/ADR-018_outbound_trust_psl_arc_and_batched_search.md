# ADR-018: Outbound Trust, Embedded PSL, ARC, Boundary Auth-Results & Batched Search Commits

- **Status:** Accepted (`v0.3.0`)
- **Date:** 2026-12-27
- **Deciders:** MeghaDūta Core Architecture

## Context

`v0.2.0` established durable SQLite WAL storage, Tantivy full-text search, SHA-256 blob deduplication, recursive SPF, and cryptographic DKIM verification. Moving toward real-world internet federation (`v0.3.0`) exposed eight concrete gaps:

1. Outbound SMTP relay transmitted plaintext only, with no RFC 3207 `STARTTLS` upgrade or TLS telemetry.
2. No outbound DKIM signing existed, so mail sent by MeghaDūta could not pass DMARC at external receivers.
3. `organizational_domain()` used a 2-label heuristic that misclassified `.co.uk`, `.com.au`, `.gov.in`, and `github.io`.
4. Port 25 ingress did not strip forged `Authentication-Results` headers claiming our own `authserv-id`.
5. No ARC (RFC 8617) validation or sealing existed for forwarded/mailing-list messages.
6. No RFC 7489 DMARC aggregate (`rua`) or forensic (`ruf`) report generation existed.
7. `SMTPUTF8` was advertised in `EHLO` but `EmailAddress::parse` only accepted ASCII domains and local-parts.
8. `TantivySearchIndex` committed and reloaded on every document write, amplifying segment churn under load.

## Decision

1. **Opportunistic/Strict Outbound `STARTTLS` (`mail/meghaduta-delivery`):** Use `rustls` + `tokio-rustls` + `webpki-roots` (deterministic, portable root store independent of host `/etc/ssl/certs`), re-issue `EHLO` after TLS upgrade per RFC 3207 section 4.2, refuse silent plaintext fallback after `220 Ready`, expose `require_tls`, and capture `TlsSessionInfo` (`protocol_version`, `cipher_suite`, `server_name`).
2. **Dual RSA-SHA256 / Ed25519 DKIM Signer (`mail/meghaduta-domain/src/dkim_signer.rs`):** Use `ring` with PKCS#8 private keys stored in zeroized `secrecy::SecretBox<Vec<u8>>`, `relaxed/relaxed` canonicalization shared with `RingDkimVerifier`, and multi-signer `sign_and_prepend_all()` for zero-downtime key rotation.
3. **Embedded Static PSL (`psl` crate):** Replace the 2-label heuristic with the zero-allocation compiled Mozilla Public Suffix List (`MIT OR Apache-2.0`).
4. **RFC 8601 Boundary Integrity (`mail/meghaduta-domain/src/auth_results.rs` + `meghaduta-smtp`):** Strip incoming `Authentication-Results` headers matching our `authserv-id` (including folded lines) on Port 25 relay ingress and prepend our freshly evaluated header.
5. **ARC (RFC 8617) (`mail/meghaduta-domain/src/arc.rs`):** Validate contiguous chains `1..=N` (`MAX_ARC_INSTANCE = 50`) and seal hops with RSA-SHA256 or Ed25519 via `ring`.
6. **DMARC Reporting (`mail/meghaduta-domain/src/dmarc_report.rs`):** Bounded `DmarcReportCollector`, strictly XML-escaped `<feedback>` generation, pure-Rust `flate2` (`miniz_oxide`) gzip compression, and ARF-style forensic report formatting.
7. **Full `SMTPUTF8` + IDNA (`mail/meghaduta-domain/src/value_objects.rs` + `meghaduta-smtp`):** Parse UTF-8 local-parts when `SMTPUTF8` is negotiated, normalize domains via `idna::domain_to_ascii`, and warn on mixed-script Latin+Cyrillic/Greek homographs.
8. **Batched Tantivy Commits (`mail/meghaduta-search`):** Introduce `CommitPolicy::Immediate` (default for deterministic tests) and `CommitPolicy::Batched { max_docs, max_interval }` with `spawn_flush_task()` and explicit shutdown `flush()`.

## Consequences

- **Positive:** Outbound mail can negotiate TLS 1.2/1.3, carry dual RSA+Ed25519 DKIM signatures, align accurately under the full PSL, preserve forwarding trust with ARC, reject spoofed `Authentication-Results`, and index high-rate bursts with fewer Tantivy segments.
- **Dependencies added:** `psl = "2"`, `flate2 = "1"` (`rust_backend`), `idna = "1"` (already in `Cargo.lock`), `webpki-roots = "1"` (`CDLA-Permissive-2.0` added to `deny.toml`), and dev-only `rcgen = "0.13"`.
- **Negative / Follow-up:** Full `DmarcProcessor` integration emitting per-method `Spf`/`Dkim`/`Dmarc`/`Arc` tuples directly into `SmtpSession` and scheduled `rua`/`ruf` queue emission, plus live MTA-STS/DANE enforcement, are slated for follow-up releases (`v0.4.0`/`v0.5.0`).
