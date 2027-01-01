# Chapter 16 - Outbound Trust, DKIM Signing, PSL & ARC

> **Part VI: Verification, Operations & Evolution**  
> **Previous:** [Chapter 15 - Wire Traces, Testing, CI & Roadmap](ch15_wire_traces_testing_ci_and_roadmap.md) | **Next:** [Chapter 17 - Deep IMAP Synchronization, Sieve & LMTP](ch17_deep_imap_sieve_and_lmtp.md)

Receiving email safely is only half of running a trustworthy mail server. The moment your users click **Send** to an external recipient at Gmail, Outlook, or Fastmail, the roles reverse: **you** must prove your domain's identity, negotiate encrypted transport, survive forwarding hops without breaking DMARC, normalize internationalized addresses safely, and publish accurate aggregate reports for domains you receive from.

This chapter walks through every outbound trust and federation-auth capability introduced in **`v0.3.0`**, explaining both the underlying RFC mechanics and MeghaDūta's exact Rust implementation.

---

## 16.1 Opportunistic Outbound `STARTTLS` & Telemetry (RFC 3207)

When `worker` delivers outbound mail via `OutboundRelayEngine` (`mail/meghaduta-delivery/src/relay.rs`), it performs a full RFC 3207 negotiation against each resolved MX target:

```mermaid
sequenceDiagram
    participant W as OutboundRelayEngine (worker)
    participant MX as Remote MX (Port 25)

    W->>MX: TCP Connect
    MX-->>W: 220 mx.remote.example ESMTP
    W->>MX: EHLO mx1.meghaduta.dev
    MX-->>W: 250-STARTTLS / 250 SMTPUTF8
    W->>MX: STARTTLS
    MX-->>W: 220 2.0.0 Ready to start TLS
    Note over W,MX: TLS 1.2/1.3 handshake (SNI = mx.remote.example, webpki-roots)
    W->>MX: EHLO mx1.meghaduta.dev (state reset per RFC 3207)
    MX-->>W: 250-mx.remote.example / 250 SMTPUTF8
    W->>MX: MAIL FROM:<alice@meghaduta.dev>
    W->>MX: RCPT TO:<bob@remote.example>
    W->>MX: DATA (DKIM-signed payload)
    MX-->>W: 250 2.0.0 Queued [tls=TLSv1_3 cipher=...]
```

Two strict invariants govern `OutboundTlsPolicy`:

1. **No silent downgrade after `220 Ready`:** If the peer advertises `STARTTLS` and replies `220`, a failed handshake returns `DeliveryError::TransientFailure` instead of falling back to plaintext. That prevents active MITM attackers from resetting the TLS handshake to force cleartext delivery.
2. **Opportunistic vs. strict policy:** When `outbound.require_tls = false` (default), servers that do not advertise `STARTTLS` still receive mail over plaintext so delivery remains interoperable. Setting `outbound.require_tls = true` rejects plaintext-only peers with `RelayOutcome::TransientFailure`.

Every TLS delivery records `TlsSessionInfo { protocol_version, cipher_suite, server_name }` on `RelayOutcome::Delivered`, which `DeliveryService` logs and persists inside `last_smtp_response`.

---

## 16.2 Dual RSA-SHA256 / Ed25519 DKIM Signing & Rotation

`DkimSigner` (`mail/meghaduta-domain/src/dkim_signer.rs`) signs outbound messages using `ring` with **zero `unsafe` code**:

- **Zeroized key material:** PKCS#8 private key bytes are validated immediately at load time and wrapped in `secrecy::SecretBox<Vec<u8>>`. Its `Debug` implementation prints `[REDACTED]`.
- **`relaxed/relaxed` canonicalization:** Reuses the exact canonicalization helpers from `dkim_crypto.rs` that power `RingDkimVerifier`, guaranteeing round-trip parity between signer and verifier.
- **Dual-selector rotation:** `sign_and_prepend_all()` accepts `&[Arc<DkimSigner>]`. Operators typically run both an `rsa-sha256` selector (universal legacy verifier compatibility) and an `ed25519-sha256` selector (compact, fast, modern cryptography). During key rotation, publish the new DNS TXT record first, add the second entry to `[[dkim.keys]]`, wait for TTL expiry, and then retire the old selector.

```toml
[[dkim.keys]]
domain = "meghaduta.dev"
selector = "rsa2026"
algorithm = "rsa-sha256"
key_path = "/etc/meghaduta/dkim/rsa2026.pem"

[[dkim.keys]]
domain = "meghaduta.dev"
selector = "ed2026"
algorithm = "ed25519-sha256"
key_path = "/etc/meghaduta/dkim/ed2026.pem"
```

---

## 16.3 Real Public Suffix List (PSL) for DMARC Alignment

In `v0.2.0`, `organizational_domain()` used a simplified two-label heuristic (`a.b.c` -> `b.c`). That fails catastrophically on multi-label public suffixes and shared hosting domains:

| Sender / Subdomain | 2-Label Heuristic (Broken) | Real PSL (`psl` crate) |
| :--- | :--- | :--- |
| `mail.bbc.co.uk` | `co.uk` (WRONG: matches `evil.co.uk`!) | `bbc.co.uk` |
| `sub.dept.gov.in` | `gov.in` (WRONG!) | `dept.gov.in` |
| `alerts.example.com.au` | `com.au` (WRONG!) | `example.com.au` |
| `alice.github.io` | `github.io` (WRONG: matches `bob.github.io`!) | `alice.github.io` |

In `v0.3.0`, `organizational_domain()` (`mail/meghaduta-domain/src/auth_processors.rs`) uses the embedded, zero-allocation Mozilla Public Suffix List via the `psl` crate. Both ICANN suffixes (`.co.uk`, `.gov.in`, `.com.au`) and private suffixes (`github.io`) align strictly according to RFC 7489 section 3.2.

---

## 16.4 Boundary `Authentication-Results` (RFC 8601)

A classic email spoofing trick is for an attacker to inject a fake header claiming the receiver's own server already verified DKIM:

```text
Authentication-Results: mx1.meghaduta.dev; dkim=pass header.d=bank.example
```

At the Port 25 MX boundary (`SmtpListenerMode::Relay`), MeghaDūta calls `prepend_auth_results()` (`mail/meghaduta-domain/src/auth_results.rs`):

1. `strip_forged_auth_results()` scans the message headers (including folded continuation lines) and removes any pre-existing `Authentication-Results` header whose `authserv-id` matches our own hostname (case-insensitive).
2. Headers stamped by *other* trusted upstream relays (e.g., `trusted.upstream.org`) are preserved untouched.
3. Our freshly computed authoritative `Authentication-Results: <hostname>; spf=...; dkim=...; dmarc=...; arc=...` header is prepended at the top before `MailRepository::store()`.

---

## 16.5 Authenticated Received Chain (ARC, RFC 8617)

Mailing lists and auto-forwarders frequently break SPF (changing the connecting IP) and DKIM (adding a `[list]` Subject prefix or footer). **ARC** preserves the original authentication chain across hops using three cryptographically linked headers per instance `i=1..N` (`MAX_ARC_INSTANCE = 50`):

```mermaid
flowchart LR
    H0["Original Sender\nSPF/DKIM pass"]
    H1["Hop 1 (Relay)\nARC i=1, cv=none\nAAR + AMS + AS"]
    H2["Hop 2 (Mailing List)\nARC i=2, cv=pass\nAAR + AMS + AS"]
    R["Receiver (ArcValidator)\nVerify seals 1..N\n+ latest AMS bh=/b="]

    H0 --> H1 --> H2 --> R
```

`mail/meghaduta-domain/src/arc.rs` provides both `ArcValidator` (contiguous numbering `1..=N`, `cv=none` at `i=1`, `cv=pass` for `i>1`, `ARC-Seal` chain verification, latest `ARC-Message-Signature` body-hash and header verification) and `ArcSealer` (RSA-SHA256 / Ed25519 sealing using `SecretBox`-protected PKCS#8 keys).

---

## 16.6 DMARC Aggregate (`rua`) & Forensic (`ruf`) Reporting

`mail/meghaduta-domain/src/dmarc_report.rs` implements RFC 7489 reporting primitives:

- `DmarcReportCollector`: thread-safe, memory-bounded (`max_buckets`) aggregator counting `(source_ip, disposition, dkim_result, spf_result, header_from, envelope_from, dkim_domain)` observations.
- `DmarcAggregateReport::to_xml()`: emits RFC 7489 Appendix C `<feedback>` XML with strict entity escaping (`&`, `<`, `>`, `"`, `'`) to neutralize XML injection from untrusted header domains.
- `DmarcAggregateReport::to_gzip_xml()`: compresses reports using pure-Rust `flate2` (`miniz_oxide`) under the standard filename `<org>!<domain>!<begin>!<end>.xml.gz`.
- `build_forensic_report()`: formats ARF-style `Feedback-Type: auth-failure` reports for `ruf=` diagnostics.

---

## 16.7 Full `SMTPUTF8` (RFC 6532) & IDNA Normalization

When a client sends `MAIL FROM:<josé@bücher.example> SMTPUTF8`:

1. `SmtpCommand::parse_with_utf8()` enables `EmailAddress::parse_smtputf8()` for both `MAIL FROM` and subsequent `RCPT TO` commands in that transaction.
2. The local-part allows valid UTF-8 characters while still forbidding control chars, whitespace, path/delimiter characters (`@ < > / \ " , ;`), and leading/trailing/consecutive dots.
3. The domain part is normalized to ASCII punycode via UTS #46 (`idna::domain_to_ascii`), so `bücher.example` becomes `xn--bcher-kva.example`.
4. `EmailAddress::is_mixed_script_homograph()` flags local-parts mixing ASCII Latin with Cyrillic or Greek letters so `smtpd` emits a structured phishing-risk warning.
5. On outbound relay, `OutboundRelayEngine` forwards the `SMTPUTF8` parameter automatically if the address is non-ASCII and the remote MX advertises `SMTPUTF8`.

---

## 16.8 Batched Tantivy Commits (`CommitPolicy`)

In `v0.2.0`, every `TantivySearchIndex::index_document()` triggered an immediate `writer.commit()` and `reader.reload()`. While ideal for deterministic tests, frequent commits create tiny segments and unnecessary `fsync` overhead under burst ingress.

In `v0.3.0`, `mail/meghaduta-search` introduces `CommitPolicy`:

- **`CommitPolicy::Immediate`** (default for tests): commits and reloads on every write.
- **`CommitPolicy::Batched { max_docs, max_interval }`** (configured via `storage.search_commit_max_docs = 100` and `storage.search_commit_interval_secs = 5` in `worker`): buffers mutations in RAM, auto-commits when `max_docs` accumulates, runs a background timer via `spawn_flush_task()`, and calls an explicit `flush()` during graceful shutdown.

Because Tantivy remains strictly non-authoritative, crashing before a batched flush never loses mail: canonical Maildir++/SQLite storage already holds the message and `meghaduta-cli search-rebuild` restores any missing search documents.

---

## Where We Go Next

Practice generating and rotating dual RSA/Ed25519 DKIM keys and verifying an ARC chain in **[Lab 7 - DKIM Key Rotation & ARC](../../labs/lab_07_dkim_key_rotation_and_arc.md)**, or review the architectural trade-offs in **[ADR-018](../../adr/ADR-018_outbound_trust_psl_arc_and_batched_search.md)**.
