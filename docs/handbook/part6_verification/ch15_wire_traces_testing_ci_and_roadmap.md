# Chapter 15 - Wire Traces, Testing, CI & Roadmap

> **Part VI: Verification, Operations & Evolution**  
> **Previous:** [Chapter 14 - Rust Idioms & End-to-End Code Walkthroughs](../part5_architecture/ch14_rust_idioms_and_code_walkthroughs.md) | **Next:** [Chapter 16 - Outbound Trust, DKIM Signing, PSL & ARC](ch16_outbound_trust_dkim_signing_and_arc.md)

Theory only matters when bytes behave correctly on the wire and automated gates catch regressions before code ever merges. This final chapter presents **byte-accurate annotated wire traces** for every protocol MeghaDūta speaks, our **4-tier testing pyramid**, the **5 automated CI quality gates**, and the **evolutionary roadmap from `v0.1.0` through `v1.0.0`**.

---

## 15.1 Annotated Wire-Trace Cookbook

### Trace 1: Inbound SMTP Relay (Port 25) with Dot-Stuffing

```text
S: 220 mx1.meghaduta.dev ESMTP MeghaDuta\r\n
C: EHLO relay.example.org\r\n
S: 250-mx1.meghaduta.dev greets you\r\n
S: 250-SIZE 36700160\r\n
S: 250-8BITMIME\r\n
S: 250-STARTTLS\r\n
S: 250 SMTPUTF8\r\n
C: MAIL FROM:<alice@example.org>\r\n
S: 250 2.1.0 Sender OK\r\n
C: RCPT TO:<bob@meghaduta.dev>\r\n
S: 250 2.1.5 Recipient OK\r\n
C: DATA\r\n
S: 354 Start mail input; end with <CRLF>.<CRLF>\r\n
C: From: alice@example.org\r\n
C: To: bob@meghaduta.dev\r\n
C: Subject: Dot-stuffing example\r\n
C: \r\n
C: First line.\r\n
C: ..This started with a literal dot.\r\n   <-- Unstuffed to ".This started..."
C: . \r\n                                   <-- Space after dot = literal line!
C: .\r\n                                    <-- Exact ".\r\n" terminates DATA
S: 250 2.0.0 OK queued <mail_id>\r\n        <-- Emitted ONLY after payload fsync + queue commit
C: QUIT\r\n
S: 221 2.0.0 Bye\r\n
```

### Trace 2: Authenticated Submission (Port 587 `STARTTLS` + `AUTH PLAIN`)

```text
S: 220 mx1.meghaduta.dev ESMTP MeghaDuta\r\n
C: EHLO laptop.example.org\r\n
S: 250-mx1.meghaduta.dev greets you\r\n
S: 250-STARTTLS\r\n                         <-- Notice AUTH is NOT advertised in cleartext!
S: 250 SMTPUTF8\r\n
C: STARTTLS\r\n
S: 220 2.0.0 Ready to start TLS\r\n
[... TLS 1.3 handshake completes ...]
C: EHLO laptop.example.org\r\n              <-- State reset per RFC 3207 §4.2
S: 250-mx1.meghaduta.dev greets you\r\n
S: 250-AUTH PLAIN LOGIN\r\n                 <-- Now advertised inside encrypted tunnel
S: 250 SMTPUTF8\r\n
C: AUTH PLAIN AGFsaWNlAHNlY3JldA==\r\n      <-- Base64("\0alice\0secret")
S: 235 2.7.0 Authentication successful\r\n
C: MAIL FROM:<alice@meghaduta.dev>\r\n
S: 250 2.1.0 Sender OK\r\n
C: RCPT TO:<external@remote.example>\r\n    <-- Allowed because session is authenticated!
S: 250 2.1.5 Recipient OK\r\n
```

### Trace 3: Security Rejections (Open Relay, Smuggling, DMARC)

```text
# 3a. Open-relay denial on unauthenticated Port 25
C: RCPT TO:<victim@other-domain.example>\r\n
S: 550 5.7.1 Relaying denied\r\n

# 3b. SMTP smuggling bare-<LF> rejection
C: DATA\r\n
S: 354 Start mail input; end with <CRLF>.<CRLF>\r\n
C: hello\n.\n
S: 500 5.5.2 Syntax error: bare LF not allowed\r\n

# 3c. DMARC p=reject in-band (zero backscatter!)
C: From: ceo@bank.example\r\n
C: DKIM-Signature: v=1; a=rsa-sha256; d=bank.example; s=s1; bh=fake; b=fake\r\n
C: \r\n
C: Urgent wire transfer\r\n
C: .\r\n
S: 550 5.7.1 DMARC policy reject for bank.example\r\n

# 3d. Fail-closed queue outage (never silent mail loss!)
S: 451 4.3.0 Temporary queue failure\r\n
```

### Trace 4: IMAP4rev2 Full Session (`v0.2.0`)

```text
S: * OK [CAPABILITY IMAP4rev2 IDLE] imap.meghaduta.dev MeghaDuta IMAP4rev2\r\n
C: A1 LOGIN alice secret\r\n
S: A1 OK LOGIN completed\r\n
C: A2 SELECT INBOX\r\n
S: * 2 EXISTS\r\n
S: * FLAGS (\Seen \Answered \Flagged \Deleted \Draft)\r\n
S: * OK [UIDVALIDITY 1]\r\n
S: * OK [UIDNEXT 3]\r\n
S: A2 OK [READ-WRITE] SELECT completed\r\n
C: A3 SEARCH SUBJECT "WAL Search"\r\n          <-- Tantivy BM25 query intersected with live refs
S: * SEARCH 1\r\n
S: A3 OK SEARCH completed\r\n
C: A4 SEARCH SINCE 01-Jan-2026\r\n              <-- RFC 9051 date predicate
S: * SEARCH 1 2\r\n
S: A4 OK SEARCH completed\r\n
C: A5 FETCH 1 (BODY.PEEK[]<0.16>)\r\n          <-- Partial fetch; does NOT set \Seen!
S: * 1 FETCH (UID 1 FLAGS () BODY[]<0> {16}\r\n
S: From: bob@exampl)\r\n
S: A5 OK FETCH completed\r\n
C: A6 STORE 1 +FLAGS.SILENT (\Deleted)\r\n     <-- .SILENT suppresses untagged FETCH
S: A6 OK STORE completed\r\n
C: A7 EXPUNGE\r\n                               <-- Exact decremented seq numbers
S: * 1 EXPUNGE\r\n
S: A7 OK EXPUNGE completed\r\n
C: A8 IDLE\r\n
S: + idling\r\n
S: * 2 EXISTS\r\n                               <-- EventBus push OR 2s cross-process poll
C: DONE\r\n
S: A8 OK IDLE terminated\r\n
C: A9 LOGOUT\r\n
S: * BYE MeghaDuta IMAP4rev2 logging out\r\n
S: A9 OK LOGOUT completed\r\n
```

### Trace 5: POP3 Full Session & Distributed Lock Contention

```text
S: +OK pop3.meghaduta.dev MeghaDuta POP3 server ready\r\n
C: USER alice\r\n
S: +OK User accepted\r\n
C: PASS secret\r\n
S: +OK Mailbox locked (2 messages)\r\n          <-- Acquired SQLite pop3_locks lease
# Meanwhile, a second pop3d process tries USER alice / PASS secret:
# S: -ERR [IN-USE] Mailbox locked by another POP3 session\r\n
C: STAT\r\n
S: +OK 2 512\r\n
C: RETR 1\r\n
S: +OK 256 octets\r\n
S: From: bob@example.org\r\n
S: ..dot-stuffed body line\r\n
S: .\r\n
C: DELE 1\r\n
S: +OK Message 1 marked for deletion\r\n        <-- Deferred until QUIT!
C: QUIT\r\n
S: +OK pop3.meghaduta.dev POP3 server signing off\r\n  <-- Expunged + lease released
```

---

## 15.2 The 4-Tier Testing Pyramid

```mermaid
flowchart TB
    T4["Tier 4: RFC Compliance & Fuzzing\n(MIME fuzz targets, smuggling edge cases, external MTAs)"]
    T3["Tier 3: Real-TCP End-to-End Integration\n(e2e_full_stack.rs [Maildir], e2e_sqlite_search.rs [SQLite+Tantivy])"]
    T2["Tier 2: Repository & Lock Behavior Tests\n(Maildir++ vs SQLite WAL parity, stale-lease recovery, blob dedup)"]
    T1["Tier 1: Deterministic Unit Tests\n(Value objects, Base64/QP, Ed25519 DKIM, recursive SPF, DMARC, codecs)"]

    T4 --> T3 --> T2 --> T1
```

- **Tier 1 (Deterministic):** Zero real network sockets, zero external DNS, zero wall-clock flakiness (`StaticDns`, `RichDns`, in-memory SQLite, RAM Tantivy).
- **Tier 2 (Storage Parity):** Both `meghaduta-storage-maildir` and `meghaduta-storage-sqlite` verify identical invariants: monotonic UIDs, path-traversal rejection, stale-lease reclamation, wrong-worker rejection, WAL persistence across reopen, and SHA-256 deduplication.
- **Tier 3 (Real-TCP E2E):** Spawns live loopback listeners (`127.0.0.1:0`), transmits raw SMTP/IMAP/POP3 commands over TCP, drives the queue + MIME parser + storage + Tantivy index, and verifies round-trip integrity.
- **Tier 4 (Compliance & Fuzzing):** Continuous boundary testing for 1,000-octet lines, bare `<LF>`/`<CR>`/`NUL`, 11-level MIME bombs, and 1,001-part bombs.

---

## 15.3 The 5 Automated CI Quality Gates

Every push and pull request runs `.github/workflows/ci.yml`:

```mermaid
flowchart LR
    PR["Push / PR"]
    G1["Gate 1\ncargo fmt --check"]
    G2["Gate 2\ncargo clippy -D warnings"]
    G3["Gate 3\nRUSTFLAGS='-D warnings'\ncargo test --workspace"]
    G4["Gate 4\nRUSTDOCFLAGS='-D warnings'\ncargo doc --no-deps"]
    G5["Gate 5\ncargo audit &\ncargo deny check"]
    OK["CI Green"]

    PR --> G1 --> G2 --> G3 --> G4 --> G5 --> OK
```

| Gate  | Command                                                      | Enforces                                                                        |
| :---: | :----------------------------------------------------------- | :------------------------------------------------------------------------------ |
| **1** | `cargo fmt --all -- --check`                                 | Consistent rustfmt style                                                        |
| **2** | `cargo clippy --workspace --all-targets -- -D warnings`      | Zero lints, zero `unwrap()`/`expect()`, `unsafe_code = "forbid"`                |
| **3** | `RUSTFLAGS="-D warnings" cargo test --workspace`             | All **70 tests** green with zero warnings                                       |
| **4** | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps` | Complete docstrings & zero broken rustdoc links                                 |
| **5** | `cargo audit` & `cargo deny check`                           | Zero RustSec advisories, allowed licenses (`deny.toml`), no crates.io wildcards |

> **Workspace `deny.toml` Note:** `allow-wildcard-paths = true` paired with `publish = false` in `[workspace.package]` permits internal `{ path = "..." }` workspace crates while keeping `wildcards = "deny"` strict for all crates.io dependencies.

---

## 15.4 Evolutionary Roadmap & Exit Status

```mermaid
flowchart LR
    P1["v0.1.0 MVP [DONE]\n27 crates, SMTP/IMAP/POP3,\nMaildir++, fail-closed auth,\nRFC 3464 DSNs"]
    P2["v0.2.0 [DONE]\nSQLite WAL v2 + reader pool,\nSHA-256 blob dedup, Tantivy,\nRingDkimVerifier + recursive SPF,\ncross-process IDLE & POP3 locks"]
    P3["v0.3.0 [DONE]\nOutbound TLS, DKIM Sign,\nPSL, ARC, Auth-Results"]
    P4["v0.4.0 [DONE]\nFull IMAP4rev2, imaptest,\nSieve, LMTP, POP3 STLS/TOP"]
    P5["v0.5.0\nACME, DANE, MTA-STS,\nRate Limits, MFA/OIDC,\nseccomp/landlock, SBOM"]
    P6["v0.6.0\nPostgres, S3 + GC,\nDagScheduler, Hot Reload,\nBackup/Restore"]
    P7["v0.7.0\nWasm/Sidecar Plugins,\nOTel/Prometheus,\nDoctor CLI, Quotas"]
    P8["v0.8.0\nFuzz (100M+), Smuggling,\n10k IDLE, Chaos/dm-flakey,\n72h Soak"]
    P9["v0.9.0-rc\n3rd-Party Audit +\n90-Day Dogfood"]
    P10["v1.0.0 GA\nSigned LTS +\nFull Textbook"]

    P1 --> P2 --> P3 --> P4 --> P5 --> P6 --> P7 --> P8 --> P9 --> P10
```

### `v0.2.0` Exit Criteria Checklist (All Complete)

| Criterion                                                                                             |  Status  |
| :---------------------------------------------------------------------------------------------------- | :------: |
| SQLite WAL metadata, mailbox, queue & delivery adapter (schema `v2`)                                  | **Done** |
| Bounded connection pooling (1 writer + 4 round-robin readers)                                         | **Done** |
| Content-addressed SHA-256 attachment deduplication (`FilesystemBlobStore` + `attachment_blobs`)       | **Done** |
| Full RSA-SHA256 / Ed25519 DKIM (`RingDkimVerifier`) & recursive SPF (`include:`/`a`/`mx`/`redirect=`) | **Done** |
| Rebuildable Tantivy full-text search projection (`search-rebuild` / `search-query`)                   | **Done** |
| Cross-process `IDLE` wakeup (`worker` -> `imapd` watermark polling)                                   | **Done** |
| Cross-process POP3 locking (`SqliteMailboxLockRepository` / `pop3_locks`)                             | **Done** |
| Expanded IMAP `SEARCH` (text + date + size) & `FETCH` (`HEADER`, partials, `BODYSTRUCTURE`)           | **Done** |
| E2E TCP test suite & all 5 CI gates green (70 passed, 0 failed)                                       | **Done** |

### `v0.3.0` Exit Criteria Checklist

| Criterion | Status |
| :--- | :---: |
| Outbound opportunistic & per-domain `STARTTLS` + TLS version/cipher/cert SHA-256 telemetry | **Done** |
| Dual RSA-SHA256 (2048-bit+) & Ed25519 DKIM signing (`SecretBox` + `zeroize`, selector rotation) | **Done** |
| Embedded Mozilla Public Suffix List (PSL) with 100+ multi-label suffix edge-case tests | **Done** |
| RFC 8601 `Authentication-Results` boundary stripping & full per-method `spf`/`dkim`/`dmarc`/`arc` verdicts | **Done** |
| RFC 8617 ARC validation (wired in `smtpd`) & sealing (3-hop, gap, `cv=`, tamper tests) | **Done** |
| DMARC aggregate (`rua`) XML/gzip/RFC 5322 builders, rate limiter & forensic (`ruf`) builder | **Done** |
| Full `SMTPUTF8` (RFC 6532), IDNA punycode normalization & mixed-script homograph warnings | **Done** |
| `BDAT`/`CHUNKING` explicitly disabled & documented (anti-smuggling posture) | **Done** |
| Batched Tantivy commits (`CommitPolicy::Batched`, timer flush, shutdown flush) | **Done** |
| Handbook Chapter 16, Lab 7, and ADR-018 | **Done** |
| Live external deliverability test (Gmail/Outlook/Fastmail/`mail-tester.com` with SPF+DKIM+DMARC+TLS 1.3) | **Manual (requires public domain + DNS + Port 25)** |

### `v0.4.0` Exit Criteria Checklist

| Criterion | Status |
| :--- | :---: |
| IMAP4rev2 folder & message mutations (`CREATE`, `DELETE`, `RENAME`, `SUBSCRIBE`, `LIST` wildcards, `STATUS`, `APPEND`, `COPY`, `MOVE`, `UID EXPUNGE`) | **Done** |
| Recursive `MimeTree`-backed `BODYSTRUCTURE`, `ENVELOPE`, `INTERNALDATE`, and section fetches (`BODY[1.2]`, `HEADER.FIELDS`) | **Done** |
| Full boolean `SEARCH` AST (`AND`, `OR`, `NOT`, parentheses, `HEADER`, flags, `UID`, `MODSEQ`) | **Done** |
| `NAMESPACE` (RFC 2342), `SPECIAL-USE` (RFC 6154), `CONDSTORE`/`QRESYNC` (`MODSEQ`, `HIGHESTMODSEQ`, `VANISHED`) | **Done** |
| POP3 `STLS` (RFC 2595), `TOP` (RFC 1939), and plaintext `USER`/`PASS` refusal | **Done** |
| Sandboxed Sieve (RFC 5228) & Vacation loop guards (RFC 5230) wired into `worker` | **Done** |
| Optional LMTP (RFC 2033) server session with per-recipient status replies | **Done** |
| Handbook Chapter 17, Lab 8, and ADR-019 | **Done** |
| Live Dovecot `imaptest` (`clients=2 secs=10`, 0 errors / 336 cmds) & `mutt` IMAPS (`rc=0`) | **Done (Docker)** |
| GUI MUA matrix (Thunderbird, Apple Mail, K-9 Mail) | **Manual (Lab 8)** |

---

## 15.5 Production-Readiness Roadmap (`v0.3.0` to `v1.0.0`)

Each release pairs hard engineering & security gates with matching educational textbook chapters and labs so learners watch a clean educational mail server earn real-world production trust.

| Release | Theme & Key Deliverables | Exit Gate |
| :--- | :--- | :--- |
| **`v0.3.0`** | **Outbound Trust & Federation Auth:** Opportunistic outbound `STARTTLS`, dual RSA/Ed25519 DKIM signing, real Public Suffix List (PSL) for DMARC, `Authentication-Results` (RFC 8601), ARC (RFC 8617), DMARC `rua`/`ruf` reports, full `SMTPUTF8` (RFC 6532), batched Tantivy commits. | Gmail/Outlook/Fastmail deliverability passes SPF+DKIM+DMARC+TLS 1.3; zero `Authentication-Results` spoofing. |
| **`v0.4.0`** | **Protocol Completeness & Interop:** Full IMAP4rev2 (`CREATE`, `DELETE`, `RENAME`, `STATUS`, `APPEND`, `COPY`, `MOVE`, `NAMESPACE`, `SPECIAL-USE`, `CONDSTORE`/`QRESYNC`), recursive multipart `BODYSTRUCTURE`, full boolean `SEARCH` AST, POP3 `STLS`/`TOP`, Sieve (RFC 5228), optional LMTP (RFC 2033). | Dovecot `imaptest` clean; verified sync on Thunderbird, Apple Mail, K-9 Mail, mutt. |
| **`v0.5.0`** | **Defense-in-Depth & Supply Chain:** ACME (RFC 8555), DANE (RFC 7672), MTA-STS (RFC 8461), TLS-RPT (RFC 8460), token-bucket rate limits & auto-ban, DNSBL/greylisting, app passwords & OAuth2/OIDC, Linux `seccomp-bpf` + `landlock` + socket activation, optional encryption at rest, append-only admin audit log, reproducible builds + CycloneDX SBOM + SLSA provenance + signed artifacts. | Zero high/medium internal STRIDE findings; daemons pass under `NoNewPrivileges=true` & read-only rootfs; DANE/MTA-STS verified live. |
| **`v0.6.0`** | **Clustered Scale, HA & Data Lifecycle:** `meghaduta-storage-postgres` (`SKIP LOCKED` + `LISTEN/NOTIFY` cross-node `IDLE`), S3-compatible `BlobStore` + ref-counted mark-and-sweep GC, parallel `DagScheduler` (`tokio::JoinSet`), `SIGHUP` zero-downtime hot reload, quotas/retention, migration + verified `backup`/`restore` CLI. | Multi-node cluster survives killing any daemon node with zero lost/duplicated mail; full backup/restore round-trip passes CI. |
| **`v0.7.0`** | **Sandboxed Plugins & Observability:** `wasmtime` Wasm Component Model plugins (fuel/memory caps, zero ambient I/O) + Unix-socket/gRPC sidecars (ClamAV, Rspamd), Prometheus `/metrics` + OpenTelemetry W3C tracing + Grafana dashboards/alerts, `meghaduta-cli doctor` & queue triage commands. | Crashing/looping Wasm plugin isolated from core daemons; `doctor` catches 10+ deliberate misconfigurations. |
| **`v0.8.0`** | **Fuzzing, Torture, Stress, Chaos & Soak:** `cargo-fuzz` (100M+ runs on codecs, MIME, DKIM ASN.1, SPF, Sieve), SMTP smuggling matrix vs Postfix/Exim/Stalwart, 10k concurrent `IDLE` + 1k msg/s burst + 35 MiB storms + Slowloris + 8-process contention, `SIGKILL`/`dm-flakey`/`ENOSPC`/DNS-blackhole chaos, 72-hour soak test. | Zero panics/OOMs/smuggling desyncs; zero message loss after `250 OK`; flat RSS/FD curves; published reproducible benchmark report. |
| **`v0.9.0-rc`** | **External Audit & Real-World Dogfooding:** Independent 3rd-party pentest & crypto audit (report published redacted), 60-90 days live domain dogfooding, DR drills (host rebuild, emergency DKIM rollover, upgrade/rollback), hardened systemd/Docker/Helm guides & incident runbooks. | All Critical/High/Medium audit findings closed with regression tests; zero data loss during dogfooding. |
| **`v1.0.0` GA** | **Trusted Production Release & LTS:** Signed multi-arch static binaries & distroless containers, SBOM/SLSA, 18-24 month LTS security patch window, CVE SLA (ack <= 48 h, critical patch target <= 7 d), SemVer guarantees for config/CLI/schemas/WIT plugins, complete textbook (Parts I-IX). | Every release checklist gate signed off with zero known Critical/High/Medium advisories. |

---

## Where We Go Next

Reading builds intuition; running commands and breaking things on localhost builds mastery. Continue to **[Chapter 16 - Outbound Trust, DKIM Signing, PSL & ARC](ch16_outbound_trust_dkim_signing_and_arc.md)** for the `v0.3.0` outbound deliverability and federation-auth stack, then explore the **8 Hands-On Labs** starting at **[Lab 1 - Raw SMTP & Framing](../../labs/lab_01_raw_smtp_and_framing.md)**.
