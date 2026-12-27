# Chapter 12 - System Architecture & Decoupled Lifecycles

> **Part V: Architecture, Concurrency & Rust Implementation**  
> **Previous:** [Chapter 11 - Full-Text Search with Tantivy](../part4_storage/ch11_full_text_search_with_tantivy.md) | **Next:** [Chapter 13 - Workspace Crates, Tokio Async & Lifecycle FSM](ch13_workspace_crates_and_async_runtime.md)

Putting SMTP parsing, SQL queries, Argon2 hashing, MIME recursion, and IMAP push inside one tangled monolith makes testing impossible and turns every protocol fix into a regression nightmare. This chapter explains the architectural constitution that keeps MeghaDūta clean across 27 crates: the **5-layer dependency architecture**, **5 decoupled domain lifecycles**, **Two-Phase Ingress**, **configuration layering**, **observability**, and **deployment models**.

---

## 12.1 The 5-Layer Clean Architecture Constitution

MeghaDūta enforces a strict **Dependency Inversion Principle** across five Cargo workspace directories (`ADR-002`):

```mermaid
flowchart TB
    L1["Layer 1: Application Binaries (apps/*)\nsmtpd, imapd, pop3d, worker, meghaduta-cli\n(Composition Roots - select concrete adapters)"]
    L2["Layer 2: Protocol Adapters (protocols/*)\nmeghaduta-smtp, meghaduta-imap, meghaduta-pop3\n(Wire framing & RFC state machines)"]
    L3["Layer 3: Mail Platform (mail/*)\nmeghaduta-domain, mime, mailbox, queue, delivery, storage, search\n(Pure entities, value objects, business rules & port traits)"]
    L4["Layer 4: Platform Kernel (kernel/*)\nlifecycle, config, events, scheduler, networking, security, telemetry, plugins\n(Domain-agnostic runtime primitives & SPIs)"]
    L5["Layer 5: Infrastructure Adapters (infrastructure/*)\nstorage-maildir, storage-sqlite, storage-postgres, dns-hickory\n(Concrete I/O, SQL, POSIX FS, DNS - depend INWARD)"]

    L1 --> L2
    L1 --> L3
    L1 --> L4
    L1 --> L5
    L2 --> L3
    L2 --> L4
    L3 --> L4
    L5 -.->|"Implements traits inward"| L3
    L5 -.->|"Implements SPIs inward"| L4
```

### Forbidden Dependency Edges (Enforced by Cargo)

- **Layer 4 (`kernel/*`)** must NEVER depend on `mail/*`, `protocols/*`, `infrastructure/*`, or `apps/*`.
- **Layer 3 (`mail/*`)** must NEVER depend on `protocols/*`, `infrastructure/*`, or `apps/*`.
- **Layer 2 (`protocols/*`)** must NEVER depend on sibling protocols (`smtp` must not import `imap` or `pop3`), `infrastructure/*`, or `apps/*`.
- **Layer 5 (`infrastructure/*`)** must NEVER depend on sibling infrastructure adapters, `protocols/*`, or `apps/*`.
- **Only Layer 1 (`apps/*`)** knows concrete adapters and maps `backend = "maildir" | "sqlite"` at startup!

Because domain traits live in Layer 3 (`meghaduta-domain`), unit tests swap `StaticDns`, `MemRepos`, and `AcceptAllAuth` with zero network sockets or temp files - and swapping Maildir++ for SQLite WAL in `v0.2.0` required **zero changes** to `meghaduta-smtp`, `meghaduta-delivery`, or `meghaduta-domain`!

---

## 12.2 The Five Decoupled Domain Lifecycles (`ADR-003`)

Naive mail servers model an email as one giant mutable `Email` struct containing raw bytes, folder names, read flags, spam scores, retry counters, and search tokens. Every subsystem fights over the same row lock, and toggling `\Seen` risks corrupting DKIM-signed bytes!

MeghaDūta splits email into **five independent lifecycles**:

```mermaid
flowchart LR
    MAIL["1. Mail (Immutable)\nMailId, Envelope, Message bytes\nNever mutated after accept!"]
    MBOX["2. Mailbox (Mutable)\nMessageReference -> MailId\nFolder, UID, UIDVALIDITY, FlagSet"]
    META["3. Metadata (Derived)\nSPF / DKIM / DMARC verdicts\nspam_score, language"]
    DLV["4. Delivery (State Machine)\nDeliveryId -> MailId, recipient,\nattempts, RetryPolicy, next_attempt_at"]
    SRCH["5. Search (Rebuildable)\nTantivy inverted index projection\nSafe to wipe & rebuild"]

    MBOX -->|"references"| MAIL
    META -->|"annotates"| MAIL
    DLV -->|"transmits"| MAIL
    SRCH -.->|"indexes"| MAIL
    SRCH -.->|"indexes"| MBOX
```

| Lifecycle      | Mutability    | Port Trait           | Benefits                                                                            |
| :------------- | :------------ | :------------------- | :---------------------------------------------------------------------------------- |
| **`Mail`**     | **Immutable** | `MailRepository`     | DKIM bytes untouched; multi-folder moves never duplicate payloads; lockless reads.  |
| **`Mailbox`**  | Mutable       | `MailboxRepository`  | Per-user flags/UIDs change rapidly without rewriting multi-MB messages.             |
| **`Metadata`** | Upsertable    | `MetadataRepository` | Re-scoring spam or auth rules never mutates canonical messages.                     |
| **`Delivery`** | State machine | `DeliveryRepository` | One message to 50 external recipients tracks 50 independent retry/bounce schedules. |
| **`Search`**   | Rebuildable   | `SearchIndex`        | Search corruption never threatens stored mail.                                      |

---

## 12.3 Two-Phase Ingress Execution Model (`ADR-004`, `ADR-015`)

How much work should happen while the remote sender MTA is still holding open TCP Port 25 waiting for `250 OK`?

- **Too little (purely async):** Accept spoofed DMARC `p=reject` mail, then send a backscatter bounce to an innocent forged `MAIL FROM:`!
- **Too much (purely synchronous):** Run heavy MIME decoding, attachment hashing, and Tantivy commits while the sender socket hangs, exhausting `max_connections` and triggering SMTP timeouts!

MeghaDūta splits ingress cleanly into **Two Phases**:

```mermaid
sequenceDiagram
    participant MTA as Remote MTA (Port 25)
    participant P1 as Phase 1: smtpd (Synchronous In-Band)
    participant STORE as Maildir++ / SQLite Queue
    participant P2 as Phase 2: worker (Async Background)

    MTA->>P1: DATA ... CRLF.CRLF
    P1->>P1: Strict CRLF + Dup From: + SPF/DKIM/DMARC
    alt DMARC p=reject
        P1-->>MTA: 550 5.7.1 Rejected in-band (zero backscatter!)
    else Accepted
        P1->>STORE: mail_repo.store() [tmp -> fsync -> rename]
        P1->>STORE: queue.enqueue_mail()
        alt Enqueue FAILED (Fail-Closed!)
            P1->>STORE: mail_repo.delete(mail.id)
            P1-->>MTA: 451 4.3.0 Temporary queue failure
        else Durable!
            P1-->>MTA: 250 2.0.0 OK Queued
        end
    end
    P2->>STORE: Claim ProcessingJob (BEGIN IMMEDIATE lease)
    P2->>STORE: MimeParse + SHA-256 Blob Dedup + MetadataPersist
    P2->>STORE: Local INBOX append + Tantivy index OR Outbound Delivery
```

Notice the **fail-closed `451 4.3.0`** rule: `250 OK` is emitted _only_ after **both** the raw payload **and** the durable queue record succeed.

---

## 12.4 Deployment Models

1. **Single-Node Zero-Dependency (`backend = "maildir"`):**
   - Zero external databases or C toolchains required at runtime. Ideal for local learning, labs, and small single-process test harnesses.
2. **Single-Server Multi-Daemon Production Shape (`backend = "sqlite"`, `search_enabled = true`, `v0.2.0`):**
   - `smtpd`, `worker`, `imapd`, and `pop3d` run as isolated OS processes sharing:
     - Maildir++ `mail/` (immutable payloads) and `blobs/` (SHA-256 deduplicated attachments).
     - `meghaduta.db` WAL-mode SQLite (ACID mailbox, metadata, queue leases, deliveries, attachment refs, POP3 locks).
     - `search_index/` Tantivy projection (`worker` writes, `imapd` searches).
     - Cross-process `IDLE` wakeup via `ImapSession` `(count, max_uid)` watermark polling (`2s` default).
3. **Future Clustered Scale (`v0.3.0+`):**
   - Swap Layer 5 SQLite for `meghaduta-storage-postgres` and enable `DagScheduler` parallel waves without modifying domain or protocol crates.

---

## 12.5 Configuration Layering & Observability

### Configuration Precedence (`meghaduta-config`, `ADR-009`, `ADR-010`)

```text
1. CLI flags (--port-relay, --batch-size, ...)         [Highest]
2. Environment variables (MEGHADUTA__SECTION__KEY)
3. config.toml (requires top-level version = 1)
4. Built-in defaults                                   [Lowest]
```

Every struct uses `#[serde(deny_unknown_fields)]` so a typo like `require_tls_for_aut = true` crashes loudly on startup instead of silently disabling TLS! Secrets (`admin_token`) use `secrecy::SecretString`.

### Structured Telemetry (`meghaduta-telemetry`)

Every daemon initializes `tracing-subscriber` with `EnvFilter` (`telemetry.level`) and either structured JSON (`telemetry.json = true`) for log aggregators or compact human-readable lines for local learning. Domain events carry causal UUIDv7 `trace_id` and `correlation_id` fields so you can trace a single message from SMTP banner to IMAP `FETCH`.

---

## 12.6 Architectural Decision Records (`ADR-001` through `ADR-017`)

Every major architectural tradeoff is preserved in [`docs/adr/`](../../adr/ADR-001_rust_language.md):

| Group                      | ADRs                                                                                                                                |
| :------------------------- | :---------------------------------------------------------------------------------------------------------------------------------- |
| **Language & Core Design** | `001` Rust, `002` 5-Layer Architecture, `003` Decoupled Lifecycles, `004` Two-Phase Ingress, `005` Parse Don't Validate             |
| **Runtime & Framing**      | `006` DAG Scheduler, `007` Tokio, `012` Event Bus, `014` Error Handling (`thiserror`/`anyhow`)                                      |
| **Storage & Search**       | `008` Maildir++, `017` Hybrid SQLite WAL & Tantivy Search                                                                           |
| **Config, Security & DNS** | `009` TOML, `010` Serde, `011` `rustls`, `013` Hickory DNS, `015` Fail-Closed Auth & Open Relay, `016` RFC 3464 DSN & Cross-Process |

---

## Where We Go Next

Architecture diagrams only stay honest when enforced by the compiler and Cargo workspace. In **[Chapter 13 - Workspace Crates, Tokio Async & Lifecycle FSM](ch13_workspace_crates_and_async_runtime.md)**, we map all **27 Rust crates** by layer, explain Tokio's reactor and `select!` cancellation safety, and trace `LifecycleSupervisor` and `DagScheduler`.
