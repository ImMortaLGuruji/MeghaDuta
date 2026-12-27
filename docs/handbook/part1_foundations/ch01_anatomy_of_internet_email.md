# Chapter 1 - Anatomy of Internet Email

> **Part I: Foundations & Evolution**  
> **Previous:** [Handbook Index](../../INDEX.md) | **Next:** [Chapter 2 - History & Protocol Evolution](ch02_history_and_protocol_evolution.md)

Every day, more than 300 billion email messages cross thousands of independent networks operated by universities, cloud providers, corporations, and hobbyists. There is no central broker, no single database, and no global identity authority. Yet an email composed on a laptop in Bengaluru reliably reaches a phone in Berlin seconds later - even if the recipient's server is temporarily rebooting.

This chapter establishes the mental model for the entire handbook: what entities participate in delivering a message, why email separates routing instructions from message content, how store-and-forward delivery guarantees durability across failures, and what makes email fundamentally different from HTTP APIs or real-time chat.

---

## 1.1 Why Email Is Not HTTP or Chat

Before zooming into protocols, contrast email against systems engineers know well:

| Property             | HTTP / REST API               | Real-Time Chat (e.g., Slack)       | Internet Email                                     |
| :------------------- | :---------------------------- | :--------------------------------- | :------------------------------------------------- |
| **Control plane**    | Single origin or CDN          | Single vendor or federated cluster | Decentralized autonomous domains                   |
| **Delivery model**   | Synchronous request-response  | Persistent WebSocket / push        | Asynchronous store-and-forward                     |
| **Receiver offline** | Immediate `502`/`503` failure | Held in vendor database            | Buffered by sender MTA and retried for days        |
| **Discovery**        | DNS `A`/`AAAA` (direct IP)    | Hardcoded vendor endpoint          | DNS `MX` records (priority-ordered)                |
| **Identity**         | OAuth / API key / session     | Vendor account ID                  | `local-part@domain` (`addr-spec`)                  |
| **Default trust**    | Explicit auth required        | Closed workspace membership        | Open federation on TCP Port 25                     |
| **Custody transfer** | After response returns        | After broker ACK                   | Strictly after `250 OK` (fsynced to durable spool) |

That **store-and-forward** custody contract is the heart of email reliability. When server A sends a message to server B and server B replies `250 2.0.0 OK`, server B has accepted **legal and operational custody** of the message. Server A may delete its copy; server B must deliver it or notify the sender with a bounce.

---

## 1.2 The Five Protocol Entities & Trust Boundaries

Internet email decomposes the end-to-end journey into five distinct logical roles, each with narrow responsibilities and clear network boundaries:

```mermaid
flowchart TB
    subgraph Orig["Originating Domain (example.com)"]
        direction LR
        OMUA["Mail User Agent (MUA)\nThunderbird / Mobile / Webmail"]
        MSA["Mail Submission Agent (MSA)\nPort 587 STARTTLS / 465 TLS"]
        SPOOL["Outbound Spool\nDurable Queue + Delivery State"]
        OMUA -->|"RFC 6409 + RFC 4954\nSASL AUTH over TLS"| MSA
        MSA --> SPOOL
    end

    DNS["DNS Hierarchy (UDP/TCP 53)\nMX: 10 mx1.meghaduta.dev\nA/AAAA: 198.51.100.15\nTXT: SPF / DKIM / DMARC"]

    subgraph Recip["Recipient Domain (meghaduta.dev)"]
        direction TB
        MTA["Mail Transfer Agent (MTA)\nPort 25 Relay (RFC 5321)"]
        MDA["Mail Delivery Agent (MDA)\nMIME + Filter + Storage Commit"]
        MAA["Message Access Agent (MAA)\nIMAP 993 (RFC 9051) / POP3 995"]
        RMUA["Recipient MUA\nPhone / Laptop / Desktop"]
        MTA --> MDA --> MAA
        MAA -->|"TLS + Auth\nSync / IDLE Push"| RMUA
    end

    SPOOL -.->|"MX / A / AAAA lookup"| DNS
    DNS -.->|"TXT policy lookups"| MTA
    SPOOL -->|"Port 25 SMTP Relay\nOpportunistic STARTTLS"| MTA
```

### 1. Mail User Agent (MUA)

The MUA is the client software a human interacts with (Thunderbird, Apple Mail, mutt, webmail).

- **Does:** Composes RFC 5322 headers and MIME attachments, submits outbound messages to a configured MSA over Port 587 or 465, synchronizes folders and flags from an MAA over Port 993 (IMAP) or downloads messages over Port 995 (POP3), and renders HTML/text safely.
- **Does NOT:** Connect directly to random remote Port 25 MX servers, resolve MX records, maintain retry queues, or run SPF/DKIM/DMARC policy checks.
- **Invariants:** Must authenticate before submitting mail through an MSA; must emit syntactically valid RFC 5322 headers (`From:`, `Date:`, `Message-ID:`).

### 2. Mail Submission Agent (MSA)

The MSA is the authenticated front door for outbound mail originating from a domain's own users (`smtpd` listening on Ports 587 and 465 in MeghaDūta).

- **Does:** Requires TLS (RFC 8314), verifies user credentials via SASL (`PLAIN`/`LOGIN`, RFC 4954), checks **sender authorization** (ensuring authenticated user `alice` cannot forge `From: ceo@company.com`), forbids null reverse-path bounces from MUAs, enforces message size and recipient caps, and hands accepted messages to the durable queue.
- **Does NOT:** Store messages into end-user folders or accept unauthenticated submissions for arbitrary external domains.
- **Key distinction:** Port 587 uses `STARTTLS` upgrade (`SmtpListenerMode::SubmissionStartTls`); Port 465 wraps the TCP socket in TLS immediately before sending `220` (`SmtpListenerMode::SubmissionImplicitTls`).

### 3. Mail Transfer Agent (MTA)

The MTA relays messages across autonomous administrative boundaries over **TCP Port 25** (`smtpd` in `Relay` mode + `worker`'s `OutboundRelayEngine`).

- **Does:** Accepts inbound mail addressed to its **`local_domains`** (refusing to relay external-to-external mail so it cannot become an **open relay**), runs synchronous in-band email-domain authentication (SPF, DKIM, DMARC) while the remote sender is still connected, resolves destination `MX` and `A`/`AAAA` records for outbound mail, executes exponential backoff retries on `4xx` transient errors, and emits RFC 3464 Delivery Status Notifications (DSNs) on permanent `5xx` failure or retry exhaustion.
- **Does NOT:** Authenticate human end-users on Port 25 or manage IMAP folders and read flags.
- **Critical invariant:** Once an MTA returns `250 OK` after `DATA`, the message must already be persisted durably on disk (`fsync`ed payload + durable queue record).

### 4. Mail Delivery Agent (MDA)

The MDA bridges accepted transport payloads and user mailboxes (`worker`'s `SequentialExecutor` pipeline in MeghaDūta).

- **Does:** Parses MIME structure under strict anti-DoS ceilings, deduplicates attachment blobs (SHA-256 content-addressed store in `v0.2.0`), records analytical metadata (`MailMetadata`), writes immutable `Mail` payloads and mutable `MessageReference` entries into the recipient's `INBOX` (or routes non-local recipients to outbound `Delivery`), and triggers search indexing (`meghaduta-search`) and wakeup notifications.
- **Does NOT:** Speak SMTP, IMAP, or POP3 wire syntax directly.
- **Critical invariant:** Deliveries must be atomic and crash-consistent; a concurrent IMAP reader must never see a half-written message or a corrupt index.

### 5. Message Access Agent (MAA)

The MAA exposes stored mailboxes to MUAs (`imapd` on Port 993 and `pop3d` on Port 995).

- **Does:** Authenticates users over TLS (advertising `LOGINDISABLED` over plaintext when `require_tls_for_auth = true`), manages folders, monotonic `UID`s, `UIDVALIDITY`, and mutable flags (`\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`), answers `SEARCH` queries (optionally backed by Tantivy), streams messages and byte-range partials on `FETCH`, pushes real-time updates via `IDLE` (RFC 2177), or provides single-client snapshot downloads via POP3 (RFC 1939).
- **Does NOT:** Relay outbound mail or verify sender SPF/DKIM signatures.

> **In MeghaDūta:** Notice how cleanly the codebase mirrors these five roles across separate binaries (`apps/smtpd`, `apps/worker`, `apps/imapd`, `apps/pop3d`, `apps/meghaduta-cli`). An operator can run them side by side on one host using Maildir++ (`backend = "maildir"`) or coordinate them across OS processes using WAL-mode SQLite (`backend = "sqlite"`).

---

## 1.3 Envelope vs. Headers vs. Body

Perhaps the single most important conceptual distinction in email engineering is the difference between the **RFC 5321 Transport Envelope** and the **RFC 5322 Message Content**. Just like a physical letter has an outer envelope (read by postal sorters) and an inner sheet of paper (read by the recipient), email separates routing metadata from display content:

```mermaid
flowchart TB
    subgraph Env["RFC 5321 Transport Envelope (SMTP Wire Commands)"]
        MF["MAIL FROM: bounce-123@lists.example.org\n(Reverse-Path / Return-Path: where bounces go)"]
        RT["RCPT TO: bob@meghaduta.dev\n(Forward-Path: actual delivery target, supports Bcc)"]

        subgraph Msg["RFC 5322 Message Content (Payload inside DATA)"]
            HDR["Headers (name: value CRLF)\nFrom: Alice <alice@example.com>\nTo: Subscribers <all@lists.example.org>\nSubject: Quarterly Systems Review\nDate: Sat, 26 Dec 2026 10:00:00 +0000\nMessage-ID: <019402ab@example.com>\nContent-Type: text/plain; charset=utf-8"]
            SEP["Empty Line (CRLF) - Mandatory Header/Body Separator"]
            BODY["Body\nHello everyone, here are the notes..."]
            HDR --- SEP --- BODY
        end
    end
```

| Dimension              | Transport Envelope (RFC 5321)               | Message Content (RFC 5322)                          |
| :--------------------- | :------------------------------------------ | :-------------------------------------------------- |
| **Where it travels**   | `MAIL FROM:` and `RCPT TO:` commands        | Inside the `DATA` stream                            |
| **Who reads it**       | MTAs during routing and bounce handling     | End-user MUAs (and DKIM/DMARC verifiers)            |
| **Multi-recipient**    | One `RCPT TO:` command per recipient        | Single `To:` / `Cc:` header set shared by all       |
| **How `Bcc:` works**   | Present in `RCPT TO:` on the wire           | Deliberately omitted from headers                   |
| **Bounce destination** | Always `MAIL FROM:` (or suppressed if `<>`) | Never uses the `From:` header                       |
| **DKIM coverage**      | Not signed by DKIM                          | Selected headers (`h=`) and body (`bh=`) are signed |

### Why Envelope and `From:` Legitimately Diverge

- **Mailing lists & bulk senders:** The list manager puts `MAIL FROM:<bounces+id@list.example.org>` so dead addresses bounce back to the automated list cleaner (VERP), while keeping `From: Alice <alice@company.com>` so subscribers know who wrote the post.
- **Automated bounces (DSNs):** Bounces use the **null reverse-path** (`MAIL FROM:<>`). If a bounce fails to deliver, RFC 5321 forbids bouncing a bounce, preventing infinite mail-loop storms.

### Why Envelope and `From:` Divergence Is Dangerous

An attacker can send:

```text
MAIL FROM:<spammer@evil-owned-domain.example>
DATA
From: Security Team <security@yourbank.com>
```

Because the attacker genuinely owns `evil-owned-domain.example`, **SPF passes** on `MAIL FROM:`! Yet the recipient only sees `security@yourbank.com` in their inbox. Solving that exact gap required inventing **DKIM** and **DMARC** (covered thoroughly in [Chapter 8](../part3_security/ch08_spf_dkim_dmarc_and_arc.md)).

---

## 1.4 End-to-End Trace of a Single Message

Follow `alice@example.com` sending a PDF report to `bob@meghaduta.dev`:

```mermaid
sequenceDiagram
    autonumber
    participant AMUA as Alice's MUA
    participant MSA as example.com MSA (587)
    participant DNS as DNS (MX / TXT)
    participant SMTPD as MeghaDuta smtpd (25)
    participant WORKER as MeghaDuta worker
    participant STORE as Maildir++ / SQLite / Tantivy
    participant IMAPD as MeghaDuta imapd (993)
    participant BMUA as Bob's MUA

    AMUA->>MSA: STARTTLS + SASL AUTH + MAIL/RCPT/DATA
    MSA-->>AMUA: 250 2.0.0 OK Queued
    MSA->>DNS: Query MX meghaduta.dev
    DNS-->>MSA: 10 mx1.meghaduta.dev
    MSA->>DNS: Query A/AAAA mx1.meghaduta.dev
    DNS-->>MSA: 198.51.100.15
    MSA->>SMTPD: TCP 25 + STARTTLS + EHLO/MAIL/RCPT/DATA
    SMTPD->>DNS: TXT example.com (SPF) / s1._domainkey (DKIM) / _dmarc (DMARC)
    SMTPD->>STORE: Phase 1: fsync Mail payload + enqueue ProcessingJob
    SMTPD-->>MSA: 250 2.0.0 OK Accepted
    WORKER->>STORE: Phase 2: claim job (BEGIN IMMEDIATE lease)
    WORKER->>STORE: Parse MIME + SHA-256 blob dedup + save MailMetadata
    WORKER->>STORE: Append MessageReference (monotonic UID) + Tantivy index
    IMAPD->>STORE: EventBus push OR IDLE watermark poll (count, max_uid)
    IMAPD-->>BMUA: * 1 EXISTS
    BMUA->>IMAPD: A01 FETCH 1 (UID FLAGS BODY.PEEK[HEADER])
    IMAPD-->>BMUA: Header bytes (without setting \Seen)
```

Notice the **exact boundary of trust and durability**:

- Steps 1-2 happen inside Alice's authenticated domain.
- Steps 3-7 happen across the untrusted public Internet.
- Steps 8-9 happen **synchronously in-band** while the remote MTA is still waiting on `250 OK` (so forged DMARC `p=reject` mail is refused immediately without generating backscatter bounces!).
- Steps 10-12 happen **asynchronously** in `worker` so expensive MIME parsing, attachment hashing, and search indexing never stall Port 25 sockets.
- Steps 13-15 synchronize Bob's devices over encrypted IMAP.

---

## 1.5 MeghaDūta's Dual Mandate

MeghaDūta (Sanskrit: _Cloud Messenger_, after Kālidāsa's poem) exists to fulfill two equally important goals:

1. **A functional, standards-oriented Rust email server (`v0.2.0`):** Enforces memory safety (`unsafe_code = "forbid"`), strict parser ceilings, fail-closed error handling (`unwrap_used = "deny"`, `expect_used = "deny"`), crash-consistent storage (Maildir++ atomic renames + SQLite WAL `synchronous = FULL`), SHA-256 attachment deduplication, cryptographic DKIM/SPF/DMARC verification, Tantivy full-text search, and cross-process daemon coordination.
2. **A self-contained systems learning handbook:** Every protocol grammar, bit-level encoding, OS syscall invariant, cryptographic primitive, and Rust idiom used in the repository is explained inside this single sequential book - from first principles straight down to source lines.

---

## Where We Go Next

Now that you can picture the five mail entities, the envelope/content split, and the full journey of a message, you might wonder _why_ email has so many quirks: Why 7-bit ASCII? Why `MAIL FROM:` without authentication? Why both POP3 and IMAP? Why a separate Port 587 instead of just using Port 25?

None of those decisions were random. In **[Chapter 2 - History & Protocol Evolution](ch02_history_and_protocol_evolution.md)**, we trace fifty years of engineering constraints, real-world crises, and backward-compatibility compromises that shaped every protocol you will implement in Parts II and III.
