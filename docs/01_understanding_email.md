# Document 1 - Understanding Email: Modern Protocol Architecture & Mechanics

This document provides a comprehensive technical reference for the protocols, data structures, cryptographic mechanisms, and state machines that govern modern internet email. It addresses the foundational question: **How does modern email transport, format, and authenticate messages across distributed networks today?**

---

<a id="chapter-1--distributed-mail-topology--system-entities"></a>

## Chapter 1 - Distributed Mail Topology & System Entities

### Introduction

Internet mail is a decentralized, store-and-forward distributed system operating across autonomous administrative domains without central coordination. Delivering an email from an originator to a recipient requires the coordination of five distinct protocol entities across multiple transport hops and security perimeters. Understanding these boundaries is essential for designing an RFC-compliant mail system.

```
+----------------------------------------------------------------------------------------------------+
|                                    ORIGINATING DOMAIN (example.com)                                |
|                                                                                                    |
|  +--------------------+   Submission (Port 587 / 465)   +--------------------+     Outbound Spool  |
|  | Mail User Agent    | ------------------------------> | Mail Submission    | -----------------+  |
|  | (MUA: Client App)  |   STARTTLS + SASL AUTH          | Agent (MSA)        |   Durable Disk   |  |
|  +--------------------+   RFC 6409 / RFC 4954           +--------------------+                  |  |
+-------------------------------------------------------------------------------------------------|--+
                                                                                                  |
                                                  DNS MX Query (UDP/TCP 53)                       |
                                                  Target: meghaduta.dev                           |
                                                  Response: 10 mx1.meghaduta.dev                  |
                                                  DNS A/AAAA Query: 198.51.100.15                 |
                                                                                                  |
+-------------------------------------------------------------------------------------------------|--+
|                                    RECIPIENT DOMAIN (meghaduta.dev)                             |
|                                                                                                 |
|                                                 Relay Delivery (Port 25)                        |
|                                                 Opportunistic STARTTLS (RFC 3207)               |
|                                                 RFC 5321 SMTP Transaction                       |
|                                                              |                                  |
|                                                              v                                  |
|                                                 +--------------------------+                    |
|                                                 | Mail Transfer Agent      |                    |
|                                                 | (MTA Ingress: Port 25)   |                    |
|                                                 +--------------------------+                    |
|                                                              |                                  |
|                                                              v                                  |
|                                                 +--------------------------+                    |
|                                                 | Mail Delivery Agent      |                    |
|                                                 | (MDA: Ingress Pipeline)  |                    |
|                                                 +--------------------------+                    |
|                                                              |                                  |
|                                                              v                                  |
|  +-------------------------+      IMAP4rev2 / IDLE      +--------------------------+            |
|  | Recipient MUA           | <------------------------- | Message Access Agent     |            |
|  | (Thunderbird / Mobile)  |     TCP Port 993 (TLS)     | (MAA: IMAP/POP3 Server)  |            |
|  +-------------------------+                            +--------------------------+            |
+----------------------------------------------------------------------------------------------------+
```

### Protocol Entities & Specifications

#### 1. Mail User Agent (MUA)

- **Responsibilities:** Composes, formats, and renders messages for end users; submits outbound messages to an MSA over authenticated submission ports (587/465); synchronizes mailboxes from an MAA using IMAP (port 993) or POP3 (port 995).
- **Non-responsibilities:** Direct cross-domain relaying over port 25; DNS MX resolution; maintaining global message queues; enforcing inbound spam policies.
- **Dependencies:** MSA for submission; MAA for retrieval; user interface subsystem.
- **Invariants (RFC 2119):** The MUA MUST authenticate with the MSA prior to message injection; the MUA MUST format message headers conforming to RFC 5322.

#### 2. Mail Submission Agent (MSA)

- **Responsibilities:** Ingests user-submitted messages on port 587 (STARTTLS) or 465 (Implicit TLS); authenticates client credentials via SASL (RFC 4954); enforces sender authorization; repairs or rejects invalid RFC 5322 headers (e.g., injects missing `Date:` or `Message-ID:`); spools accepted mail into the outbound queue.
- **Non-responsibilities:** Final mailbox storage delivery; managing end-user folders or read flags.
- **Dependencies:** Authentication provider (SASL / database); outbound message queue; TLS certificate infrastructure.
- **Invariants (RFC 2119):** The MSA MUST NOT accept unauthenticated submissions for external relaying; the MSA MUST ensure all injected messages contain a syntactically valid `From:` header.

#### 3. Mail Transfer Agent (MTA)

- **Responsibilities:** Relays messages across autonomous network boundaries on TCP port 25 via RFC 5321; resolves recipient domains using DNS MX and A/AAAA records; evaluates inbound email domain authentication and policy (SPF, DKIM, DMARC); handles transient queue retries and permanent non-delivery bounces.
- **Non-responsibilities:** Authenticating human end-users; parsing internal MIME attachment structures; managing user mailbox folders.
- **Dependencies:** Recursive DNS resolver for MX discovery; durable message queue; cryptographic verification engines (SPF/DKIM/DMARC).
- **Invariants (RFC 2119):** The MTA MUST NOT operate as an open relay; the MTA MUST record a `Received:` header prepended to the message before relaying or delivering accepted payloads.

#### 4. Mail Delivery Agent (MDA)

- **Responsibilities:** Receives validated messages from the local MTA; executes mailbox filtering and routing rules; delivers message payloads and metadata to user mailbox storage (such as a Maildir++ filesystem structure or database); notifies search indexers and push notification brokers.
- **Non-responsibilities:** Network wire protocol negotiation; cross-network DNS resolution; client authentication.
- **Dependencies:** Local storage backend (POSIX filesystem or relational database); user mailbox namespace.
- **Invariants (RFC 2119):** Deliveries MUST be idempotent; partial writes MUST NOT be exposed to concurrent readers (durability and crash consistency depend on the underlying storage implementation and filesystem synchronization strategy).

#### 5. Message Access Agent (MAA)

- **Responsibilities:** Exposes mailbox access to MUAs via IMAP4rev2 (RFC 9051) or POP3 (RFC 1939); authenticates client sessions; manages folder hierarchies, message flags (`\Seen`, `\Flagged`), and message sequence states; broadcasts real-time push events via the IMAP IDLE extension (RFC 2177).
- **Non-responsibilities:** Inbound or outbound network message relaying; SPF/DKIM verification.
- **Dependencies:** Storage engine (Maildir or relational database); authentication backend.
- **Invariants (RFC 2119):** IMAP UIDs MUST be strictly ascending within a mailbox; `UIDVALIDITY` MUST change if UIDs are renumbered or invalidated.

### Summary

The global email system decomposes message transport into distinct functional agents. MUA submissions on port 587 enforce strict user authentication, cross-domain MTA relays on port 25 rely on DNS MX discovery and domain-level cryptography, MDAs perform final mailbox delivery to user storage, and MAAs expose server-authoritative mailbox synchronization.

---

## Chapter 2 - Envelope vs. Message Content Separation

### Introduction

A central architectural invariant of internet mail is the strict decoupling of the **Transport Envelope** (RFC 5321) from the **Message Content** (RFC 5322). Conflating these two concepts causes delivery failures, routing loops, and security misclassifications.

```
+------------------------------------------------------------------------------------+
| RFC 5321 TRANSPORT ENVELOPE (Routing Instructions)                                |
| Exchanged out-of-band via SMTP commands; consumed and discarded by MTAs.          |
|                                                                                    |
|  MAIL FROM:<bounce-handler@example.com>  ──────> Return-Path (Where bounces go)    |
|  RCPT TO:<bob@meghaduta.dev>             ──────> Forward-Path (Where to deliver)   |
|                                                                                    |
|  +------------------------------------------------------------------------------+  |
|  | RFC 5322 MESSAGE CONTENT (Payload Stream)                                    |  |
|  | Transmitted during DATA phase; stored verbatim in mailbox; presented to MUA. |  |
|  |                                                                              |  |
|  |  Header Section:                                                             |  |
|  |    From: "Alice User" <alice@example.com>    ──> Visible sender in MUA UI    |  |
|  |    To: "Bob Recipient" <bob@meghaduta.dev>   ──> Visible recipient in MUA UI |  |
|  |    Subject: Production Architecture Review                                   |  |
|  |    Date: Sat, 08 Aug 2026 14:03:00 +0000                                     |  |
|  |    Message-ID: <unique-uuid-2026@example.com>                                |  |
|  |    Content-Type: text/plain; charset=utf-8                                   |  |
|  |                                                                              |  |
|  |  [Blank Line Delimiter: \r\n]                                                |  |
|  |                                                                              |  |
|  |  Body Section:                                                               |  |
|  |    Systems architecture technical specification...                           |  |
|  +------------------------------------------------------------------------------+  |
+------------------------------------------------------------------------------------+
```

### Key Differences & Failure Modes

| Dimension           | Transport Envelope (RFC 5321)                          | Message Content (RFC 5322)                               |
| :------------------ | :----------------------------------------------------- | :------------------------------------------------------- |
| **Transmission**    | SMTP wire commands (`MAIL FROM`, `RCPT TO`)            | Encapsulated payload within `DATA` phase                 |
| **Visibility**      | Inspected exclusively by MTAs; discarded upon delivery | Rendered to the end user by the MUA                      |
| **Multi-Recipient** | Transmitted once per recipient address                 | Single payload containing combined `To:` / `Cc:` headers |
| **Bcc Handling**    | Explicit `RCPT TO` command sent on wire                | Address omitted from `To:`/`Cc:` headers                 |
| **Bounce Handling** | Destination for Non-Delivery Reports (NDRs)            | Has no role in automated bounce routing                  |

#### Divergence Scenarios: Forwarders and Mailing Lists

The envelope sender and message header sender regularly diverge in legitimate operations:

- **Mailing Lists:** The envelope sender is rewritten to `MAIL FROM:<owner-list@list.domain>` so delivery failures return to the automated list manager. The user-facing header retains `From: <author@original.domain>`.
- **Phishing Exploits:** An attacker specifies `MAIL FROM:<attacker@evil.com>` (passing SPF on `evil.com`) while forging `From: support@trustedbank.com` to deceive the recipient. This failure mode directly led to the design of DMARC.

### Summary

The envelope dictates network transport and error routing; the message content represents the payload delivered to the user. Security systems MUST NOT assume that the envelope reverse-path matches the display header.

---

## Chapter 3 - The SMTP Protocol State Machine

### Introduction

The Simple Mail Transfer Protocol (RFC 5321) is an asymmetric, synchronous, command-response protocol. Sessions follow a deterministic state machine over a bi-directional byte stream. Any invalid transition yields an immediate protocol error and aborts or resets the transaction.

```
                             +--------------------+
                             |    UNCONNECTED     |
                             +--------------------+
                                       |
                                       | TCP 3-Way Handshake
                                       v
                             +--------------------+
                             | CONNECTED / INIT   |
                             +--------------------+
                                       |
                                       | 220 Service Ready
                                       v
               +------------>+--------------------+
               |             |   GREETING READ    |
               |             +--------------------+
               |                       |
               |                       | EHLO / HELO
               |                       v
               |             +--------------------+<--------------------------+
               |             |   EHLO RECEIVED    |                           |
               |             +--------------------+                           |
               |                 |            |                               |
               |    STARTTLS cmd |            | MAIL FROM: <reverse-path>     |
               |                 v            |                               |
               |        +-------------+       |                               |
               |        | TLS Handshk |       |                               |
               |        +-------------+       |                               |
               |                 |            |                               |
               |                 +------------+                               |
               |                              |                               |
               |                              v                               |
               |  RSET / Error        +-------------------+                   |
               +----------------------|  MAIL FROM READ   |                   |
               |                      +-------------------+                   |
               |                                |                             |
               |                                | RCPT TO: <forward-path>     |
               |                                v                             |
               |  RSET / Error        +-------------------+<-------+          |
               +----------------------|   RCPT ACCEPTED   |        | RCPT TO  |
               |                      +-------------------+--------+ (1..N)   |
               |                                |                             |
               |                                | DATA                        |
               |                                v                             |
               |                      +-------------------+                   |
               |                      |  AWAITING DATA    |                   |
               |                      |    (354 Start)    |                   |
               |                      +-------------------+                   |
               |                                |                             |
               |                                | Ingest Stream until         |
               |                                | <CRLF>.<CRLF>               |
               |                                v                             |
               |                      +-------------------+                   |
               |                      |   DATA COMPLETE   |                   |
               |                      |  (Commit Engine)  |                   |
               |                      +-------------------+                   |
               |                                |                             |
               |                                | 250 OK / 550 Reject         |
               +--------------------------------+-----------------------------+
                                                |
                                                | QUIT
                                                v
                                      +-------------------+
                                      |  SESSION CLOSED   |
                                      +-------------------+
```

### Detailed State Transitions

1. **`CONNECTED` $\to$ `GREETING READ`:** Client connects to port 25. The server transmits `220 <hostname> ESMTP ready`.
2. **`GREETING READ` $\to$ `EHLO RECEIVED`:** Client transmits `EHLO <fqdn>`. Server advertises capabilities (`STARTTLS`, `SIZE`, `8BITMIME`, `ENHANCEDSTATUSCODES`).
3. **`STARTTLS Handshake`:** Client requests transport encryption. Upon `220 Ready to start TLS`, the TLS 1.3 handshake executes. Session state resets to un-greeted; client re-issues `EHLO` inside the encrypted channel.
4. **`EHLO RECEIVED` $\to$ `MAIL FROM READ`:** Client initiates a transaction via `MAIL FROM:<reverse-path>`. Server executes SPF verification and reverse-path syntax validation.
5. **`MAIL FROM READ` $\to$ `RCPT ACCEPTED`:** Client submits 1 to $N$ `RCPT TO:<forward-path>` commands. Server verifies local mailbox existence or relay authorization for each recipient.
6. **`RCPT ACCEPTED` $\to$ `AWAITING DATA`:** Client issues `DATA`. Server confirms readiness with `354 Start mail input; end with <CRLF>.<CRLF>`.
7. **`AWAITING DATA` $\to$ `DATA COMPLETE`:** Message bytes stream over the socket. Ingestion concludes exclusively upon reading `<CRLF>.<CRLF>`.
8. **Commit & Acknowledgment:** The server verifies message integrity and commits the message to the durable spool queue before emitting `250 2.0.0 OK: Queued`. Receipt of `250 OK` transfers delivery responsibility to the server.

### Summary

The SMTP protocol is an explicit state machine with rigid sequencing invariants. Transactions transition cleanly through initialization, sender verification, recipient authorization, streaming ingestion, and durable commitment.

---

<a id="chapter-4--wire-protocol-execution--framing-invariants"></a>

## Chapter 4 - Wire Protocol Execution & Framing Invariants

### Introduction

SMTP uses text-based, line-oriented framing delimited strictly by ASCII Carriage Return and Line Feed (`<CRLF>`, `\r\n`, hex `0x0D 0x0A`). Because the end of a message payload is signaled by a single period on a line, transparent transmission of arbitrary text requires an unambiguous framing and byte-stuffing protocol.

### Wire Protocol Trace

```smtp
S: 220 mx1.meghaduta.dev ESMTP MeghaDūta ready at Sat, 08 Aug 2026 14:03:02 +0000<CRLF>
C: EHLO mail-relay.example.com<CRLF>
S: 250-mx1.meghaduta.dev Hello mail-relay.example.com [198.51.100.15]<CRLF>
S: 250-SIZE 36700160<CRLF>
S: 250-8BITMIME<CRLF>
S: 250-STARTTLS<CRLF>
S: 250 ENHANCEDSTATUSCODES<CRLF>
C: STARTTLS<CRLF>
S: 220 2.0.0 Ready to start TLS<CRLF>
[... TLS 1.3 Handshake negotiated: TLS_AES_256_GCM_SHA384 ...]
C: EHLO mail-relay.example.com<CRLF>
S: 250-mx1.meghaduta.dev Hello mail-relay.example.com [198.51.100.15]<CRLF>
S: 250-SIZE 36700160<CRLF>
S: 250-8BITMIME<CRLF>
S: 250 ENHANCEDSTATUSCODES<CRLF>
C: MAIL FROM:<alice@example.com> BODY=8BITMIME<CRLF>
S: 250 2.1.0 Sender <alice@example.com> OK<CRLF>
C: RCPT TO:<bob@meghaduta.dev><CRLF>
S: 250 2.1.5 Recipient <bob@meghaduta.dev> OK<CRLF>
C: DATA<CRLF>
S: 354 Start mail input; end with <CRLF>.<CRLF><CRLF>
C: From: "Alice User" <alice@example.com><CRLF>
C: To: "Bob Recipient" <bob@meghaduta.dev><CRLF>
C: Subject: Byte-Stuffing Demonstration<CRLF>
C: Date: Sat, 08 Aug 2026 14:03:00 +0000<CRLF>
C: Content-Type: text/plain; charset=utf-8<CRLF>
C: <CRLF>
C: Standard body line.<CRLF>
C: .This line began with a leading dot in cleartext.<CRLF>
C: ..This line began with two leading dots in cleartext.<CRLF>
C: .<CRLF>
S: 250 2.0.0 OK: message queued 01J5K4QW7Z8YV6MNPRST9A4DEF<CRLF>
C: QUIT<CRLF>
S: 221 2.0.0 mx1.meghaduta.dev closing transmission channel<CRLF>
```

### The Dot-Stuffing Framing Invariant (RFC 5321 §4.5.2)

Because the terminating marker of the `DATA` stream is `<CRLF>.<CRLF>`, lines within the body beginning with a period (`.`) would cause premature termination or desynchronization without byte-level escaping.

```
Sender Cleartext Buffer                 Transmitted Wire Stream                 Receiver Decoded Output
------------------------                 -----------------------                 -----------------------
"Standard line\r\n"          ======>     "Standard line\r\n"          ======>    "Standard line\r\n"
".Leading dot\r\n"           ======>     "..Leading dot\r\n"          ======>    ".Leading dot\r\n"
"..Two dots\r\n"             ======>     "...Two dots\r\n"            ======>    "..Two dots\r\n"
[End of Payload]             ======>     ".\r\n"                      ======>    [DATA COMPLETE Signal]
```

- **Sender Rule (Dot-Stuffing):** Before transmitting any line of mail data, the sender MUST examine the first character. If it is a period (`.`, ASCII `0x2E`), the sender MUST prefix an additional period, emitting `..`.
- **Receiver Rule (Dot-Unstuffing):** When reading a line from the socket:
  - If the line consists strictly of `.<CRLF>`, the end-of-data marker has been reached and the receiver MUST transition out of data input mode.
  - If the line begins with `.` followed by any other character, the receiver MUST discard the first period before buffering or writing to non-volatile storage.

### Line Length & Bare LF Violations

- **Line Length Ceiling (RFC 5321 §4.5.3.1.6):** The maximum total length of an SMTP line, including `<CRLF>`, is strictly 1000 octets. Compliant servers MUST enforce this ceiling and MUST reject longer lines with a `500` error to prevent buffer exhaustion.
- **Bare LF Rejection:** Compliant MTAs MUST reject bare Line Feed characters (`\n` without preceding `\r`) with `500 5.5.2 Syntax error: Bare LF not allowed`. Bare LFs break downstream MIME parsers and create SMTP smuggling vulnerabilities.

### Summary

SMTP framing requires explicit `<CRLF>` delimiters, strict line length bounds of 1000 octets, and bidirectional dot-stuffing escaping to guarantee that arbitrary user payloads cannot corrupt protocol stream framing.

---

<a id="chapter-5--cryptographic-invariants--authentication-protocols"></a>

## Chapter 5 - Cryptographic Invariants & Authentication Protocols

### Introduction

Because SMTP originally lacked sender verification, modern email security relies on three interlocking standards: **SPF** (IP authorization), **DKIM** (cryptographic payload signatures), and **DMARC** (visible identity alignment).

```
       RFC 7208: SPF                                        RFC 6376: DKIM
 (Sender Policy Framework)                           (DomainKeys Identified Mail)
             │                                                    │
             ▼                                                    ▼
 Validates: Sending Server IP                         Validates: Cryptographic Signature
 Against: RFC 5321 MAIL FROM                         Against: RFC 5322 Headers + Body Hash
 Domain Owner DNS Records                            Domain Owner DNS Public Key
             │                                                    │
             └───────────────────────┬────────────────────────────┘
                                     │
                                     ▼
                               RFC 7489: DMARC
                  (Domain-based Message Authentication, Reporting,
                                 and Conformance)
                                     │
                                     ▼
                     Validates: Identifier Alignment
                     Does the authenticated domain (SPF or DKIM) match
                     the domain in the visible RFC 5322 From: header?
                                     │
                                     ▼
                      Enforces: Domain Owner Policy
                         (p=none, quarantine, reject)
```

### 1. Sender Policy Framework (SPF, RFC 7208)

- **Target:** Validates the domain in the RFC 5321 `MAIL FROM` envelope reverse-path against the client IP address.
- **DNS Record:** Evaluates TXT records at the sending domain:
  ```dns
  example.com. IN TXT "v=spf1 ip4:198.51.100.0/24 include:_spf.provider.com -all"
  ```
- **The 10-Lookup Limit (RFC 7208 §4.6.4):** To prevent Denial-of-Service amplification, SPF evaluation MUST abort with `PermError` if resolving mechanisms (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) cause more than 10 total DNS queries.
- **Limitation:** SPF validates _only_ the envelope return-path. It provides zero guarantees regarding the visible RFC 5322 `From:` header shown to the user.

---

### 2. DomainKeys Identified Mail (DKIM, RFC 6376)

DKIM provides cryptographic transit integrity and domain non-repudiation using asymmetric key cryptography (RSA-2048 or Ed25519).

#### Canonicalization Algorithms

To ensure signatures survive cosmetic formatting transformations applied by intermediate mail relays, DKIM defines two canonicalization algorithms:

- **`simple`:** Byte-exact preservation. No alteration of whitespace or line endings is tolerated.
- **`relaxed`:** Tolerates cosmetic MTA transformations:
  - _Header:_ Lowers header names; unfolds continuation lines; compresses whitespace runs (`\t`, ` `) into a single space; trims leading/trailing whitespace.
  - _Body:_ Discards trailing whitespace at end of lines; collapses multiple blank lines at the end of body into a single `<CRLF>`; requires terminating `<CRLF>`.

#### DKIM Signing & Verification Flow

1. **Body Digest (`bh=`):** The body is canonicalized via `c=header/body` (e.g., `relaxed`). A SHA-256 digest is computed and encoded into `bh=`.
2. **Signature Header (`b=`):** The `DKIM-Signature` header is prepared with an empty `b=` tag, appended to the canonicalized header list specified by `h=`, and signed with the domain private key.
3. **Public Key Resolution:** The receiver queries DNS using the selector `s=` and domain `d=`:
   ```dns
   s2026._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."
   ```
4. **Signature Verification:** The verifier reconstructs the canonicalized headers, re-computes `bh=`, and validates `b=` using the public key.

---

### 3. DMARC Policy & Alignment Matrix (RFC 7489)

DMARC solves identity spoofing by enforcing **Identifier Alignment** between the authenticated domains (SPF and DKIM) and the domain displayed in the user-facing RFC 5322 `From:` header.

#### Alignment Modes

- **Relaxed Alignment (Default):** Requires matching the **Organizational Domain** (e.g., `mail.example.com` aligns with `example.com`).
- **Strict Alignment:** Requires an exact FQDN match.

#### DMARC Decision Truth Table

Let $D_{\text{From}}$ be the RFC 5322 `From:` header domain. DMARC passes if and only if:
$$(\text{SPF} = \text{Pass} \land \text{Align}(D_{\text{SPF}}, D_{\text{From}})) \lor (\text{DKIM} = \text{Pass} \land \text{Align}(D_{\text{DKIM}}, D_{\text{From}}))$$

| SPF Result  | SPF Alignment vs `From:` | DKIM Result | DKIM Alignment vs `From:` | DMARC Evaluation | Domain Policy (`p=`) | Action Enforced by MTA            |
| :---------- | :----------------------- | :---------- | :------------------------ | :--------------- | :------------------- | :-------------------------------- |
| **Pass**    | **Aligned**              | **Pass**    | **Aligned**               | **PASS**         | Any policy           | Accept & Deliver                  |
| **Pass**    | **Aligned**              | Fail / None | Unaligned                 | **PASS**         | Any policy           | Accept & Deliver                  |
| Fail / Soft | Unaligned                | **Pass**    | **Aligned**               | **PASS**         | Any policy           | Accept & Deliver (Forwarder safe) |
| **Pass**    | Unaligned (Forwarder)    | Fail        | Unaligned                 | **FAIL**         | `p=none`             | Accept, Record Telemetry          |
| **Pass**    | Unaligned                | Fail        | Unaligned                 | **FAIL**         | `p=quarantine`       | Accept, Route to Junk/Spam        |
| **Pass**    | Unaligned                | Fail        | Unaligned                 | **FAIL**         | `p=reject`           | Refuse in SMTP (`550 5.7.1`)      |
| Fail        | Unaligned                | Fail        | Unaligned                 | **FAIL**         | `p=reject`           | Refuse in SMTP (`550 5.7.1`)      |

### Summary

SPF authorizes sending server IPs against the envelope; DKIM cryptographically signs headers and payload content; DMARC bridges both by requiring alignment with the user-visible `From:` header. When DMARC alignment fails under a `p=reject` policy, the MTA rejects the message in-band.

---

## Chapter 6 - MIME Architecture & Content Formatting

### Introduction

SMTP was standardized as a 7-bit ASCII transport protocol. Multipurpose Internet Mail Extensions (MIME, RFC 2045-2049) enables arbitrary binary attachments, rich multimedia, and non-English character sets without modifying the underlying transport layer.

### Recursive Multipart Tree Structure

MIME structures messages as hierarchical recursive trees. Leaf nodes encapsulate typed data; container nodes define boundaries:

```
                          multipart/mixed
                   (Boundary: "----=_Part_Root_01")
                                 │
         ┌───────────────────────┴───────────────────────┐
         ▼                                               ▼
 multipart/alternative                            application/pdf
(Boundary: "----=_Part_Alt_02")              (Content-Disposition: attachment)
         │                                   (Content-Transfer-Encoding: base64)
    ┌────┴────┐                                          │
    ▼         ▼                                          ▼
text/plain  text/html                         [Base64 Encoded Binary]
  (ASCII)   (HTML/UTF-8)
```

1. **`multipart/mixed`:** Container for distinct message components (e.g., text body combined with attached binary files).
2. **`multipart/alternative`:** Container where child parts represent identical semantic content rendered in different formats. MUAs evaluate child parts in bottom-to-top order, selecting the richest format they support (`text/html` takes precedence over `text/plain`).
3. **`multipart/related`:** Compound container where body parts reference sibling attachments via unique `Content-ID` headers (e.g., HTML bodies embedding an inline image: `<img src="cid:logo@example.com">`).

### Transfer Encodings

Because legacy 7-bit SMTP relays strip the high-order bit (`0x80`), MIME defines ASCII conversion layers:

- **Base64 (RFC 2045 §6.8):** Encodes arbitrary 8-bit octets into a 64-character subset of US-ASCII (`A-Z`, `a-z`, `0-9`, `+`, `/`). Every 3 binary bytes map to 4 ASCII characters (33% size expansion).
- **Quoted-Printable (RFC 2045 §6.7):** Preserves printable ASCII characters verbatim while encoding non-ASCII bytes as an equals sign followed by two hexadecimal digits (`=XX`). Efficient for largely English text containing occasional accents.

### Summary

MIME transforms flat 7-bit ASCII email into a typed, hierarchical object tree. Recursive multipart containers cleanly separate alternative renderings from binary attachments, and standard transfer encodings ensure transport survival.

---

## Chapter 7 - Mailbox Storage Formats & Retrieval Protocols

### Introduction

Once an incoming message traverses the MTA pipeline, it is committed to non-volatile mailbox storage and made available to client applications. The choice of storage architecture governs system concurrency, failure resilience, and performance.

### Mailbox Storage: `mbox` vs. `Maildir`

| Architectural Property     | mbox (RFC 4155)                                                              | Maildir (qmail) / Maildir++ Conventions (Courier)                                                   |
| :------------------------- | :--------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------- |
| **Physical Layout**        | Single monolithic flat file containing all concatenated messages.            | Directory containing three subdirectories: `tmp/`, `new/`, `cur/`. Each message is a separate file. |
| **Concurrency Control**    | Mandatory advisory file locking (`fcntl`, `flock`).                          | Lockless concurrent new message delivery via unique filenames and atomic POSIX `rename(2)`.         |
| **Failure Blast Radius**   | Process crash during write can corrupt the entire mailbox file.              | Uncommitted writes remain in `tmp/`; committed messages in `new/` and `cur/` remain isolated.       |
| **Flag / State Mutations** | Requires rewriting the entire file or appending custom non-standard headers. | Filesystem rename (e.g., appending flag suffix `:2,S` to filename).                                 |
| **Filesystem Overhead**    | Low inode usage (one inode per folder); high disk I/O on modifications.      | High inode usage (one inode per message); localized filesystem operations.                          |

---

### Access Protocols: POP3 vs. IMAP4rev2

```
                       POP3 (RFC 1939)                                   IMAP4rev2 (RFC 9051)
            +------------------------------------+               +------------------------------------+
            | Client-Centric Access Model        |               | Server-Authoritative State Model   |
            |                                    |               |                                    |
            | 1. Connect & Authenticate          |               | 1. Connect & Authenticate          |
            | 2. Download all messages           |               | 2. Synchronize UID & Flag State    |
            | 3. Issue DELE (purge from server)  |               | 3. Fetch specific parts on demand  |
            | 4. Disconnect                      |               | 4. Server maintains state & search |
            +------------------------------------+               +------------------------------------+
                             │                                                    │
                             ▼                                                    ▼
            State lives exclusively on MUA disk.                 Authoritative state persists on server.
            Multi-device synchronization impossible.             Synchronized across laptop, phone, web.
```

#### Push Notification Mechanics: IMAP IDLE Extension (RFC 2177)

Polling mailboxes periodically introduces delivery latency and wastes server CPU and network bandwidth. The IMAP `IDLE` extension (RFC 2177) is an optional capability implemented alongside base IMAP4rev1 (RFC 3501) and IMAP4rev2 (RFC 9051) enabling real-time server-push notifications:

```
[Recipient MUA]                                                     [MeghaDūta IMAP Daemon]
      │                                                                        │
      │── 1. C: a01 SELECT INBOX ─────────────────────────────────────────────>│
      │<─ 2. S: * 44 EXISTS \r\n a01 OK [READ-WRITE] Completed ───────────────│
      │                                                                        │
      │── 3. C: a02 IDLE ─────────────────────────────────────────────────────>│
      │<─ 4. S: + idling ──────────────────────────────────────────────────────│
      │   [Connection held open indefinitely; no network traffic]              │
      │                                                                        │
      │                                                     [Inbound MDA writes new mail to INBOX]
      │                                                     [Storage Engine emits MailStored event]
      │                                                                        │
      │<─ 5. S: * 45 EXISTS ───────────────────────────────────────────────────│
      │                                                                        │
      │── 6. C: DONE ─────────────────────────────────────────────────────────>│
      │<─ 7. S: a02 OK IDLE terminated ────────────────────────────────────────│
      │                                                                        │
      │── 8. C: a03 FETCH 45 (FLAGS BODY.PEEK[]) ─────────────────────────────>│
```

1. The client issues `IDLE`.
2. The server responds with continuation `+ idling` and leaves the command running without sending a completion tag.
3. When the storage engine commits a new message, it emits a `MailStored` domain event.
4. The IMAP session pushes an unsolicited `* 45 EXISTS` response immediately over the open socket (note: IMAP4rev2 / RFC 9051 removed the legacy `* N RECENT` response from RFC 3501).
5. The client sends `DONE`, fetches the payload, and re-issues `IDLE`.

### Summary

The `Maildir` filesystem storage convention provides robust message storage using unique filenames and atomic POSIX renames, avoiding global file locks for new message delivery. IMAP4rev2 (RFC 9051) establishes the server as the authoritative state repository across multiple client devices, while the IMAP IDLE extension (RFC 2177) eliminates polling latency through event-driven push notifications.
