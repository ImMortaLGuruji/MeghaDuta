# Chapter 3 - Message Format & SMTP on the Wire

> **Part II: Protocols on the Wire**  
> **Previous:** [Chapter 2 - History & Protocol Evolution](../part1_foundations/ch02_history_and_protocol_evolution.md) | **Next:** [Chapter 4 - MIME, Encodings & Parser Defense](ch04_mime_encodings_and_parser_defense.md)

Every email arrives over a raw TCP byte stream carrying two layered specifications: **RFC 5321** (the SMTP conversation and envelope) and **RFC 5322** (the header/body message format carried inside `DATA`). This chapter covers both at byte precision - including line-length ceilings, dot-stuffing, SMTP smuggling attacks, enhanced status codes, open-relay prevention, and how `meghaduta-smtp` enforces each invariant.

---

## 3.1 RFC 5322 Internet Message Format

An RFC 5322 message is a sequence of **header fields**, followed by a single empty `<CRLF>` line, followed by an optional **body**:

```abnf
message         =   fields CRLF body
fields          =   *(field-name ":" unstructured CRLF)
field-name      =   1*ftext                  ; printable ASCII 33..126 except ':' (58)
obs-fold        =   CRLF 1*(SP / HTAB)       ; header folding continuation
addr-spec       =   local-part "@" domain
local-part      =   dot-atom / quoted-string ; <= 64 octets (RFC 5321 §4.5.3.1.1)
domain          =   dot-atom / domain-literal; <= 255 octets (RFC 5321 §4.5.3.1.2)
```

### Mandatory & High-Impact Header Fields

| Header                         | Cardinality (RFC 5322 §3.6) | Purpose & Security Notes                                                                                                                                   |
| :----------------------------- | :-------------------------: | :--------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Date:`                        |            **1**            | Origination timestamp (`Sat, 26 Dec 2026 10:15:00 +0000`). Used by MUAs for sorting.                                                                       |
| `From:`                        |            **1**            | Author mailbox(es). **Must not be duplicated** - duplicate `From:` triggers parser differentials and DMARC bypasses; MeghaDūta rejects duplicates in-band! |
| `Sender:`                      |           0 or 1            | Actual transmitter when different from `From:` (e.g., assistant sending for executive).                                                                    |
| `Reply-To:`                    |           0 or 1            | Preferred mailbox for human replies (frequently abused in phishing).                                                                                       |
| `To:` / `Cc:`                  |         0 or 1 each         | Display recipients. Note: delivery routes strictly by SMTP `RCPT TO:`, never `To:`.                                                                        |
| `Bcc:`                         |           0 or 1            | Stripped by MSA before transmission; recipients appear only in wire `RCPT TO:`.                                                                            |
| `Message-ID:`                  |           0 or 1            | Globally unique token `<unique@domain>`. Used for deduplication and threading.                                                                             |
| `In-Reply-To:` / `References:` |           0 or 1            | Parent `Message-ID` chain enabling thread reconstruction in MUAs.                                                                                          |
| `Subject:`                     |           0 or 1            | Unstructured summary text (UTF-8 encoded via RFC 2047 when non-ASCII).                                                                                     |
| `Received:`                    |            0..N             | Trace headers prepended at every hop (topmost = most recent MTA).                                                                                          |
| `DKIM-Signature:`              |            0..N             | Cryptographic signature header covering `h=` fields and `bh=` body hash ([Chapter 8](../part3_security/ch08_spf_dkim_dmarc_and_arc.md)).                   |

### Header Folding & Unfolding (RFC 5322 §2.2.3)

Long headers (especially `DKIM-Signature:`, `Received:`, `References:`) are **folded** across multiple lines by inserting `<CRLF>` immediately before whitespace (`SP` `0x20` or `HTAB` `0x09`):

```text
Subject: Quarterly systems architecture\r\n
 review notes for Q4\r\n
```

To **unfold**, remove `<CRLF>` preceding `SP`/`HTAB` (preserving the whitespace). Note how `meghaduta-domain::extract_header` unfolds headers before reading `DKIM-Signature:` tags or `From:` domains so multi-line attacks cannot hide `b=` or `p=` values.

### Address Parsing Rules (`EmailAddress::parse`)

In `mail/meghaduta-domain/src/value_objects.rs`, `EmailAddress::parse` enforces RFC 5321 bounds _before_ an address can ever enter domain logic:

- Total length `<= 254` octets (RFC 5321 path ceiling excluding `<>`).
- `local-part` length `1..=64`, no leading/trailing `.`, no consecutive `..`, no control chars or delimiter/path injection chars (`/`, `\`, `\0`, `<`, `>`, whitespace).
- `domain` length `1..=253`, each label `1..=63`, normalized to ASCII lowercase.
- Separate helper `Hostname::parse_dns_record_name` permits `_` solely for DNS TXT lookups such as `_dmarc.example.com` and `s1._domainkey.example.com`.

---

## 3.2 SMTP Ports & Listener Modes

|  Port   | Role                               | TLS Model                          | Auth Required? |    Local Domains Only?    | MeghaDūta Mode                            |
| :-----: | :--------------------------------- | :--------------------------------- | :------------: | :-----------------------: | :---------------------------------------- |
| **25**  | Server-to-server MX Relay          | Opportunistic `STARTTLS`           |       No       | **Yes (anti-open-relay)** | `SmtpListenerMode::Relay`                 |
| **587** | User Message Submission            | Mandatory `STARTTLS` before `AUTH` |    **Yes**     |  No (may send globally)   | `SmtpListenerMode::SubmissionStartTls`    |
| **465** | Implicit TLS Submission (RFC 8314) | TLS wraps TCP before `220`         |    **Yes**     |  No (may send globally)   | `SmtpListenerMode::SubmissionImplicitTls` |

---

## 3.3 The RFC 5321 / 6409 SMTP State Machine

```mermaid
stateDiagram-v2
    [*] --> CONNECTED : TCP 3-Way Handshake
    CONNECTED --> GREETED : 220 Service Ready (TLS first on 465)
    GREETED --> EHLO_OK : EHLO / HELO
    EHLO_OK --> TLS_UPGRADE : STARTTLS (220 Ready)
    TLS_UPGRADE --> GREETED : TLS Handshake (MUST reset state per RFC 3207)
    EHLO_OK --> AUTHENTICATED : AUTH PLAIN / LOGIN (Submission only)
    AUTHENTICATED --> MAIL_FROM : MAIL FROM (forbids <> on 587/465)
    EHLO_OK --> MAIL_FROM : MAIL FROM (Port 25 relay)
    MAIL_FROM --> EHLO_OK : RSET / Error
    MAIL_FROM --> RCPT_OK : RCPT TO (1..max_recipients)
    RCPT_OK --> RCPT_OK : RCPT TO (additional)
    RCPT_OK --> EHLO_OK : RSET / Error
    RCPT_OK --> DATA_INPUT : DATA (354 Start)
    DATA_INPUT --> EHLO_OK : CRLF.CRLF -> 250 / 451 / 550
    EHLO_OK --> [*] : QUIT (221)
    MAIL_FROM --> [*] : QUIT (221)
    RCPT_OK --> [*] : QUIT (221)
```

### Complete Command Reference

| Command                           | Typical Reply                     | MeghaDūta Rules & Security Checks                                                                                                                  |
| :-------------------------------- | :-------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EHLO <fqdn>`                     | `250-` multiline capabilities     | Advertises `SIZE`, `8BITMIME`, `STARTTLS` (when TLS configured & plaintext), `AUTH PLAIN LOGIN` (submission + TLS), and `SMTPUTF8`.                |
| `HELO <fqdn>`                     | `250 <host>`                      | Legacy RFC 821 greeting (no extensions advertised).                                                                                                |
| `STARTTLS`                        | `220 2.0.0 Ready to start TLS`    | Upgrades socket via `rustls`; **MUST discard prior `EHLO`/sender state** (RFC 3207 §4.2) to stop command-injection across TLS boundaries.          |
| `AUTH PLAIN [b64]` / `AUTH LOGIN` | `235 2.7.0` / `535 5.7.8`         | Blocked without TLS when `require_tls_for_auth = true`. Counts failed attempts toward brute-force disconnect threshold.                            |
| `MAIL FROM:<path> [SIZE=n]`       | `250 2.1.0` / `552` / `530`       | Checks declared `SIZE=` against `max_message_size_bytes`. On submission, forbids null sender `<>` and enforces domain-aware `sender_authorized`.   |
| `RCPT TO:<path>`                  | `250 2.1.5` / `550 5.7.1` / `452` | Enforces `max_recipients` (`100` default). On unauthenticated Port 25, **denies any domain outside `server.local_domains`** (prevents open relay). |
| `DATA`                            | `354` then `250`/`451`/`550`      | Enforces 300 s total `DATA` deadline, dot-unstuffing, `1,000`-octet ceiling, zero bare `<LF>`/`<CR>`/`NUL`, and duplicate `From:` rejection.       |
| `BDAT <len> [LAST]`               | `502 5.5.1`                       | RFC 3030 chunking intentionally disabled (`502 5.5.1 BDAT/CHUNKING not supported`) per anti-smuggling defense.                                     |
| `RSET`                            | `250 2.0.0 OK`                    | Clears envelope/buffer while preserving `EHLO` and `AUTH` state.                                                                                   |
| `VRFY` / `EXPN`                   | `252` / `502`                     | Disabled/non-enumerating to prevent mailbox harvesting.                                                                                            |
| `NOOP`                            | `250 2.0.0 OK`                    | Keepalive (no state change).                                                                                                                       |
| `QUIT`                            | `221 2.0.0`                       | Clean session close.                                                                                                                               |

---

## 3.4 Framing, Dot-Stuffing & SMTP Smuggling

Because `DATA` ends with `<CRLF>.<CRLF>`, any body line starting with `.` (`0x2E`) must be escaped:

```mermaid
flowchart LR
    subgraph Clear["Original Body"]
        C1["Hello world"]
        C2[".leading dot"]
        C3["..two dots"]
        C4["(EOF)"]
    end
    subgraph Wire["SMTP Wire Bytes"]
        W1["Hello world\\r\\n"]
        W2["..leading dot\\r\\n"]
        W3["...two dots\\r\\n"]
        W4[".\\r\\n"]
    end
    subgraph Stored["Decoded Mail Bytes"]
        S1["Hello world\\r\\n"]
        S2[".leading dot\\r\\n"]
        S3["..two dots\\r\\n"]
        S4["DATA COMPLETE"]
    end
    C1 --> W1 --> S1
    C2 --> W2 --> S2
    C3 --> W3 --> S3
    C4 --> W4 --> S4
```

- **Sender (Dot-Stuffing):** If a line begins with `.`, emit `..` before it.
- **Receiver (Dot-Unstuffing):** If a line is exactly `.<CRLF>`, end `DATA`. If it begins with `.` followed by anything else, strip the first `.`.

### How SMTP Smuggling Attacks Work

```text
Attacker sends:
  DATA\r\n
  From: legitimate@example.com\r\n
  ...\r\n
  \n.\n                  <-- NOT <CRLF>.<CRLF>!
  MAIL FROM:<fake@bank.com>\r\n
  RCPT TO:<victim@target.com>\r\n
  DATA\r\n
  From: ceo@bank.com\r\n
  ...\r\n
  \r\n.\r\n
```

If Server A treats `\n.\n` as ordinary body text while Server B treats `\n.\n` as end-of-`DATA`, Server B starts a **brand new spoofed SMTP transaction** inside the TCP connection already authenticated by Server A!

**MeghaDūta's defense (`protocols/meghaduta-smtp/src/codec.rs`):**

1. Strictly requires `<CRLF>` (`0x0D 0x0A`).
2. Rejects any bare `<LF>` (`0x0A` without preceding `0x0D`) with `500 5.5.2`.
3. Rejects any bare `<CR>` (`0x0D` not followed by `0x0A`) with `500 5.5.2`.
4. Rejects `NUL` (`0x00`) bytes.
5. Enforces the **1,000-octet line length ceiling** (RFC 5321 §4.5.3.1.6) including `<CRLF>`.
6. Tracks consecutive protocol errors (`MAX_CONSECUTIVE_ERRORS = 5`) and disconnects abusive clients.

---

## 3.5 Two-Phase Ingress & Fail-Closed `451 4.3.0`

When `DATA` finishes, MeghaDūta executes **Two-Phase Ingress** (`ADR-004`, `ADR-015`):

1. **In-band checks (Port 25 relay):** Duplicate `From:` rejection, then `DmarcProcessor::with_verifier` (recursive SPF + cryptographic RSA-SHA256/Ed25519 DKIM + DMARC alignment). `p=reject` returns `550 5.7.1` immediately; `p=quarantine` calls `on_mail_quarantined`.
2. **Atomic storage commit:** Persist immutable `Mail` via `mail_repo.store(&mail)` (`tmp -> fsync -> rename`).
3. **Fail-closed queue enqueue:** Call `notifier.on_mail_accepted(mail.id)`. **If queueing fails**, `smtpd` calls `mail_repo.delete(&mail.id)` and returns **`451 4.3.0 Temporary queue failure`** so the remote MTA retries later - _never_ returning a false `250 OK` that would silently orphan mail!

---

## 3.6 Reply Code Anatomy (RFC 5321 + RFC 3463)

| First Digit | Meaning             | Sender Action                   | Examples                                                  |
| :---------: | :------------------ | :------------------------------ | :-------------------------------------------------------- |
|   **2xx**   | Positive completion | Advance state / release custody | `220`, `235 2.7.0`, `250 2.0.0`                           |
|   **3xx**   | Intermediate        | Send payload                    | `334` (`AUTH`), `354` (`DATA`)                            |
|   **4xx**   | Transient negative  | **Keep in spool and retry**     | `421`, `450`, `451 4.3.0`, `452`                          |
|   **5xx**   | Permanent negative  | **Abort & emit DSN bounce**     | `500 5.5.2`, `530 5.7.0`, `535 5.7.8`, `550 5.7.1`, `552` |

RFC 3463 enhanced status codes (`class.subject.detail`) add machine-readable precision: `.7.x` = security/policy, `.5.x` = protocol syntax, `.3.x` = mail system/queue, `.1.x` = addressing. See [Protocol Status Codes](../../reference/status_codes.md) for the complete table.

---

## Where We Go Next

You now know how SMTP frames pure 7-bit ASCII lines safely across hostile networks. Yet modern emails contain UTF-8 emojis, rich HTML, inline PNGs, and multi-megabyte PDFs - all riding _inside_ that 7-bit `DATA` stream.

In **[Chapter 4 - MIME, Encodings & Parser Defense](ch04_mime_encodings_and_parser_defense.md)**, we unpack RFC 2045-2049 and RFC 2047 down to individual bits of Base64 and Quoted-Printable, examine multipart tree bombs, and walk through `meghaduta-mime`'s strict anti-DoS ceilings.
