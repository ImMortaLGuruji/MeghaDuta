# Deep Dive 1 - RFC 5322 Message Format & RFC 5321/6409 SMTP Reference

> **Purpose:** Everything a systems engineer needs to implement, parse, debug, and defend an Internet Message Format (RFC 5322) and SMTP/Submission (RFC 5321/6409) server without leaving this repository.

---

## Part A: RFC 5322 Internet Message Format

### 1. Physical Structure on the Wire

An RFC 5322 message is a sequence of lines terminated strictly by `<CRLF>` (`0x0D 0x0A`), partitioned into two sections by the **first blank line** (`<CRLF><CRLF>`):

```text
header-field-1<CRLF>
header-field-2<CRLF>
  folded-continuation<CRLF>
<CRLF>                        <-- empty line separates headers from body
body line 1<CRLF>
body line 2<CRLF>
```

**Line-length rules (RFC 5322 §2.1.1):**

- **MUST** limit lines to **998 characters** excluding `<CRLF>` (**1,000 octets total**).
- **SHOULD** wrap human-readable lines at **78 characters** excluding `<CRLF>` so older terminals and quoted replies stay legible.
- Characters in headers are historically US-ASCII (`1..=127`, excluding `CR`, `LF`, and `NUL`). Internationalized text uses RFC 2047 encoded-words (`=?UTF-8?B?...?=`) or the RFC 6532 `SMTPUTF8` extension.

### 2. Header Syntax & Folding (RFC 5322 §2.2, §2.2.3)

```abnf
field       = field-name ":" unstructured CRLF
field-name  = 1*ftext
ftext       = %d33-57 / %d59-126    ; printable US-ASCII except ':' (58)
```

Long header values are **folded** by inserting `<CRLF>` before any existing whitespace (`SP` `0x20` or `HTAB` `0x09`):

```text
Received: from mail.example.com (mail.example.com [198.51.100.10])
    by mx1.meghaduta.dev (MeghaDuta) with ESMTP id 01J5K4QW;
    Sat, 26 Dec 2026 00:00:00 +0000
```

**Unfolding rule (RFC 5322 §2.2.3):** Remove `<CRLF>` immediately preceding WSP (`SP` or `HTAB`), keeping the whitespace character itself. Note that **MeghaDūta's** `extract_header()` in [`mail/meghaduta-domain/src/auth_processors.rs`](../../mail/meghaduta-domain/src/auth_processors.rs) and `parse_headers()` in [`mail/meghaduta-mime/src/parser.rs`](../../mail/meghaduta-mime/src/parser.rs) both unfold continuation lines before parsing tags like `d=`, `s=`, `bh=`, and `b=` in `DKIM-Signature:`.

### 3. Essential RFC 5322 Headers & Cardinality

| Header                        |  Max Count  | Purpose & Security Notes                                                                                                                                                                     |
| :---------------------------- | :---------: | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `Date:`                       |    **1**    | Origination timestamp (e.g., `Sat, 26 Dec 2026 00:00:00 +0000`). Required by RFC 5322 §3.6.                                                                                                  |
| `From:`                       |    **1**    | Author mailbox(es) shown in MUAs. **Duplicate `From:` headers are a classic spoofing/parser-differential vector**; MeghaDūta rejects them both in-band in `SmtpSession` and in `MimeParser`. |
| `Sender:`                     |   0 or 1    | Agent transmitting on behalf of multiple or delegated `From:` authors. Required by RFC 5322 if `From:` has multiple mailboxes.                                                               |
| `Reply-To:`                   |   0 or 1    | Suggested destination for replies (often abused in Business Email Compromise phishing).                                                                                                      |
| `To:`, `Cc:`                  | 0 or 1 each | Visible recipients. **Bcc** addresses appear in SMTP `RCPT TO` but are stripped from message headers before delivery.                                                                        |
| `Message-ID:`                 |   0 or 1    | Globally unique identifier `<unique@domain>`. Used for deduplication and threading.                                                                                                          |
| `In-Reply-To:`, `References:` | 0 or 1 each | Space-separated list of ancestor `Message-ID`s used by MUAs to reconstruct conversation threads (JWZ threading algorithm).                                                                   |
| `Subject:`                    |   0 or 1    | Human summary; non-ASCII uses RFC 2047 encoded-words.                                                                                                                                        |
| `Received:`                   |    0..N     | **Prepended** (never appended!) by each MTA hop. Read **bottom-to-top** to trace origin; attackers can forge entries _below_ the first hop you trust.                                        |
| `Return-Path:`                |   0 or 1    | Added **only** by the final MDA upon local delivery, recording the RFC 5321 `MAIL FROM` reverse-path (e.g., `<bounce@example.com>` or `<>`).                                                 |
| `Authentication-Results:`     |    0..N     | Added by receiving boundary MTA (RFC 8601) summarizing SPF/DKIM/DMARC verdicts. **Strip or ignore untrusted inbound headers claiming your own `authserv-id`.**                               |
| `Auto-Submitted:`             |   0 or 1    | Set to `auto-replied` or `auto-generated` on bounces/vacations (RFC 3834) to break auto-responder loops.                                                                                     |

### 4. Address Grammar (`addr-spec`, RFC 5322 §3.4.1 & RFC 5321 §4.5.3.1)

```abnf
addr-spec   = local-part "@" domain
local-part  = dot-atom / quoted-string
```

- **Local-part limit:** **64 octets** (RFC 5321 §4.5.3.1.1). Case-sensitive in theory (RFC 5321 §2.4), case-insensitive in practice for most mailbox providers.
- **Domain limit:** **253 octets** in DNS presentation format (255 octets in wire length-prefixed format; each label `1..=63` octets, LDH rule: ASCII letters, digits, hyphen, no leading/trailing hyphen). Always normalized to lowercase.
- **Path-traversal defense:** Even though RFC 5322 quoted local-parts theoretically permit characters like `/` or `..`, MeghaDūta's `EmailAddress::parse` rejects `/`, `\`, `<`, `>`, `"`, `,`, `;`, `@`, control chars, whitespace, and leading/trailing/consecutive dots (`..`) so addresses can never inject SMTP commands or escape Maildir directories.

---

## Part B: RFC 5321 SMTP & RFC 6409 Submission

### 5. Port & Security Role Matrix

|  Port   | Protocol                | Typical Peer     | Auth Required                          | TLS Policy                         | MeghaDūta Mode                            |
| :-----: | :---------------------- | :--------------- | :------------------------------------- | :--------------------------------- | :---------------------------------------- |
| **25**  | SMTP Relay (MTA→MTA)    | External MTAs    | **No** (accepts `local_domains` only!) | Opportunistic `STARTTLS`           | `SmtpListenerMode::Relay`                 |
| **587** | Submission (MUA→MSA)    | End-user clients | **Yes** (`SASL PLAIN`/`LOGIN`)         | Mandatory `STARTTLS` before `AUTH` | `SmtpListenerMode::SubmissionStartTls`    |
| **465** | Implicit TLS Submission | End-user clients | **Yes** (`SASL PLAIN`/`LOGIN`)         | Immediate TLS handshake (RFC 8314) | `SmtpListenerMode::SubmissionImplicitTls` |

> **Why Port 25 rejects external `RCPT TO`:** If Port 25 relays to arbitrary domains for unauthenticated clients, it becomes an **open relay** - spammers immediately hijack it to launder bulk mail through your IP, destroying reputation within hours. MeghaDūta checks `cfg.server.local_domains` on every unauthenticated Port 25 `RCPT TO` and returns `550 5.7.1 Relaying denied`.

### 6. Command-by-Command Semantics

| Command                     | Valid States                 | Typical Replies                       | Key Subtlety                                                                                                                                                               |
| :-------------------------- | :--------------------------- | :------------------------------------ | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EHLO <domain>`             | Any (resets txn)             | `250-...` multi-line                  | Replaces legacy `HELO`. Server lists extensions; last line uses space (`250 `), earlier lines use hyphen (`250-`).                                                         |
| `HELO <domain>`             | Any (resets txn)             | `250 <hostname>`                      | Legacy RFC 821 greeting; no extension negotiation.                                                                                                                         |
| `STARTTLS`                  | After `EHLO`, plaintext only | `220 2.0.0 Ready`                     | **RFC 3207 §4.2:** After TLS handshake completes, server **MUST discard all prior protocol knowledge** (client domain, auth, envelope) and require a fresh `EHLO`.         |
| `AUTH <mech> [init]`        | After `EHLO`, TLS active     | `334 ...`, `235 2.7.0`, `535 5.7.8`   | RFC 4954. `PLAIN` sends `base64(authzid \0 authcid \0 password)`. `LOGIN` sends separate base64 prompts for `Username:` (`VXNlcm5hbWU6`) and `Password:` (`UGFzc3dvcmQ6`). |
| `MAIL FROM:<path> [params]` | After `EHLO`                 | `250 2.1.0`, `552 5.3.4`, `553 5.7.1` | Null sender `<>` represents bounces/DSNs (forbidden on submission ports). Checks declared `SIZE=N` against `max_message_bytes`.                                            |
| `RCPT TO:<path>`            | After `MAIL FROM`            | `250 2.1.5`, `452 4.5.3`, `550 5.7.1` | Repeatable up to `max_recipients` (RFC 5321 requires supporting ≥ 100). On Port 25 relay, checks `local_domains`.                                                          |
| `DATA`                      | After ≥ 1 `RCPT TO`          | `354 ...`, then `250` / `451` / `550` | Enters dot-stuffed byte stream mode terminated exclusively by `<CRLF>.<CRLF>`. Custody transfers **only** when `250 OK` is sent.                                           |
| `RSET`                      | Any                          | `250 2.0.0`                           | Aborts current transaction (clears envelope), keeps `EHLO` and TLS/AUTH state.                                                                                             |
| `NOOP`                      | Any                          | `250 2.0.0`                           | Keep-alive; useful for testing framing and connectivity.                                                                                                                   |
| `QUIT`                      | Any                          | `221 2.0.0`                           | Graceful channel close.                                                                                                                                                    |
| `VRFY` / `EXPN`             | Policy-disabled              | `502 5.5.1`                           | Disabled to prevent mailbox enumeration.                                                                                                                                   |
| `BDAT` / `CHUNKING`         | Policy-disabled              | `502 5.5.1`                           | RFC 3030 binary chunking disabled in v0.1.x to eliminate `BDAT`+`DATA` smuggling differentials.                                                                            |

### 7. Reply Code Structure (RFC 5321 §4.2 & RFC 3463 Enhanced Codes)

Every SMTP reply begins with a **3-digit code** `XYZ`:

- **`X` (Severity):** `2` = Positive completion, `3` = Positive intermediate (`334`, `354`), `4` = **Transient negative** (sender MUST queue & retry), `5` = **Permanent negative** (sender MUST NOT retry; bounce instead).
- **`Y` (Category):** `0` = Syntax, `1` = Information, `2` = Connections, `5` = Mail system.
- **Multi-line replies:** Continuation lines have `-` at index 3 (`250-SIZE 36700160`); the final line has a space (`250 SMTPUTF8`).

**RFC 3463 Enhanced Status Codes (`class.subject.detail`)** give machine-readable failure precision (see [`status_codes.md`](../reference/status_codes.md) for the full table):

- `2.0.0` - generic success
- `4.3.0` - temporary mail-system/queue/storage failure (do **not** bounce!)
- `4.4.2` - network timeout / connection dropped
- `5.3.4` - message too big for system
- `5.5.2` - syntax error (e.g., bare `<LF>`, line > 1,000 octets)
- `5.7.1` - delivery/relay not authorized, DMARC `p=reject`, or duplicate `From:`

### 8. SMTP Smuggling Explained (Why Strict `<CRLF>` Matters)

**The attack (SEC Consult, 2023):** Suppose Server A treats `\n.\n` (bare LF) as end-of-`DATA`, while Server B treats only `\r\n.\r\n` as end-of-`DATA`. An attacker embeds `\n.\nMAIL FROM:<spoof@trusted.com>\r\n...` inside a legitimate message sent through Server A. Server A forwards the bytes verbatim; Server B thinks the first message ended at the embedded sequence and interprets the rest as a **brand-new SMTP transaction** originating from Server A's authorized IP - bypassing SPF!

**MeghaDūta's defense** in [`protocols/meghaduta-smtp/src/codec.rs`](../../protocols/meghaduta-smtp/src/codec.rs):

1. Reject any bare `<LF>` (`\n` not preceded by `\r`).
2. Reject any bare `<CR>` (`\r` not followed by `\n`).
3. Reject any `NUL` (`0x00`) byte.
4. Reject any line exceeding `1,000` octets (including `<CRLF>`).
5. Disable `BDAT` / `CHUNKING`.
6. Strictly unstuff leading `..` → `.` and terminate `DATA` **only** on `<CRLF>.<CRLF>`.

### 9. Outbound MX Resolution & Retry Theory (RFC 5321 §5.1, §4.5.4.1)

When delivering to `bob@example.org`:

1. Query DNS **MX** records for `example.org`.
2. **If MX returns `NODATA` / `NXDOMAIN` (empty set):** RFC 5321 §5.1 requires **implicit MX fallback** - synthesize a single target `(preference=0, exchange=example.org)` and resolve its `A`/`AAAA` records. (MeghaDūta's `HickoryDnsResolver` maps `NoRecordsFound` to `Ok(vec![])` so fallback triggers cleanly.)
3. Sort MX targets by ascending `preference` (lower = higher priority). Skip any target matching `local_hostname` (**self-MX loop prevention**) or resolving to non-routable IPs (**SSRF defense**, including IPv4-mapped IPv6 `::ffff:127.0.0.1`).
4. Try each target and address in order:
   - `2xx`: mark `Delivered`.
   - `5xx`: stop immediately, mark `PermanentFailure`, generate RFC 3464 DSN to `MAIL FROM` (unless `MAIL FROM` is `<>`, preventing bounce loops!).
   - `4xx` or connect error: try remaining addresses/MX records; if all fail, schedule exponential backoff retry (`initial * 2^(attempt-1)`, capped at `max_backoff_secs`). RFC 5321 recommends retrying for **4-5 days** before giving up permanently.
