# Deep Dive 4 - IMAP4rev2, IMAP IDLE, POP3 & RFC 3464 DSNs

> **Purpose:** Complete technical reference for mailbox synchronization (RFC 9051/3501/2177), legacy retrieval (RFC 1939/2449), and Delivery Status Notifications (RFC 3464).

---

## Part A: IMAP4rev2 (RFC 9051) & IMAP IDLE (RFC 2177)

### 1. IMAP State Machine

Every IMAP connection moves strictly through four states:

```mermaid
stateDiagram-v2
    [*] --> NOT_AUTHENTICATED : TCP / TLS Connect
    NOT_AUTHENTICATED --> AUTHENTICATED : LOGIN / AUTHENTICATE
    NOT_AUTHENTICATED --> LOGOUT : LOGOUT
    AUTHENTICATED --> SELECTED : SELECT / EXAMINE
    SELECTED --> AUTHENTICATED : CLOSE / UNSELECT
    AUTHENTICATED --> LOGOUT : LOGOUT
    SELECTED --> LOGOUT : LOGOUT
    LOGOUT --> [*]
```

- **Not Authenticated:** Only `CAPABILITY`, `NOOP`, `LOGOUT`, `STARTTLS`, `LOGIN`, `AUTHENTICATE` are allowed.
  - Per RFC 8314 / RFC 9051, when TLS is inactive, MeghaDūta advertises `LOGINDISABLED` and rejects `LOGIN` with `NO [PRIVACYREQUIRED]`.
- **Authenticated:** Adds `LIST`, `CREATE`, `DELETE`, `RENAME`, `STATUS`, `APPEND`, `SELECT` (read-write), `EXAMINE` (read-only).
- **Selected:** Adds `FETCH`, `STORE`, `SEARCH`, `EXPUNGE`, `COPY`, `MOVE`, `IDLE`, `CLOSE`, `UID <cmd>`.

### 2. Tagged vs Untagged vs Continuation Responses

Every client command carries an arbitrary **tag** (e.g., `A001`, `a42`) so commands can theoretically be pipelined:

- **Tagged completion:** `A001 OK ...`, `A001 NO ...` (operational failure), `A001 BAD ...` (syntax error).
- **Untagged data:** `* 12 EXISTS`, `* 3 FETCH (...)`, `* SEARCH 1 4 9`, `* 2 EXPUNGE`.
- **Continuation request:** `+ idling` or `+ ready for literal data`.

### 3. Sequence Numbers vs UIDs vs `UIDVALIDITY` (RFC 9051 §2.3.1.1)

This is the single most important concept in IMAP:

| Property               | Sequence Number (`1..N`)                                   | `UID` (`u32`, non-zero)                                                                                              |
| :--------------------- | :--------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------- |
| Scope                  | Current mailbox session snapshot                           | Persistent per folder                                                                                                |
| Stability on `EXPUNGE` | **Shifts!** If msg 2 is expunged, old msg 3 becomes msg 2. | **Immutable!** Old msg 3 keeps its exact UID forever.                                                                |
| Monotonicity           | Contiguous `1, 2, 3, ...`                                  | Strictly increasing; **never reused**, even after deletion!                                                          |
| Cache invalidation     | N/A                                                        | Paired with **`UIDVALIDITY`** (`u32`, non-zero). If `UIDVALIDITY` changes, clients MUST wipe cached UIDs and resync. |

**Critical `EXPUNGE` numbering rule (RFC 9051 §7.5.1):** If messages 2 and 5 are deleted together, the server emits:

1. `* 2 EXPUNGE` (old message 5 immediately shifts down to become message 4!)
2. `* 4 EXPUNGE` (NOT `* 5 EXPUNGE`, and certainly NOT `* 1 EXPUNGE`!).

MeghaDūta's `ImapSession::handle_expunge` implements this exact `seq = idx + 1 - removed` formula.

### 4. Flags & `.SILENT` / `BODY.PEEK[]`

- **Standard system flags:** `\Seen`, `\Answered`, `\Flagged`, `\Deleted`, `\Draft`.
- **`STORE 1 +FLAGS (\Seen)`** emits an untagged `* 1 FETCH (UID ... FLAGS (...))` confirming the new flag set.
- **`STORE 1 +FLAGS.SILENT (\Seen)`** performs the mutation **without** echoing the untagged `FETCH` (saves bandwidth during bulk mark-as-read).
- **`FETCH 1 BODY[]`** implicitly sets `\Seen` on read-write mailboxes. **`FETCH 1 BODY.PEEK[]`** reads the bytes _without_ marking the message read.

### 5. IMAP Literal Strings `{N}<CRLF>`

Message bodies can contain arbitrary bytes, quotes, and newlines, so IMAP frames them with byte-counted **literals**:

```imap
* 1 FETCH (UID 42 FLAGS (\Seen) BODY[] {128}<CRLF>
<exactly 128 raw octets>)<CRLF>
```

A client MUST read **exactly** `N` octets after `<CRLF>`, ignoring any parentheses or tags inside those bytes.

### 6. IMAP `IDLE` Push Extension (RFC 2177)

- Client sends `A005 IDLE<CRLF>`.
- Server replies `+ idling<CRLF>` and holds the command open without sending `A005 OK`.
- When a new message lands **for that user and folder**, server pushes `* <count> EXISTS<CRLF>` (note: IMAP4rev2 removed legacy `* N RECENT`).
- Client terminates with `DONE<CRLF>` (no tag!); server replies `A005 OK IDLE terminated<CRLF>`.
- RFC 2177 recommends clients refresh `IDLE` at least every 29 minutes so NAT/firewalls don't silently drop idle TCP sockets.

---

## Part B: POP3 (RFC 1939 & RFC 2449)

### 7. POP3 State Machine

```mermaid
stateDiagram-v2
    [*] --> AUTHORIZATION : TCP / TLS Connect
    AUTHORIZATION --> TRANSACTION : USER + PASS
    AUTHORIZATION --> [*] : QUIT
    TRANSACTION --> UPDATE : QUIT (purge DELEs)
    TRANSACTION --> [*] : Drop TCP (NO purge!)
    UPDATE --> [*]
```

- **Authorization:** `USER`, `PASS`, `CAPA`, `QUIT` (note: `NOOP`, `STAT`, `LIST`, `RETR`, `DELE`, `RSET`, `UIDL` are **not** valid before login!).
- **Transaction:** Exclusive mailbox lock is held. `DELE n` only marks message `n` in-memory; `RSET` unmarks all deletions.
- **Update:** Entered **only** on explicit `QUIT`. If the TCP socket drops mid-session, marked messages MUST NOT be deleted!
- **Line limit (RFC 2449):** Commands ≤ 512 octets. Multi-line responses (`LIST`, `RETR`, `UIDL`, `CAPA`) use RFC 5321-style **dot-stuffing** terminated by `.<CRLF>`.

---

## Part C: Delivery Status Notifications - DSN (RFC 3464)

### 8. Anatomy of a Compliant Bounce Message

A compliant bounce is a `multipart/report; report-type=delivery-status` message with **three rules** that prevent infinite bounce loops:

1. **SMTP `MAIL FROM:<>`** (null reverse-path): receivers MUST NEVER send a bounce in response to a message whose envelope sender is `<>`.
2. **Header `Auto-Submitted: auto-replied`** (RFC 3834): tells vacation responders and ticket systems not to auto-reply.
3. **Machine-readable `message/delivery-status` part** (RFC 3464 §2.2):

```text
From: Mail Delivery System <postmaster@mx1.example.com>
To: <alice@example.com>
Date: Sat, 26 Dec 2026 00:00:00 +0000
Message-ID: <dsn-019412ab@mx1.example.com>
Subject: Undelivered Mail Returned to Sender
Auto-Submitted: auto-replied
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="----=_DSN_1"

------=_DSN_1
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: 7bit

Your message could not be delivered to <missing@example.org>.
Diagnostic: 550 5.1.1 User unknown

------=_DSN_1
Content-Type: message/delivery-status

Reporting-MTA: dns; mx1.example.com
Arrival-Date: Sat, 26 Dec 2026 00:00:00 +0000

Final-Recipient: rfc822; missing@example.org
Action: failed
Status: 5.1.1
Diagnostic-Code: smtp; 550 5.1.1 User unknown

------=_DSN_1--
```

See MeghaDūta's implementation in [`mail/meghaduta-delivery/src/dsn.rs`](../../mail/meghaduta-delivery/src/dsn.rs).
