# Chapter 6 - IMAP4rev2, IDLE & POP3

> **Part II: Protocols on the Wire**  
> **Previous:** [Chapter 5 - Outbound Delivery, DNS & DSNs](ch05_outbound_delivery_dns_and_dsn.md) | **Next:** [Chapter 7 - Transport Security, TLS & Secrets](../part3_security/ch07_transport_crypto_and_secrets.md)

SMTP pushes mail between servers; **IMAP4rev2 (RFC 9051)** and **POP3 (RFC 1939)** let humans pull and manage their mailboxes. Understanding both protocols illuminates a classic distributed-systems design choice: **server-authoritative multi-device synchronization** vs **stateless snapshot download-and-delete**.

---

## 6.1 IMAP4rev2 State Machine (RFC 9051)

Every IMAP command is prefixed by a client-chosen **tag** (e.g., `A001`), enabling pipelining and unambiguous matching against server responses:

- **`* ...`** - **Untagged** data/status line (`* 3 EXISTS`, `* SEARCH 1 2`, `* 1 FETCH (...)`).
- **`+ ...`** - **Continuation** request (`+ idling`).
- **`<tag> OK|NO|BAD ...`** - **Tagged** completion status (`OK` = succeeded, `NO` = operational failure, `BAD` = syntax error).

```mermaid
stateDiagram-v2
    [*] --> NotAuthenticated : "* OK [CAPABILITY IMAP4rev2 IDLE ...]"
    NotAuthenticated --> Authenticated : LOGIN (TLS required when policy on)
    Authenticated --> Selected : SELECT / EXAMINE mailbox
    Selected --> Selected : FETCH / STORE / SEARCH / EXPUNGE / IDLE
    Selected --> Authenticated : CLOSE (expunges if READ-WRITE)
    NotAuthenticated --> Logout : LOGOUT
    Authenticated --> Logout : LOGOUT
    Selected --> Logout : LOGOUT
    Logout --> [*] : "* BYE" + tagged OK
```

### Plaintext `LOGINDISABLED` (RFC 8314)

When `is_tls == false` and `require_tls_for_auth == true`, `imapd` advertises `IMAP4rev2 IDLE LOGINDISABLED` and rejects any `LOGIN` attempt with `NO [PRIVACYREQUIRED] TLS required`.

---

## 6.2 Sequence Numbers, `UID`, and `UIDVALIDITY`

This is the #1 bug source in custom IMAP servers. Keep all three identifiers strictly separate:

| Identifier                          | Scope                           |   Mutable?    | Meaning                                                                                                    |
| :---------------------------------- | :------------------------------ | :-----------: | :--------------------------------------------------------------------------------------------------------- |
| **Message Sequence Number (`seq`)** | Current session, 1..=`N`        |   **Yes!**    | Compact array index. Shifts down immediately when an earlier message is `EXPUNGE`d!                        |
| **Unique Identifier (`UID`)**       | Folder lifetime, `1..=u32::MAX` |   **Never**   | Strictly monotonic (`next_uid`). **Never reused** even after deletion.                                     |
| **`UIDVALIDITY`**                   | Folder lifetime, `1..=u32::MAX` | Only on reset | Epoch token. If UIDs are ever reset/rebuilt, `UIDVALIDITY` **must increment**, invalidating client caches. |

### Exact `EXPUNGE` Decremented Numbering (RFC 9051 §7.5.1)

Suppose a folder has 3 messages (`seq 1`, `seq 2`, `seq 3`), and messages 1 and 3 are marked `\Deleted`. When `EXPUNGE` runs, you **cannot** send `* 1 EXPUNGE` and `* 3 EXPUNGE` - because after message 1 disappears, old message 3 is now **`seq 2`**!

MeghaDūta snapshots `before`, executes `expunge`, and emits:

```text
seq = idx + 1 - removed
- idx=0 (msg 1 deleted): emits "* 1 EXPUNGE", removed -> 1
- idx=1 (msg 2 kept):    unchanged
- idx=2 (msg 3 deleted): emits "* 2 EXPUNGE", removed -> 2
```

Notice how `meghaduta-imap::ImapSession::handle_expunge` implements that exact formula.

---

## 6.3 `FETCH`, `STORE`, `SEARCH` & RFC 2177 `IDLE`

### `FETCH` & `.PEEK` Semantics

| Item                        |  Sets `\Seen`?  | Response Payload                                                                                  |
| :-------------------------- | :-------------: | :------------------------------------------------------------------------------------------------ |
| `UID` / `FLAGS`             |       No        | `(UID 42 FLAGS (\Seen \Flagged))`                                                                 |
| `RFC822.SIZE`               |       No        | Raw octet length                                                                                  |
| `BODY[]` / `RFC822`         | **Yes** (if RW) | Entire RFC 5322 message literal `{len}\r\n<bytes>`                                                |
| `BODY.PEEK[]`               |     **No**      | Entire message without mutating flags                                                             |
| `BODY.PEEK[HEADER]`         |     **No**      | Header block only (through `\r\n\r\n`)                                                            |
| `BODY.PEEK[]<offset.count>` |     **No**      | Byte-range partial (`BODY[]<offset> {actual_len}\r\n<slice>`) for resumable downloads             |
| `BODYSTRUCTURE`             |       No        | Baseline RFC 9051 descriptor `("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" <size> <lines>)` |

### `STORE` & `.SILENT`

- `FLAGS (\Seen)` - replace all flags.
- `+FLAGS (\Flagged)` - add flags without removing existing ones.
- `-FLAGS (\Deleted)` - remove flags.
- Appending **`.SILENT`** (e.g., `STORE 1 +FLAGS.SILENT (\Seen)`) updates storage while suppressing untagged `* FETCH` echoes.

### `SEARCH` Predicates (`v0.2.0`)

MeghaDūta rejects unknown criteria with `NO Unsupported SEARCH criteria` (never silently returning `ALL`!). Supported predicates:

- **Flags:** `ALL`, `UNSEEN`, `SEEN`, `FLAGGED`, `DELETED`, `ANSWERED`, `DRAFT`
- **Content/Headers (Tantivy-backed when enabled, direct scan fallback otherwise):** `FROM <text>`, `TO <text>`, `SUBJECT <text>`, `BODY <text>`, `TEXT <text>`. Tantivy hits are intersected with live `mailbox_repo.list_references` so expunged/stale entries never leak.
- **Dates & Sizes (RFC 9051 §9 `date-text`, `DD-Mon-YYYY`):** `SINCE <date>`, `BEFORE <date>`, `ON <date>`, `LARGER <bytes>`, `SMALLER <bytes>`.

### RFC 2177 `IDLE` Push & Cross-Process Wakeup

```mermaid
sequenceDiagram
    participant C as IMAP Client
    participant I as imapd (ImapSession)
    participant B as EventBus (in-process)
    participant W as worker (separate OS proc)
    participant DB as SQLite WAL / Maildir

    C->>I: A05 IDLE
    I-->>C: + idling
    alt Same Process Delivery
        B-->>I: MailStored { user, folder }
        I->>DB: list_references(user, folder)
        I-->>C: * 2 EXISTS
    else Cross-Process Delivery (worker -> imapd)
        W->>DB: append_reference (new max_uid)
        I->>DB: poll watermark (2s interval)
        Note over I: (count, max_uid) changed!
        I-->>C: * 2 EXISTS
    end
    C->>I: DONE
    I-->>C: A05 OK IDLE terminated
```

- Filters `EventBus` events strictly by **both `user` and `folder`** so Alice never gets woken by Bob's mail.
- Handles `EventError::Lagged` by resyncing mailbox count cleanly.
- Handles `EventError::Closed` by exiting `IDLE` gracefully instead of busy-looping at 100% CPU.

---

## 6.4 POP3 State Machine (RFC 1939 & RFC 2449)

POP3 models a single mailbox (`INBOX`) as a locked snapshot across three states:

```mermaid
stateDiagram-v2
    [*] --> Authorization : "+OK ready"
    Authorization --> Authorization : CAPA / USER
    Authorization --> Transaction : PASS (auth OK + exclusive lock acquired)
    Transaction --> Transaction : STAT / LIST / RETR / DELE / RSET / UIDL / NOOP
    Transaction --> Update : QUIT (commit DELE -> expunge)
    Update --> [*] : Release lock + "+OK signing off"
```

### Key POP3 Invariants

1. **Deferred Deletion:** `DELE 2` only records `2` in `self.deleted` (and hides it from `STAT`/`LIST`). If the TCP connection drops _before_ `QUIT`, **zero messages are lost**. Only `QUIT` enters `Update` and calls `mailbox_repo.expunge`.
2. **Dot-Stuffed `RETR`:** Multi-line responses end with `.\r\n`. Any body line beginning with `.` is buffered and prefixed with an extra `.` (`write_dot_stuffed_body`).
3. **Auth-Required `NOOP`:** Returns `-ERR Not authenticated` in `Authorization` state.
4. **Exclusive Mailbox Locking (RFC 1939 §4):** No two POP3 sessions may lock the same user's mailbox simultaneously (second session gets `-ERR [IN-USE]`):
   - **`backend = "maildir"`:** In-process `Pop3LockManager` (`Arc<Mutex<HashSet<String>>>` + RAII `Pop3LockGuard`).
   - **`backend = "sqlite"` (`v0.2.0`):** `SqliteMailboxLockRepository` acquires a lease row in `pop3_locks` inside `BEGIN IMMEDIATE` (with automatic stale-lease recovery if a `pop3d` process crashed, and release on `QUIT`, EOF, or snapshot failure!).

---

## Where We Go Next

We have now walked through every single wire protocol in email: SMTP, MIME, DNS/MX, DSNs, IMAP4rev2, `IDLE`, and POP3. Yet look back across Chapters 3-6 and notice a stark gap: **none of those protocols encrypt bytes or prove identity by themselves.**

In **Part III: Trust, Cryptography & Security**, we close that gap completely:

- **[Chapter 7 - Transport Security, TLS & Secrets](../part3_security/ch07_transport_crypto_and_secrets.md)** protects the TCP wire, user passwords, and server memory.
- **[Chapter 8 - SPF, DKIM, DMARC & ARC](../part3_security/ch08_spf_dkim_dmarc_and_arc.md)** cryptographically authenticates sending domains to defeat `From:` spoofing.
