# Chapter 17 - Deep IMAP Synchronization, Sieve & LMTP

> **Part VI: Verification, Operations & Evolution**  
> **Previous:** [Chapter 16 - Outbound Trust, DKIM Signing, PSL & ARC](ch16_outbound_trust_dkim_signing_and_arc.md) | **Next:** [Hands-On Labs](../../labs/lab_01_raw_smtp_and_framing.md)

Users judge an email server less by its cryptography than by whether Thunderbird, Apple Mail, K-9 Mail, and mutt can create folders, move mail, preview attachments, search complex queries, run vacation responders, and stay in sync without losing flags. **`v0.4.0`** completes MeghaDūta's protocol layer across **IMAP4rev2**, **POP3 hardening**, **sandboxed Sieve filtering**, and **LMTP**.

---

## 17.1 Full IMAP4rev2 Commands & Folder Lifecycle

`protocols/meghaduta-imap` now advertises:

```text
IMAP4rev1 IMAP4rev2 IDLE NAMESPACE SPECIAL-USE MOVE UIDPLUS CONDSTORE QRESYNC
```

(plus `LOGINDISABLED` whenever plaintext transport is active and `require_tls_for_auth = true`).

### Folder & Message Mutations (`MailboxRepository`)

To keep Layer 3 independent of storage details, `MailboxRepository` (`mail/meghaduta-domain/src/ports.rs`) exposes backwards-compatible methods implemented by both Maildir++ and SQLite WAL adapters:

- **`CREATE` / `DELETE` / `RENAME`:** Creates, removes, or renames non-`INBOX` folders atomically (rejecting path traversal via `FolderId::parse` and forbidding deletion/renaming of `INBOX`).
- **`LIST` wildcards & `SPECIAL-USE` (RFC 6154):** Supports `*` (matches across `/`) and `%` (stops at `/`), tagging `Sent` (`\Sent`), `Drafts` (`\Drafts`), `Trash` (`\Trash`), `Junk`/`Spam` (`\Junk`), and `Archive` (`\Archive`).
- **`SUBSCRIBE` / `UNSUBSCRIBE` & `NAMESPACE` (RFC 2342):** Advertises `* NAMESPACE (("" "/")) NIL NIL`.
- **`STATUS <mailbox> (MESSAGES UIDNEXT UIDVALIDITY UNSEEN RECENT HIGHESTMODSEQ)`:** Queries folder counters without changing the selected mailbox (`RECENT 0` emitted for `IMAP4rev1` clients).
- **`APPEND <mailbox> [(<flags>)] ["<date-time>"] {<size>}`:** Streams exact literal bytes (capped at `MAX_APPEND_BYTES = 35 MiB`), stores via `MailRepository`, and replies `[APPENDUID <uv> <uid>]`.
- **`COPY` / `MOVE` (RFC 6851) / `UID EXPUNGE` (RFC 4315):** Supports comma-separated `SequenceSet` (`1,3:5,9:*`), copies or moves messages across folders returning `[COPYUID <uv> ...] Copied`, emits exact decremented `* <seq> EXPUNGE` numbers, and emits `* VANISHED <uids>` when the client has enabled `QRESYNC`.
- **`SELECT`/`EXAMINE` extension args & tagged `BAD`:** Strips trailing `(CONDSTORE)` / `(QRESYNC ...)` parameters when parsing mailbox names, adds RFC 9051 `resp-text` after bracketed status codes, and responds with `{tag} BAD ...` on malformed commands.

---

## 17.2 Recursive `BODYSTRUCTURE`, `ENVELOPE` & Section Fetches

In `v0.2.0`, `BODYSTRUCTURE` returned a flat `("TEXT" "PLAIN" ...)` placeholder. In `v0.4.0`, `protocols/meghaduta-imap/src/fetch_fmt.rs` walks the real `MimeTree` parsed by `meghaduta-mime`:

```mermaid
flowchart TB
    Raw["Raw RFC 5322 Mail"]
    Parser["MimeParser (meghaduta-mime)"]
    Tree["MimeTree (bounded depth<=10, parts<=1000)"]
    BS["format_bodystructure()\n(('TEXT' 'PLAIN' ...)('APPLICATION' 'PDF' ...) 'MIXED')"]
    Sec["extract_mime_section()\nBODY[1], BODY[1.2], BODY[HEADER.FIELDS (...)]"]
    Env["format_envelope()\n& format_internaldate()"]

    Raw --> Parser --> Tree
    Tree --> BS
    Tree --> Sec
    Raw --> Env
```

- Clients can now render attachment icons and download only `BODY.PEEK[2]` without fetching an entire 25 MiB message.
- `ENVELOPE` emits structured sender/recipient tuples and `Message-ID`; `INTERNALDATE` formats UTC timestamps per RFC 9051.

---

## 17.3 Boolean `SEARCH` AST & `CONDSTORE`/`QRESYNC`

`protocols/meghaduta-imap/src/search_ast.rs` replaces single-keyword matching with a bounded recursive-descent parser (`MAX_SEARCH_DEPTH = 16`):

- **Boolean combinators:** implicit `AND`, prefix `OR <lhs> <rhs>`, `NOT <expr>`, nested `(...)`.
- **Predicates:** all standard flags (`SEEN`/`UNSEEN`, `FLAGGED`/`UNFLAGGED`, `ANSWERED`/`UNANSWERED`, `DRAFT`/`UNDRAFT`, `DELETED`/`UNDELETED`), `FROM`/`TO`/`SUBJECT`/`BODY`/`TEXT`, `HEADER <name> <val>`, `SINCE`/`BEFORE`/`ON`, `LARGER`/`SMALLER`, `UID <set>`, and `MODSEQ <n>`.
- **Hybrid Tantivy acceleration:** Simple text queries hit `TantivySearchIndex` directly and intersect against live mailbox references; complex boolean trees evaluate deterministically over the AST.

`CONDSTORE` / `QRESYNC` (RFC 7162) tracks monotonically increasing `MODSEQ` numbers across `STORE`, `APPEND`, `COPY`, `MOVE`, and `EXPUNGE`, surfacing `HIGHESTMODSEQ` on `SELECT`/`STATUS` and emitting `* VANISHED <uids>` on expunge after `ENABLE QRESYNC` (RFC 5161) so mobile clients reconnect cleanly without surprising non-`QRESYNC` clients.

---

## 17.4 POP3 Hardening (`STLS` & `TOP`)

`protocols/meghaduta-pop3` adds two key RFC capabilities:

1. **`STLS` (RFC 2595):** `Pop3Server::serve_starttls()` exposes explicit TLS upgrade on Port 110 (while Port 995 remains implicit TLS per RFC 8314), resetting `pending_user` after the TLS handshake completes.
2. **`TOP <msg> <n>` (RFC 1939 section 7):** Returns full headers plus the first `n` body lines, dot-stuffed, allowing clients to preview messages without downloading large attachments.
3. **Plaintext auth refusal:** Both `USER` and `PASS` reject cleartext sessions with `-ERR [PRIVACYREQUIRED]` when `require_tls_for_auth = true`.

---

## 17.5 Sandboxed Sieve (RFC 5228) & Vacation Loop Guards (RFC 5230)

`mail/meghaduta-domain/src/sieve.rs` implements a memory-safe, loop-free Sieve engine wired into `worker`'s `RouteRecipientsTask` (reads `<maildir_root>/users/<user>/default.sieve` if present):

| Guardrail | Ceiling |
| :--- | :---: |
| `MAX_SIEVE_SCRIPT_BYTES` | `16,384` bytes |
| `MAX_SIEVE_DEPTH` | `8` levels |
| `MAX_SIEVE_RULES` | `64` rules |
| `MAX_SIEVE_REDIRECTS` | `3` redirects per message |

**Mandatory RFC 5230 / RFC 3834 loop suppression:** `vacation` auto-replies are **always suppressed** if the incoming message has a null reverse-path (`<>`), `Auto-Submitted` != `no`, `Precedence: bulk|list|junk`, or a `List-Id` header. Repeated replies to the same sender are deduplicated via `VacationTracker` for `:days N`.

---

## 17.6 Optional LMTP (RFC 2033) for Clean MTA/MDA Separation

SMTP `DATA` returns a **single** final reply for all accepted recipients: if Alice's delivery succeeds while Bob's mailbox is over quota, SMTP cannot express partial failure cleanly. **LMTP** (`protocols/meghaduta-smtp/src/lmtp.rs`) solves this:

```mermaid
sequenceDiagram
    participant MTA as Edge MTA
    participant MDA as LmtpSession (MDA)

    MTA->>MDA: LHLO mta.local
    MDA-->>MTA: 250-mda.local LMTP / 250 8BITMIME
    MTA->>MDA: MAIL FROM:<sender@example.org>
    MDA-->>MTA: 250 2.1.0 OK
    MTA->>MDA: RCPT TO:<alice@local.test>
    MDA-->>MTA: 250 2.1.5 Recipient OK
    MTA->>MDA: RCPT TO:<full@local.test>
    MDA-->>MTA: 250 2.1.5 Recipient OK
    MTA->>MDA: DATA ... <CRLF>.<CRLF>
    MDA-->>MTA: 250 2.1.5 Delivered to alice
    MDA-->>MTA: 452 4.2.2 Mailbox over quota
```

Per RFC 2033 section 4.1, `LmtpSession` rejects `HELO`/`EHLO` (`500 5.5.2 LMTP requires LHLO`) and emits **exact per-recipient status lines** after `DATA`.

---

## Where We Go Next

Exercise IMAP folder mutations, boolean `SEARCH`, `BODYSTRUCTURE`, Sieve rules, and Dovecot `imaptest` in **[Lab 8 - `imaptest`, Boolean Search & Sieve](../../labs/lab_08_imaptest_and_sieve.md)**, and review the design trade-offs in **[ADR-019](../../adr/ADR-019_imap4rev2_condstore_sieve_and_lmtp.md)**.
