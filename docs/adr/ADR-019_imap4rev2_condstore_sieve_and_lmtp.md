# ADR-019: IMAP4rev2 Completeness, In-Session `CONDSTORE`/`QRESYNC`, Sandboxed Sieve & LMTP

- **Status:** Accepted (`v0.4.0`)
- **Date:** 2026-12-30
- **Deciders:** MeghaDūta Core Architecture

## Context

`v0.3.0` completed outbound trust (`STARTTLS`, dual RSA/Ed25519 DKIM signing, real PSL, `Authentication-Results`, ARC, DMARC reporting, `SMTPUTF8`). To interoperate reliably with real desktop/mobile mail clients (`v0.4.0`), four protocol gaps needed closing without breaking our SQLite `v2` schema or 27-crate workspace layout:

1. IMAP lacked folder mutations (`CREATE`/`DELETE`/`RENAME`/`STATUS`/`SUBSCRIBE`), `APPEND`, `COPY`, `MOVE`, `UID EXPUNGE`, `NAMESPACE`, `SPECIAL-USE`, real recursive `BODYSTRUCTURE`/`ENVELOPE`, boolean `SEARCH` AST, and `CONDSTORE`/`QRESYNC` (`MODSEQ`/`VANISHED`).
2. POP3 lacked explicit `STLS` (RFC 2595), `TOP` (RFC 1939), and plaintext rejection on `USER` (not just `PASS`).
3. No server-side filtering (`Sieve`, RFC 5228) or loop-safe vacation auto-responder (RFC 5230) existed.
4. No optional LMTP (RFC 2033) server existed for clean per-recipient MTA-to-MDA delivery.

## Decision

1. **Backwards-compatible `MailboxRepository` extensions (`mail/meghaduta-domain/src/ports.rs`):** Add default methods (`list_folders`, `delete_folder`, `rename_folder`, `expunge_uids`, `copy_reference`, `move_reference`) with full Maildir++ and SQLite WAL implementations. Keep SQLite schema at `v2` to preserve seamless upgrades.
2. **Modular IMAP4rev2 helpers (`protocols/meghaduta-imap/src/`):** Split recursive `MimeTree`-backed `BODYSTRUCTURE`/`ENVELOPE`/`INTERNALDATE`/section fetches into `fetch_fmt.rs` (reusing `meghaduta-mime`) and the bounded recursive-descent boolean `SEARCH` AST (`MAX_SEARCH_DEPTH = 16`) into `search_ast.rs`. Track `HIGHESTMODSEQ`, per-UID `MODSEQ`, and `VANISHED` inside `ImapSession` for `CONDSTORE`/`QRESYNC`.
3. **POP3 Hardening (`protocols/meghaduta-pop3`):** Add `STLS` (`run_until_stls` / `run_after_stls` / `Pop3Server::serve_starttls`), `TOP`, and `-ERR [PRIVACYREQUIRED]` on plaintext `USER` as well as `PASS`.
4. **Sandboxed Sieve in `meghaduta-domain` (`src/sieve.rs`):** Avoid creating an extra workspace crate while enforcing hard ceilings (`16 KiB`, depth `8`, `64` rules, `3` redirects) and mandatory RFC 5230/3834 loop suppression. Wire `<maildir_root>/users/<user>/default.sieve` into `worker`'s `RouteRecipientsTask`.
5. **LMTP in `meghaduta-smtp` (`src/lmtp.rs`):** Reuse `SmtpCodec` for strict anti-smuggling framing while enforcing `LHLO` and emitting one final status reply per accepted `RCPT TO`.

## Consequences

- **Positive:** Real IMAP4rev2 clients can list, create, rename, delete, append, copy, move, preview multipart attachments via `BODYSTRUCTURE`/`BODY[1.2]`, and execute complex boolean searches. Users gain safe server-side filtering without risking runaway loops.
- **Zero new external dependencies:** All `v0.4.0` features reuse existing workspace crates (`meghaduta-mime`, `time`, `tokio`, `tokio-rustls`).
- **Follow-up:** Cross-process persisted `MODSEQ` columns belong with the PostgreSQL/schema migration work in `v0.6.0`; running live Dovecot `imaptest`, Thunderbird, Apple Mail, K-9 Mail, and mutt suites remains a manual interoperability gate documented in Lab 8.
