# meghaduta-imap

**Architectural layer:** Protocol Ingress (Layer 2)  
**Workspace path:** `protocols/meghaduta-imap/`  
**Status:** Implemented (core subset + v0.2.0 Tantivy `SEARCH`, date/size `SEARCH` predicates, `FETCH` partials, `BODYSTRUCTURE`, cross-process `IDLE` polling; `CREATE`/`APPEND`/`COPY`/`MOVE` planned)

RFC 9051 IMAP4rev2 server state machine with RFC 2177 `IDLE` push and watermark polling, `LOGINDISABLED` over plaintext, exact `EXPUNGE` numbering, `.SILENT`, `BODY.PEEK[HEADER]`, byte-range partials, `BODYSTRUCTURE`, and optional Tantivy `SEARCH`.

---

## Responsibility & Public API

**Primary exports / interface:** `ImapServer`, `ImapSession`, `ImapConfig`, `ImapCodec`, `ImapCommand`, `TaggedCommand`, `SequenceRange`, `StoreAction`, `ImapError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 06 - IMAP4rev2, IDLE & POP3](../../docs/handbook/part2_protocols/ch06_imap_idle_and_pop3.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `tokio-util`, `bytes`, `tracing`, `secrecy`, `time`, `meghaduta-domain`, `meghaduta-events`, `meghaduta-mailbox`, `meghaduta-networking`, `meghaduta-search`, `meghaduta-security`
- **MUST NOT depend on:** `meghaduta-smtp`, `meghaduta-pop3`, `infrastructure/*`, `apps/*`

---

## Invariants

- Rejects `LOGIN` without TLS when `require_tls_for_auth` is true.
- Filters `IDLE` `MailStored` events by both `user` and `folder`, polls `(count, max_uid)` for cross-process deliveries, and exits cleanly on closed bus.
- Intersects Tantivy `SEARCH` hits against live `mailbox_repo.list_references` so stale/expunged index entries never leak.
- Rejects unsupported `SEARCH` criteria instead of matching all messages.

---

## Testing

```sh
cargo test -p meghaduta-imap
```

---

## RFC & Architecture References

- **RFCs:** RFC 9051, RFC 2177, RFC 8314
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
