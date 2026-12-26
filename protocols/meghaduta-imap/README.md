# meghaduta-imap

**Architectural layer:** Protocol Ingress (Layer 2)  
**Workspace path:** `protocols/meghaduta-imap/`  
**Status:** Implemented (core subset; `CREATE`/`APPEND`/`COPY`/`MOVE` planned)

RFC 9051 IMAP4rev2 server state machine with RFC 2177 `IDLE` push, `LOGINDISABLED` over plaintext, exact `EXPUNGE` numbering, `.SILENT`, and `BODY.PEEK[]`.

---

## Responsibility & Public API

**Primary exports / interface:** `ImapServer`, `ImapSession`, `ImapConfig`, `ImapCodec`, `ImapCommand`, `TaggedCommand`, `SequenceRange`, `StoreAction`, `ImapError`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/04_imap_pop3_and_dsn_deep_dive.md](../../docs/deep_dives/04_imap_pop3_and_dsn_deep_dive.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `tokio-util`, `bytes`, `tracing`, `secrecy`, `meghaduta-domain`, `meghaduta-events`, `meghaduta-mailbox`, `meghaduta-networking`, `meghaduta-security`
- **MUST NOT depend on:** `meghaduta-smtp`, `meghaduta-pop3`, `infrastructure/*`, `apps/*`

---

## Invariants

- Rejects `LOGIN` without TLS when `require_tls_for_auth` is true.
- Filters `IDLE` `MailStored` events by both `user` and `folder`; exits cleanly on closed bus.
- Rejects unsupported `SEARCH` criteria instead of matching all messages.

---

## Testing

```sh
cargo test -p meghaduta-imap
```

---

## RFC & Architecture References

- **RFCs:** RFC 9051, RFC 2177, RFC 8314
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
