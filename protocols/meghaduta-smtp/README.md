# meghaduta-smtp

**Architectural layer:** Protocol Ingress (Layer 2)  
**Workspace path:** `protocols/meghaduta-smtp/`  
**Status:** Implemented (v0.1.0)

RFC 5321/6409 SMTP server state machine, anti-smuggling `SmtpCodec`, `STARTTLS` + implicit TLS, SASL `PLAIN`/`LOGIN`, anti-open-relay enforcement, and Two-Phase Ingress.

---

## Responsibility & Public API

**Primary exports / interface:** `SmtpServer`, `SmtpSession`, `SmtpConfig`, `SmtpListenerMode`, `SmtpCodec`, `CodecMode`, `SmtpFrame`, `SmtpCommand`, `IngressNotifier`, `SmtpError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 03 - Message Format & SMTP](../../docs/handbook/part2_protocols/ch03_message_format_and_smtp.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `tokio-util`, `tokio-rustls`, `bytes`, `tracing`, `secrecy`, `uuid`, `meghaduta-domain`, `meghaduta-networking`, `meghaduta-security`
- **MUST NOT depend on:** `meghaduta-imap`, `meghaduta-pop3`, `infrastructure/*`, `apps/*`

---

## Invariants

- 1,000-octet line cap, dot-unstuffing, rejects `NUL`, bare `<CR>`/`<LF>`, `BDAT`, and duplicate `From:`.
- Unauthenticated Port 25 rejects external `RCPT TO` outside `local_domains` with `550 5.7.1`.
- Returns `451 4.3.0` (never `250 OK`) if Phase 2 queue enqueue fails.
- Submission validates both `MAIL FROM` and RFC 5322 `From:` ownership.

---

## Testing

```sh
cargo test -p meghaduta-smtp
```

---

## RFC & Architecture References

- **RFCs:** RFC 5321, RFC 6409, RFC 3207, RFC 4954, RFC 4616, RFC 1870, RFC 8314
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
