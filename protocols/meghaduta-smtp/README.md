# meghaduta-smtp

**Architectural layer:** Protocol Ingress (Layer 2)  
**Workspace path:** `protocols/meghaduta-smtp/`  
**Status:** Implemented (v0.1.0)

RFC 5321/6409 SMTP server state machine, anti-smuggling `SmtpCodec`, `STARTTLS` + implicit TLS, SASL `PLAIN`/`LOGIN`, anti-open-relay enforcement, and Two-Phase Ingress.

---

## Responsibility & Public API

**Primary exports / interface:** `SmtpServer`, `SmtpSession`, `SmtpConfig`, `SmtpListenerMode`, `SmtpCodec`, `CodecMode`, `SmtpFrame`, `SmtpCommand`, `IngressNotifier`, `SmtpError`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/01_rfc5322_and_smtp_reference.md](../../docs/deep_dives/01_rfc5322_and_smtp_reference.md).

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
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
