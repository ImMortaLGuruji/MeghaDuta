# meghaduta-smtp

**Architectural layer:** Protocol Ingress
**Workspace path:** `protocols/meghaduta-smtp/`

RFC 5321/6409 SMTP server state machine, STARTTLS, SASL AUTH, and Two-Phase Ingress.

---

## Responsibility

RFC 5321/6409 SMTP server state machine, STARTTLS, SASL AUTH, and Two-Phase Ingress.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `meghaduta-imap, meghaduta-pop3, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Lines MUST NOT exceed 1,000 octets; bare LF MUST be rejected with 500.
- DMARC reject policy MUST return 550 5.7.1 in-band.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-smtp
```
