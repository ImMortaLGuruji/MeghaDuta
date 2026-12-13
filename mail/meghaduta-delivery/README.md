# meghaduta-delivery

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-delivery/`

Outbound MTA relay engine, MX delivery planning, retry backoff, and RFC 3464 DSN generation.

---

## Responsibility

Outbound MTA relay engine, MX delivery planning, retry backoff, and RFC 3464 DSN generation.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `meghaduta-queue, protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Outbound MX/A/AAAA resolution MUST reject loopback, link-local, multicast, and RFC 1918 private IPs.
- Permanent 5xx failures MUST trigger RFC 3464 DSNs; transient 4xx failures MUST reschedule with backoff.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-delivery
```
