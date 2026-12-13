# meghaduta-dns-hickory

**Architectural layer:** Infrastructure Adapter
**Workspace path:** `infrastructure/meghaduta-dns-hickory/`

Asynchronous DNS resolver adapter implementing DnsResolver via hickory-resolver.

---

## Responsibility

Asynchronous DNS resolver adapter implementing DnsResolver via hickory-resolver.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `other infrastructure/*, protocols/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- Recursive SPF queries MUST abort if exceeding 10 DNS lookups or 2 void lookups.
- DNS query timeouts MUST be bounded.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-dns-hickory
```
