# meghaduta-networking

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-networking/`

TCP listener abstraction, per-IP/global connection limits, and rustls TLS negotiation.

---

## Responsibility

TCP listener abstraction, per-IP/global connection limits, and rustls TLS negotiation.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `mail/*, protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- The networking layer MUST enforce TLS 1.2 as the minimum acceptable transport version.
- Sockets MUST close cleanly upon Lifecycle::stop().

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-networking
```
