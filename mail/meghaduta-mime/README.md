# meghaduta-mime

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-mime/`

Streaming, zero-copy RFC 2045-2049 MIME parser with strict anti-DoS bounds.

---

## Responsibility

Streaming, zero-copy RFC 2045-2049 MIME parser with strict anti-DoS bounds.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `protocols/*, infrastructure/*, apps/*`.

---

## Public API

See `src/lib.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- MIME recursion depth MUST NOT exceed 10 levels.
- Total MIME parts per message MUST NOT exceed 1,000 parts.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-mime
```
