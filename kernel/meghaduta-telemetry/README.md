# meghaduta-telemetry

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-telemetry/`

Structured tracing subscriber initialization and correlation span propagation.

---

## Responsibility

Structured tracing subscriber initialization and correlation span propagation.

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

- All log records MUST be emitted as structured key-value pairs.
- Sensitive credentials MUST NOT be logged.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-telemetry
```
