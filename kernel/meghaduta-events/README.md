# meghaduta-events

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-events/`

In-process asynchronous Domain Event bus preserving causal tracing IDs.

---

## Responsibility

In-process asynchronous Domain Event bus preserving causal tracing IDs.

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

- Domain events MUST be immutable facts carrying event_id, correlation_id, causation_id, and timestamp.
- Subscriber failures MUST NOT corrupt or abort publisher execution.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-events
```
