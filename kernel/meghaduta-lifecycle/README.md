# meghaduta-lifecycle

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-lifecycle/`

Supervised 10-state lifecycle FSM and dependency-wave startup/shutdown supervisor.

---

## Responsibility

Supervised 10-state lifecycle FSM and dependency-wave startup/shutdown supervisor.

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

- Managed services MUST transition through lifecycle states sequentially.
- Reverse-wave shutdown MUST enforce a bounded 30-second drain timeout.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-lifecycle
```
