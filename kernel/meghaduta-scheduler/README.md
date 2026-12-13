# meghaduta-scheduler

**Architectural layer:** Platform Kernel
**Workspace path:** `kernel/meghaduta-scheduler/`

Pipeline execution engine (sequential topological executor in v0.1.0; DAG-ready).

---

## Responsibility

Pipeline execution engine (sequential topological executor in v0.1.0; DAG-ready).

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

- The executor MUST execute processors in declared dependency order.
- Processors MUST NOT invoke one another directly.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-scheduler
```
