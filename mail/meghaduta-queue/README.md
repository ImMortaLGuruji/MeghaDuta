# meghaduta-queue

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-queue/`

Durable work scheduling, ProcessingJob lifecycle, and QueueStorage port trait.

---

## Responsibility

Durable work scheduling, ProcessingJob lifecycle, and QueueStorage port trait.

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

- Spool job entries MUST be flushed to disk before completion acknowledgment.
- Queue entries MUST be crash-recoverable with stale-lease reclamation.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-queue
```
