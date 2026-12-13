# worker

**Architectural layer:** Application
**Workspace path:** `apps/worker/`

Headless background queue processing and outbound delivery worker composition root.

---

## Responsibility

Headless background queue processing and outbound delivery worker composition root.

---

## Non-Responsibilities

This crate explicitly does NOT own responsibilities belonging to other architectural layers (see `docs/04_crates.md`).

**This crate MUST NOT depend on:** `library crates must not depend on apps/*`.

---

## Public API

See `src/main.rs` and `docs/04_crates.md` for the complete public API contract.

---

## Invariants

The following invariants MUST hold at all times:

- In-flight delivery attempts MUST be completed or returned to queue on shutdown.
- Queue jobs MUST NOT be processed concurrently across threads.

---

## Testing

Run this crate's tests:

```sh
cargo test -p worker
```
