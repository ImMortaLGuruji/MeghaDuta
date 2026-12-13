# meghaduta-search

**Architectural layer:** Mail Platform
**Workspace path:** `mail/meghaduta-search/`

Rebuildable derived full-text search projection worker (post-v0.1.0 Tantivy target).

---

## Responsibility

Rebuildable derived full-text search projection worker (post-v0.1.0 Tantivy target).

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

- Search index updates MUST be asynchronous and derived from stored messages.
- Index worker failures MUST NOT fail or stall message delivery.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-search
```
