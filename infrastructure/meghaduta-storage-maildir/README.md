# meghaduta-storage-maildir

**Architectural layer:** Infrastructure Adapter
**Workspace path:** `infrastructure/meghaduta-storage-maildir/`

POSIX atomic Maildir++ storage adapter, sidecar metadata, and filesystem queue/delivery repos.

---

## Responsibility

POSIX atomic Maildir++ storage adapter, sidecar metadata, and filesystem queue/delivery repos.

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

- Deliveries MUST write to tmp/, fsync, and atomically rename to new/.
- Entity IDs MUST be validated against path traversal before constructing paths.

---

## Testing

Run this crate's tests:

```sh
cargo test -p meghaduta-storage-maildir
```
