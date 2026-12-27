# meghaduta-storage

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-storage/`  
**Status:** Implemented (optional facade; unused by `apps/*` in v0.1.x)

Coordinates `MailRepository`, `MailboxRepository`, and `MetadataRepository` while keeping immutable payloads separate from mutable mailbox state.

---

## Responsibility & Public API

**Primary exports / interface:** `StorageCoordinator`, `StorageError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 12 - System Architecture](../../docs/handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `meghaduta-domain`
- **MUST NOT depend on:** `meghaduta-delivery`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Never mutates immutable `Mail` payloads when updating metadata or flags.

---

## Testing

```sh
cargo test -p meghaduta-storage
```

---

## RFC & Architecture References

- **RFCs:** N/A
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
