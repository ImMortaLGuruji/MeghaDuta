# meghaduta-plugins

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-plugins/`  
**Status:** Implemented (unused in v0.1.x; dynamic loading post-v0.1.x)

Compile-time SPI `PluginRegistry` for statically compiled extensions with panic isolation via `std::panic::catch_unwind`.

---

## Responsibility & Public API

**Primary exports / interface:** `Plugin`, `PluginMetadata`, `PluginRegistry`, `PluginError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `serde`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Duplicate plugin names are rejected.
- Panics during `init()` are caught and returned as `PluginError::Panicked`.

---

## Testing

```sh
cargo test -p meghaduta-plugins
```

---

## RFC & Architecture References

- **RFCs:** N/A
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
