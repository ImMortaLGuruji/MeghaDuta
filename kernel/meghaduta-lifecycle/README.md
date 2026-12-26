# meghaduta-lifecycle

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-lifecycle/`  
**Status:** Implemented (wired into `worker`)

Supervised 10-state lifecycle FSM (`ServiceState`), `ManagedService` trait, and dependency-wave startup/shutdown `LifecycleSupervisor` with bounded 30s `DrainTimeout`.

---

## Responsibility & Public API

**Primary exports / interface:** `ManagedService`, `LifecycleSupervisor`, `ServiceState`, `DrainTimeout`, `LifecycleError`

See `src/` for full rustdoc documentation and the companion guide: [docs/04_crates.md](../../docs/04_crates.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `async-trait`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Services transition sequentially through `ServiceState`; skipping states returns `LifecycleError::InvalidTransition`.
- Cyclic or missing service dependencies are rejected by `compute_waves()`.
- Reverse-wave shutdown enforces `DrainTimeout` (default 30s).

---

## Testing

```sh
cargo test -p meghaduta-lifecycle
```

---

## RFC & Architecture References

- **RFCs:** N/A (runtime primitive)
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
