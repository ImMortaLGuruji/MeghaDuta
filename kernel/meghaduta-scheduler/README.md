# meghaduta-scheduler

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-scheduler/`  
**Status:** Implemented (wired into `worker`)

Topological wave compiler and execution engine (`SequentialExecutor` for v0.1.x; `DagScheduler` interface ready for parallel wave dispatch in v0.3.0).

---

## Responsibility & Public API

**Primary exports / interface:** `SchedulableTask<Ctx, Out>`, `SequentialExecutor<Ctx, Out>`, `DagScheduler<Ctx, Out>`, `SchedulerError`

See `src/` for full rustdoc documentation and the companion guide: [docs/adr/ADR-006_dag_scheduler.md](../../docs/adr/ADR-006_dag_scheduler.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Tasks execute strictly after all declared `dependencies()`.
- Missing or cyclic dependencies fail `compile_waves()`.

---

## Testing

```sh
cargo test -p meghaduta-scheduler
```

---

## RFC & Architecture References

- **RFCs:** N/A (ADR-006)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
