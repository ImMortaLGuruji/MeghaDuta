# meghaduta-events

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-events/`  
**Status:** Implemented

In-process asynchronous publish-subscribe `EventBus<T>` backed by `tokio::sync::broadcast`, preserving `event_id`, `trace_id`, `correlation_id`, `causation_id`, and `timestamp`.

---

## Responsibility & Public API

**Primary exports / interface:** `DomainEvent<T>`, `EventBus<T>`, `EventSubscriber<T>`, `recv_event`, `EventError`

See `src/` for full rustdoc documentation and the companion guide: [docs/adr/ADR-012_event_bus.md](../../docs/adr/ADR-012_event_bus.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tokio`, `uuid`, `time`, `async-trait`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Events represent immutable past facts, never commands (ADR-012).
- The event bus is strictly in-process and never drives primary mail durability.

---

## Testing

```sh
cargo test -p meghaduta-events
```

---

## RFC & Architecture References

- **RFCs:** N/A (ADR-012)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
