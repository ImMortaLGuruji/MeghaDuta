# meghaduta-telemetry

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-telemetry/`  
**Status:** Implemented (tracing only; OpenTelemetry export planned)

Structured `tracing-subscriber` initialization (JSON or compact console) and `SpanContext` propagation (`trace_id`, `correlation_id`, `causation_id`).

---

## Responsibility & Public API

**Primary exports / interface:** `TelemetryConfig`, `SpanContext`, `init_telemetry`, `TelemetryError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 12 - System Architecture](../../docs/handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `tracing`, `tracing-subscriber`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- All log records emit structured fields.
- Credentials must never be logged.

---

## Testing

```sh
cargo test -p meghaduta-telemetry
```

---

## RFC & Architecture References

- **RFCs:** W3C Trace Context
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
