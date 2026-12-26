# worker

**Architectural layer:** Application Binary (Layer 1)  
**Workspace path:** `apps/worker/`  
**Status:** Implemented

Headless background composition root wiring `QueueService`, `SequentialExecutor` (`mime-parse` -> `metadata-persist` -> `recipient-route`), `LifecycleSupervisor`, and `DeliveryService`.

---

## Responsibility & Public API

**Primary exports / interface:** CLI: `worker [--config <PATH>] [--batch-size <N>]`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/07_rust_idioms_and_code_walkthroughs.md](../../docs/deep_dives/07_rust_idioms_and_code_walkthroughs.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `anyhow`, `async-trait`, `tokio`, `clap`, `tracing`, `meghaduta-config`, `meghaduta-lifecycle`, `meghaduta-scheduler`, `meghaduta-telemetry`, `meghaduta-domain`, `meghaduta-mime`, `meghaduta-queue`, `meghaduta-delivery`, `meghaduta-storage-maildir`, `meghaduta-dns-hickory`
- **MUST NOT depend on:** library crates must never depend on `apps/*`

---

## Invariants

- Routes recipients against `server.local_domains`, not `server.hostname`.
- Compiles topological waves at startup before claiming jobs.

---

## Testing

```sh
cargo test -p worker
```

---

## RFC & Architecture References

- **RFCs:** RFC 5321 §5, RFC 3464
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
