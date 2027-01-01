# worker

**Architectural layer:** Application Binary (Layer 1)  
**Workspace path:** `apps/worker/`  
**Status:** Implemented

Headless background composition root wiring `QueueService`, `SequentialExecutor` (`mime-parse` + SHA-256 blob dedup -> `metadata-persist` -> `recipient-route` + optional Tantivy indexing), `LifecycleSupervisor`, and `DeliveryService` over Maildir++ or SQLite WAL storage.

---

## Responsibility & Public API

**Primary exports / interface:** CLI: `worker [--config <PATH>] [--batch-size <N>]`

See `src/` for full rustdoc documentation and the companion guide: [Ch 14 - Rust Idioms & Walkthroughs](../../docs/handbook/part5_architecture/ch14_rust_idioms_and_code_walkthroughs.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `anyhow`, `async-trait`, `tokio`, `bytes`, `time`, `clap`, `tracing`, `meghaduta-config`, `meghaduta-lifecycle`, `meghaduta-scheduler`, `meghaduta-telemetry`, `meghaduta-domain`, `meghaduta-mime`, `meghaduta-queue`, `meghaduta-delivery`, `meghaduta-search`, `meghaduta-storage-maildir`, `meghaduta-storage-sqlite`, `meghaduta-dns-hickory`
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
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
