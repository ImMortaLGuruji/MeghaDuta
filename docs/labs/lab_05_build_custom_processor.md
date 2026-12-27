# Lab 5 - Build a Custom Pipeline Processor

> **Previous:** [Lab 4 - MIME Bombs & SSRF Defense](lab_04_mime_bomb_and_ssrf.md) | **Next:** [Lab 6 - SQLite WAL & Search Rebuild](lab_06_sqlite_wal_and_search_rebuild.md)  
> **Companion Reading:** [Chapter 13 - Workspace Crates & Scheduler](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md) & [Chapter 14 - Code Walkthroughs](../handbook/part5_architecture/ch14_rust_idioms_and_code_walkthroughs.md)

**Time:** 25 minutes | **Goal:** Implement a new `SchedulableTask<Mail, &'static str>` and register it in `worker`'s `SequentialExecutor` DAG pipeline without touching protocol or storage crates.

---

## Scenario

Add an `XHeaderAuditTask` that runs **after** `mime-parse` and **before** `recipient-route`, logging a structured warning whenever an inbound message lacks a `Message-ID:` header.

---

## Step 1: Implement `SchedulableTask`

In `apps/worker/src/main.rs` (or a small test module), add:

```rust
use meghaduta_domain::auth_processors::extract_header;

struct MessageIdAuditTask;

#[async_trait]
impl SchedulableTask<Mail, &'static str> for MessageIdAuditTask {
    fn id(&self) -> &'static str {
        "message-id-audit"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["mime-parse"]
    }

    async fn execute(&self, mail: &Mail) -> Result<&'static str, SchedulerError> {
        if extract_header(mail.message.as_slice(), "Message-ID").is_none() {
            tracing::warn!(mail_id = %mail.id, "inbound message missing Message-ID header");
        }
        Ok("message-id-checked")
    }
}
```

---

## Step 2: Register & Compile Waves

In `main()`, right after registering `MimeParseTask`:

```rust
pipeline.register(Arc::new(MessageIdAuditTask))?;
```

Because `MessageIdAuditTask` depends on `mime-parse` (and `recipient-route` depends on `metadata-persist`, which depends on `mime-parse`), `pipeline.compile_waves()` automatically places `MessageIdAuditTask` and `MetadataPersistTask` in **Wave 2**!

In `v0.2.0`, `SequentialExecutor` executes Wave 2 sequentially; in `v0.3.0`, `DagScheduler` will execute both tasks in **parallel** with zero code changes to your task!

---

## Step 3: Verify Zero Warnings

```sh
cargo clippy -p worker --all-targets -- -D warnings
cargo test -p meghaduta-scheduler
```

---

## Check Your Understanding (with Answers)

1. **What happens if Task A depends on Task B and Task B depends on Task A?**
   - _Answer:_ `compile_waves()` detects the cycle using Kahn's topological sort and fails startup immediately before processing any job.
2. **Why does this task live inside `worker` instead of `smtpd`?**
   - _Answer:_ Two-Phase Ingress keeps Port 25 fast and focused on transport/authentication/durability; non-blocking auditing and analytics belong in Phase 2 (`worker`).
