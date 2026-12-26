# Lab 5 - Build & Register Your Own Pipeline Processor

**Goal:** Extend MeghaDūta without touching existing protocol or storage code - proving Clean Architecture & the `MailProcessor` / `SchedulableTask` contracts in practice.

---

## Objective

Add a deterministic `SubjectLengthCheckTask` to `apps/worker/src/main.rs` (or a `MailProcessor` in `meghaduta-domain`) that flags messages whose `Subject:` exceeds 120 characters.

## Step 1: Implement `SchedulableTask<Mail, &'static str>`

```rust
use async_trait::async_trait;
use meghaduta_domain::auth_processors::extract_header;
use meghaduta_domain::Mail;
use meghaduta_scheduler::{SchedulableTask, SchedulerError};

struct SubjectLengthTask {
    max_len: usize,
}

#[async_trait]
impl SchedulableTask<Mail, &'static str> for SubjectLengthTask {
    fn id(&self) -> &'static str {
        "subject-length-check"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["mime-parse"]
    }

    async fn execute(&self, mail: &Mail) -> Result<&'static str, SchedulerError> {
        if let Some(subj) = extract_header(mail.message.as_slice(), "Subject") {
            if subj.len() > self.max_len {
                tracing::warn!(mail_id = %mail.id, len = subj.len(), "oversized subject header");
                return Ok("subject-flagged");
            }
        }
        Ok("subject-ok")
    }
}
```

## Step 2: Register It with `SequentialExecutor`

In `apps/worker/src/main.rs`, right after registering `MimeParseTask`:

```rust
pipeline.register(Arc::new(SubjectLengthTask { max_len: 120 }))?;
```

Notice what happens if you accidentally declare `dependencies() -> &["does-not-exist"]` or create a cycle (`mime-parse` depends on `subject-length-check` while `subject-length-check` depends on `mime-parse`): **`pipeline.compile_waves()` fails loudly at startup before accepting any job!**

## Step 3: Verify

1. Run `cargo clippy -p worker --all-targets -- -D warnings`.
2. Run `cargo test -p worker`.
3. Send a test email with a 150-character `Subject:` via Lab 1 and watch the structured warning appear in `worker`'s logs.
