//! `FilesystemQueueStorage` persisting `ProcessingJob` records under `$SPOOL_DIR/queue/`.

use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use meghaduta_queue::{JobId, JobStatus, ProcessingJob, QueueError, QueueStorage};
use time::OffsetDateTime;
use tokio::fs;
use tokio::sync::Mutex;

use crate::atomic::{atomic_write_file, temp_sibling};

/// Filesystem-backed [`QueueStorage`] persisting [`ProcessingJob`] JSON files under
/// `$SPOOL_DIR/queue/<job_id>.json` with atomic write + rename and lease recovery.
pub struct FilesystemQueueStorage {
    queue_dir: PathBuf,
    lock: Mutex<()>,
}

impl FilesystemQueueStorage {
    /// Creates a new [`FilesystemQueueStorage`] rooted at `spool_dir` (stores under `spool_dir/queue`).
    #[must_use]
    pub fn new(spool_dir: PathBuf) -> Self {
        Self {
            queue_dir: spool_dir.join("queue"),
            lock: Mutex::new(()),
        }
    }

    fn job_path(&self, job_id: &JobId) -> PathBuf {
        self.queue_dir.join(format!("{job_id}.json"))
    }

    async fn write_job(&self, job: &ProcessingJob) -> Result<(), QueueError> {
        let final_path = self.job_path(&job.job_id);
        let tmp_path = temp_sibling(&final_path, "job");
        let bytes = serde_json::to_vec_pretty(job).map_err(|err| QueueError::Storage {
            retryable: false,
            message: format!("failed to serialize job {}: {err}", job.job_id),
        })?;
        atomic_write_file(&tmp_path, &final_path, &bytes)
            .await
            .map_err(|err| QueueError::Storage {
                retryable: true,
                message: err.to_string(),
            })
    }

    async fn read_job_file(path: &PathBuf) -> Result<ProcessingJob, QueueError> {
        let bytes = fs::read(path).await.map_err(|err| QueueError::Storage {
            retryable: true,
            message: err.to_string(),
        })?;
        serde_json::from_slice(&bytes).map_err(|err| QueueError::Storage {
            retryable: false,
            message: format!("corrupt job json: {err}"),
        })
    }
}

#[async_trait]
impl QueueStorage for FilesystemQueueStorage {
    async fn enqueue(&self, job: &ProcessingJob) -> Result<(), QueueError> {
        let _guard = self.lock.lock().await;
        self.write_job(job).await
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        lease_duration: Duration,
    ) -> Result<Option<ProcessingJob>, QueueError> {
        let _guard = self.lock.lock().await;
        if !self.queue_dir.exists() {
            return Ok(None);
        }

        let now = OffsetDateTime::now_utc();
        let mut candidates: Vec<ProcessingJob> = Vec::new();
        let mut rd = fs::read_dir(&self.queue_dir)
            .await
            .map_err(|err| QueueError::Storage {
                retryable: true,
                message: err.to_string(),
            })?;

        while let Some(entry) = rd.next_entry().await.map_err(|err| QueueError::Storage {
            retryable: true,
            message: err.to_string(),
        })? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let job = match Self::read_job_file(&path).await {
                Ok(j) => j,
                Err(_) => continue,
            };
            if job.is_claimable_at(now) {
                candidates.push(job);
            }
        }

        candidates.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.created_at.cmp(&b.created_at))
        });

        let Some(mut chosen) = candidates.into_iter().next() else {
            return Ok(None);
        };

        let lease_delta = time::Duration::try_from(lease_duration)
            .unwrap_or_else(|_| time::Duration::seconds(30));
        chosen.attempts += 1;
        chosen.updated_at = now;
        chosen.status = JobStatus::Leased {
            worker_id: worker_id.to_string(),
            lease_expires_at: now + lease_delta,
        };

        self.write_job(&chosen).await?;
        Ok(Some(chosen))
    }

    async fn complete(&self, job_id: &JobId, worker_id: &str) -> Result<(), QueueError> {
        let _guard = self.lock.lock().await;
        let mut job = self.load_unlocked(job_id).await?;
        verify_lease(&job, worker_id)?;
        job.status = JobStatus::Completed;
        job.updated_at = OffsetDateTime::now_utc();
        self.write_job(&job).await
    }

    async fn defer(
        &self,
        job_id: &JobId,
        worker_id: &str,
        backoff: Duration,
        reason: String,
    ) -> Result<(), QueueError> {
        let _guard = self.lock.lock().await;
        let mut job = self.load_unlocked(job_id).await?;
        verify_lease(&job, worker_id)?;
        let now = OffsetDateTime::now_utc();
        job.updated_at = now;
        if job.attempts >= job.max_attempts {
            job.status = JobStatus::DeadLetter { reason };
        } else {
            let delta =
                time::Duration::try_from(backoff).unwrap_or_else(|_| time::Duration::seconds(60));
            job.status = JobStatus::Deferred {
                next_attempt_at: now + delta,
                last_error: reason,
            };
        }
        self.write_job(&job).await
    }

    async fn fail(
        &self,
        job_id: &JobId,
        worker_id: &str,
        reason: String,
    ) -> Result<(), QueueError> {
        let _guard = self.lock.lock().await;
        let mut job = self.load_unlocked(job_id).await?;
        verify_lease(&job, worker_id)?;
        job.status = JobStatus::DeadLetter { reason };
        job.updated_at = OffsetDateTime::now_utc();
        self.write_job(&job).await
    }

    async fn load(&self, job_id: &JobId) -> Result<ProcessingJob, QueueError> {
        let _guard = self.lock.lock().await;
        self.load_unlocked(job_id).await
    }
}

impl FilesystemQueueStorage {
    async fn load_unlocked(&self, job_id: &JobId) -> Result<ProcessingJob, QueueError> {
        let path = self.job_path(job_id);
        match fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|err| QueueError::Storage {
                retryable: false,
                message: format!("corrupt job json for {job_id}: {err}"),
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(QueueError::NotFound(*job_id))
            }
            Err(err) => Err(QueueError::Storage {
                retryable: true,
                message: err.to_string(),
            }),
        }
    }
}

fn verify_lease(job: &ProcessingJob, worker_id: &str) -> Result<(), QueueError> {
    let now = OffsetDateTime::now_utc();
    match &job.status {
        JobStatus::Leased {
            worker_id: holder,
            lease_expires_at,
        } if holder == worker_id && *lease_expires_at > now => Ok(()),
        _ => Err(QueueError::LeaseConflict {
            job_id: job.job_id,
            worker_id: worker_id.to_string(),
        }),
    }
}
