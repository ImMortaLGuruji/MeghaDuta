//! `FilesystemDeliveryRepository` persisting outbound `Delivery` records under `$SPOOL_DIR/delivery/`.

use std::path::PathBuf;

use async_trait::async_trait;
use chrono::Utc;
use meghaduta_domain::{Delivery, DeliveryId, DeliveryRepository, DeliveryStatus, DomainError};
use tokio::fs;
use tokio::sync::Mutex;

use crate::atomic::{atomic_write_file, io_err, temp_sibling};

/// Filesystem-backed [`DeliveryRepository`] persisting [`Delivery`] JSON records
/// under `$SPOOL_DIR/delivery/<delivery_id>.json`.
pub struct FilesystemDeliveryRepository {
    delivery_dir: PathBuf,
    lock: Mutex<()>,
}

impl FilesystemDeliveryRepository {
    /// Creates a new [`FilesystemDeliveryRepository`] rooted at `spool_dir`
    /// (stores under `spool_dir/delivery`).
    #[must_use]
    pub fn new(spool_dir: PathBuf) -> Self {
        Self {
            delivery_dir: spool_dir.join("delivery"),
            lock: Mutex::new(()),
        }
    }

    fn delivery_path(&self, id: &DeliveryId) -> PathBuf {
        self.delivery_dir.join(format!("{id}.json"))
    }
}

#[async_trait]
impl DeliveryRepository for FilesystemDeliveryRepository {
    async fn save(&self, delivery: &Delivery) -> Result<(), DomainError> {
        let _guard = self.lock.lock().await;
        let final_path = self.delivery_path(&delivery.delivery_id);
        let tmp_path = temp_sibling(&final_path, "dlv");
        let bytes = serde_json::to_vec_pretty(delivery).map_err(|err| DomainError::Storage {
            retryable: false,
            message: format!(
                "failed to serialize delivery {}: {err}",
                delivery.delivery_id
            ),
        })?;
        atomic_write_file(&tmp_path, &final_path, &bytes).await
    }

    async fn load(&self, delivery_id: &DeliveryId) -> Result<Delivery, DomainError> {
        let _guard = self.lock.lock().await;
        let path = self.delivery_path(delivery_id);
        match fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|err| DomainError::Storage {
                retryable: false,
                message: format!("corrupt delivery json for {delivery_id}: {err}"),
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(DomainError::NotFound(format!("delivery {delivery_id}")))
            }
            Err(err) => Err(io_err(err)),
        }
    }

    async fn list_due(&self, limit: usize) -> Result<Vec<Delivery>, DomainError> {
        let _guard = self.lock.lock().await;
        if !self.delivery_dir.exists() || limit == 0 {
            return Ok(Vec::new());
        }

        let now = Utc::now();
        let mut due = Vec::new();
        let mut rd = fs::read_dir(&self.delivery_dir).await.map_err(io_err)?;

        while let Some(entry) = rd.next_entry().await.map_err(io_err)? {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let bytes = fs::read(&path).await.map_err(io_err)?;
            let record: Delivery =
                serde_json::from_slice(&bytes).map_err(|err| DomainError::Storage {
                    retryable: false,
                    message: format!("corrupt delivery json: {err}"),
                })?;

            let eligible = matches!(
                record.status,
                DeliveryStatus::Queued | DeliveryStatus::TransientFailure
            ) && record.next_attempt_at <= now;

            if eligible {
                due.push(record);
            }
        }

        due.sort_by(|a, b| a.next_attempt_at.cmp(&b.next_attempt_at));
        due.truncate(limit);
        Ok(due)
    }
}
