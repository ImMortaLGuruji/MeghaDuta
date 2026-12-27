//! `SqliteMailboxLockRepository` providing cross-process exclusive POP3 mailbox leases.

use std::time::Duration;

use async_trait::async_trait;
use meghaduta_domain::{DomainError, MailboxLockRepository};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use time::OffsetDateTime;

use crate::db::{to_unix_ms, validate_user_segment, SqliteDatabase};

/// SQLite WAL-backed [`MailboxLockRepository`] coordinating exclusive POP3 locks
/// across multiple OS processes via lease rows in `pop3_locks`.
#[derive(Clone, Debug)]
pub struct SqliteMailboxLockRepository {
    db: SqliteDatabase,
}

impl SqliteMailboxLockRepository {
    /// Creates a new [`SqliteMailboxLockRepository`] backed by `db`.
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

#[async_trait]
impl MailboxLockRepository for SqliteMailboxLockRepository {
    async fn try_acquire(
        &self,
        user: &str,
        owner: &str,
        ttl: Duration,
    ) -> Result<bool, DomainError> {
        validate_user_segment(user)?;
        let user_key = user.to_ascii_lowercase();
        let owner_owned = owner.to_string();
        let acquired = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let now = OffsetDateTime::now_utc();
                let now_ms = to_unix_ms(now);
                let delta =
                    time::Duration::try_from(ttl).unwrap_or_else(|_| time::Duration::seconds(300));
                let expires_ms = to_unix_ms(now + delta);

                let existing: Option<(String, i64)> = tx
                    .query_row(
                        "SELECT owner, expires_ms FROM pop3_locks WHERE user = ?1",
                        params![user_key],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;

                match existing {
                    Some((cur_owner, cur_exp)) if cur_owner != owner_owned && cur_exp > now_ms => {
                        tx.commit()?;
                        Ok(false)
                    }
                    _ => {
                        tx.execute(
                            "INSERT INTO pop3_locks (user, owner, expires_ms)
                             VALUES (?1, ?2, ?3)
                             ON CONFLICT(user) DO UPDATE SET
                                owner = excluded.owner,
                                expires_ms = excluded.expires_ms",
                            params![user_key, owner_owned, expires_ms],
                        )?;
                        tx.commit()?;
                        Ok(true)
                    }
                }
            })
            .await?;
        Ok(acquired)
    }

    async fn release(&self, user: &str, owner: &str) -> Result<(), DomainError> {
        validate_user_segment(user)?;
        let user_key = user.to_ascii_lowercase();
        let owner_owned = owner.to_string();
        self.db
            .write(move |conn| {
                conn.execute(
                    "DELETE FROM pop3_locks WHERE user = ?1 AND owner = ?2",
                    params![user_key, owner_owned],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }
}
