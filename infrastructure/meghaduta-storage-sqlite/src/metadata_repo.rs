//! `SqliteMetadataRepository` storing derived analytical `MailMetadata`.

use async_trait::async_trait;
use meghaduta_domain::{AuthVerdict, DomainError, MailId, MailMetadata, MetadataRepository};
use rusqlite::{params, OptionalExtension};

use crate::db::{format_rfc3339, parse_rfc3339, SqliteDatabase, SqliteStorageError};

/// SQLite WAL-backed [`MetadataRepository`].
#[derive(Clone, Debug)]
pub struct SqliteMetadataRepository {
    db: SqliteDatabase,
}

impl SqliteMetadataRepository {
    /// Creates a new [`SqliteMetadataRepository`] backed by `db`.
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

fn verdict_to_str(v: AuthVerdict) -> &'static str {
    match v {
        AuthVerdict::Pass => "pass",
        AuthVerdict::Fail => "fail",
        AuthVerdict::SoftFail => "softfail",
        AuthVerdict::Neutral => "neutral",
        AuthVerdict::None => "none",
        AuthVerdict::TempError => "temperror",
        AuthVerdict::PermError => "permerror",
    }
}

fn verdict_from_str(s: &str) -> Result<AuthVerdict, SqliteStorageError> {
    match s {
        "pass" => Ok(AuthVerdict::Pass),
        "fail" => Ok(AuthVerdict::Fail),
        "softfail" => Ok(AuthVerdict::SoftFail),
        "neutral" => Ok(AuthVerdict::Neutral),
        "none" => Ok(AuthVerdict::None),
        "temperror" => Ok(AuthVerdict::TempError),
        "permerror" => Ok(AuthVerdict::PermError),
        other => Err(SqliteStorageError::CorruptData(format!(
            "unknown AuthVerdict '{other}'"
        ))),
    }
}

#[async_trait]
impl MetadataRepository for SqliteMetadataRepository {
    async fn save(&self, metadata: &MailMetadata) -> Result<(), DomainError> {
        let meta = metadata.clone();
        self.db
            .write(move |conn| {
                let updated_at = format_rfc3339(meta.updated_at)?;
                conn.execute(
                    "INSERT INTO mail_metadata
                        (mail_id, spf, dkim, dmarc, spam_score, language, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(mail_id) DO UPDATE SET
                        spf        = excluded.spf,
                        dkim       = excluded.dkim,
                        dmarc      = excluded.dmarc,
                        spam_score = excluded.spam_score,
                        language   = excluded.language,
                        updated_at = excluded.updated_at",
                    params![
                        meta.mail_id.to_string(),
                        meta.spf.map(verdict_to_str),
                        meta.dkim.map(verdict_to_str),
                        meta.dmarc.map(verdict_to_str),
                        meta.spam_score.map(f64::from),
                        meta.language,
                        updated_at,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn load(&self, mail_id: &MailId) -> Result<Option<MailMetadata>, DomainError> {
        let id = *mail_id;
        let result = self
            .db
            .read(move |conn| {
                let row = conn
                    .query_row(
                        "SELECT spf, dkim, dmarc, spam_score, language, updated_at
                         FROM mail_metadata
                         WHERE mail_id = ?1",
                        params![id.to_string()],
                        |r| {
                            Ok((
                                r.get::<_, Option<String>>(0)?,
                                r.get::<_, Option<String>>(1)?,
                                r.get::<_, Option<String>>(2)?,
                                r.get::<_, Option<f64>>(3)?,
                                r.get::<_, Option<String>>(4)?,
                                r.get::<_, String>(5)?,
                            ))
                        },
                    )
                    .optional()?;
                let Some((spf_s, dkim_s, dmarc_s, spam_score, language, updated_raw)) = row else {
                    return Ok(None);
                };
                #[allow(clippy::cast_possible_truncation)]
                let score_f32 = spam_score.map(|v| v as f32);
                Ok(Some(MailMetadata {
                    mail_id: id,
                    spf: spf_s.as_deref().map(verdict_from_str).transpose()?,
                    dkim: dkim_s.as_deref().map(verdict_from_str).transpose()?,
                    dmarc: dmarc_s.as_deref().map(verdict_from_str).transpose()?,
                    spam_score: score_f32,
                    language,
                    updated_at: parse_rfc3339(&updated_raw)?,
                }))
            })
            .await?;
        Ok(result)
    }
}
