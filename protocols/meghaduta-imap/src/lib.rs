//! RFC 9051 IMAP4rev2 server state machine with RFC 2177 `IDLE` push capability.
//!
//! Enforces MeghaDūta's IMAP invariants:
//! - Strictly monotonic 32-bit unsigned UIDs and `UIDVALIDITY`.
//! - Unauthenticated sessions cannot execute mailbox data commands.
//! - Real-time `IDLE` push notifications driven by `meghaduta-events::EventBus`.

pub mod codec;
pub mod command;
pub mod error;
pub mod server;
pub mod session;

pub use codec::{ImapCodec, MAX_IMAP_LINE_LEN};
pub use command::{ImapCommand, ParseImapError, SequenceRange, StoreAction, TaggedCommand};
pub use error::ImapError;
pub use server::ImapServer;
pub use session::{ImapConfig, ImapSession};

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;
    use meghaduta_domain::{
        DomainError, EmailAddress, Envelope, FlagSet, FolderId, FolderInfo, ForwardPath, Hostname,
        Mail, MailEventPayload, MailId, MailRepository, MailboxRepository, Message,
        MessageReference, ReversePath, Uid, UidValidity,
    };
    use meghaduta_events::{DomainEvent, EventBus};
    use meghaduta_security::{CryptoPolicy, SecurityError};
    use secrecy::{ExposeSecret, SecretString};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use time::OffsetDateTime;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Mutex;
    use uuid::Uuid;

    struct AcceptAllAuth;

    #[async_trait]
    impl meghaduta_security::AuthVerifier for AcceptAllAuth {
        async fn verify(
            &self,
            _username: &str,
            password: &SecretString,
            _is_tls: bool,
        ) -> Result<(), SecurityError> {
            if password.expose_secret() == "secret" {
                Ok(())
            } else {
                Err(SecurityError::AuthenticationFailed)
            }
        }
    }

    #[derive(Default)]
    struct MemRepos {
        mails: Mutex<HashMap<MailId, Mail>>,
        refs: Mutex<Vec<MessageReference>>,
    }

    #[async_trait]
    impl MailRepository for MemRepos {
        async fn store(&self, mail: &Mail) -> Result<(), DomainError> {
            self.mails.lock().await.insert(mail.id, mail.clone());
            Ok(())
        }
        async fn load(&self, id: &MailId) -> Result<Mail, DomainError> {
            self.mails
                .lock()
                .await
                .get(id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound(id.to_string()))
        }
        async fn delete(&self, id: &MailId) -> Result<(), DomainError> {
            self.mails.lock().await.remove(id);
            Ok(())
        }
    }

    #[async_trait]
    impl MailboxRepository for MemRepos {
        async fn ensure_folder(
            &self,
            _user: &str,
            folder: &FolderId,
        ) -> Result<FolderInfo, DomainError> {
            let count = self.refs.lock().await.len();
            Ok(FolderInfo {
                id: folder.clone(),
                uid_validity: UidValidity::new(1)
                    .ok_or_else(|| DomainError::NotFound("u".into()))?,
                next_uid: Uid::new(u32::try_from(count + 1).unwrap_or(1))
                    .ok_or_else(|| DomainError::NotFound("u".into()))?,
                message_count: count,
            })
        }

        async fn append_reference(
            &self,
            _user: &str,
            folder: &FolderId,
            mail_id: MailId,
            flags: FlagSet,
        ) -> Result<MessageReference, DomainError> {
            let mut guard = self.refs.lock().await;
            let uid = Uid::new(u32::try_from(guard.len() + 1).unwrap_or(1))
                .ok_or_else(|| DomainError::NotFound("u".into()))?;
            let r = MessageReference {
                mail_id,
                uid,
                folder: folder.clone(),
                flags,
                labels: vec![],
                received_at: OffsetDateTime::now_utc(),
            };
            guard.push(r.clone());
            Ok(r)
        }

        async fn list_references(
            &self,
            _user: &str,
            _folder: &FolderId,
        ) -> Result<Vec<MessageReference>, DomainError> {
            Ok(self.refs.lock().await.clone())
        }

        async fn update_flags(
            &self,
            _user: &str,
            _folder: &FolderId,
            uid: Uid,
            flags: FlagSet,
        ) -> Result<(), DomainError> {
            let mut guard = self.refs.lock().await;
            let item = guard
                .iter_mut()
                .find(|r| r.uid == uid)
                .ok_or_else(|| DomainError::NotFound("uid".into()))?;
            item.flags = flags;
            Ok(())
        }

        async fn expunge(
            &self,
            _user: &str,
            _folder: &FolderId,
        ) -> Result<Vec<MailId>, DomainError> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn imap_login_select_fetch_store_and_idle_push() -> Result<(), ImapError> {
        let repos = Arc::new(MemRepos::default());
        let env = Envelope::new(
            ReversePath::Null,
            vec![ForwardPath::new(EmailAddress::parse("alice@example.org")?)],
            Hostname::parse("mx.example.com")?,
            100,
        )?;
        let mail = Mail::new(
            env,
            Message::from_bytes(Bytes::from_static(b"Subject: Hi\r\n\r\nYo")),
        );
        repos.store(&mail).await?;
        repos
            .append_reference("alice", &FolderId::inbox(), mail.id, FlagSet::new())
            .await?;

        let bus = EventBus::new();
        let cfg = ImapConfig {
            hostname: "imap.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(5),
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        };
        let mut session = ImapSession::new(
            cfg,
            true, // simulate active TLS
            repos.clone(),
            repos.clone(),
            Arc::new(AcceptAllAuth),
            bus.clone(),
        );

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("* OK"));

        // Unauthenticated SELECT must fail
        c_write.write_all(b"A001 SELECT INBOX\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A001 NO"));

        // LOGIN -> SELECT -> STORE -> IDLE
        c_write.write_all(b"A002 LOGIN alice secret\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A002 OK"));

        c_write.write_all(b"A003 SELECT INBOX\r\n").await?;
        loop {
            let l = lines.next_line().await?.unwrap_or_default();
            if l.starts_with("A003 OK") {
                break;
            }
        }

        c_write
            .write_all(b"A004 STORE 1 +FLAGS (\\Seen)\r\n")
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("\\Seen"));
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A004 OK"));

        c_write.write_all(b"A005 IDLE\r\n").await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "+ idling");

        bus.publish(DomainEvent::root(
            Uuid::now_v7(),
            Uuid::now_v7(),
            MailEventPayload::MailStored {
                user: "alice".to_string(),
                mail_id: mail.id,
                folder: FolderId::inbox(),
            },
        ));
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("EXISTS"));

        c_write.write_all(b"DONE\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A005 OK"));

        c_write.write_all(b"A006 LOGOUT\r\n").await?;
        let _ = lines.next_line().await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A006 OK"));
        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn imap_search_with_tantivy_fetch_partials_and_cross_process_idle(
    ) -> Result<(), ImapError> {
        use meghaduta_search::{extract_search_document, SearchIndex, TantivySearchIndex};

        let repos = Arc::new(MemRepos::default());
        let env = Envelope::new(
            ReversePath::Null,
            vec![ForwardPath::new(EmailAddress::parse("alice@example.org")?)],
            Hostname::parse("mx.example.com")?,
            100,
        )?;
        let mail = Mail::new(
            env.clone(),
            Message::from_bytes(Bytes::from_static(
                b"From: bob@example.net\r\nSubject: Tantivy query test\r\n\r\nHello world!",
            )),
        );
        repos.store(&mail).await?;
        let r1 = repos
            .append_reference("alice", &FolderId::inbox(), mail.id, FlagSet::new())
            .await?;

        let idx = Arc::new(
            TantivySearchIndex::open_in_memory()
                .map_err(|err| ImapError::Io(std::io::Error::other(err.to_string())))?,
        );
        idx.index_document(&extract_search_document(
            "alice",
            &FolderId::inbox(),
            r1.uid.get(),
            &mail,
        ))
        .await
        .map_err(|err| ImapError::Io(std::io::Error::other(err.to_string())))?;

        let bus = EventBus::new();
        let cfg = ImapConfig {
            hostname: "imap.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(5),
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        };
        let mut session = ImapSession::new(
            cfg,
            true,
            repos.clone(),
            repos.clone(),
            Arc::new(AcceptAllAuth),
            bus,
        )
        .with_search_index(idx)
        .with_idle_poll_interval(Duration::from_millis(40));

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;

        c_write.write_all(b"A1 LOGIN alice secret\r\n").await?;
        let _ = lines.next_line().await?;
        c_write.write_all(b"A2 SELECT INBOX\r\n").await?;
        loop {
            if lines
                .next_line()
                .await?
                .unwrap_or_default()
                .starts_with("A2 OK")
            {
                break;
            }
        }

        // Tantivy-backed SEARCH SUBJECT
        c_write
            .write_all(b"A3 SEARCH SUBJECT \"Tantivy query\"\r\n")
            .await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "* SEARCH 1");
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A3 OK"));

        // Unsupported SEARCH criteria rejected cleanly
        c_write
            .write_all(b"A4 SEARCH KEYWORD $Important\r\n")
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A4 NO"));

        // Date and size SEARCH predicates (RFC 9051)
        c_write
            .write_all(b"A4B SEARCH SINCE 01-Jan-2020\r\n")
            .await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "* SEARCH 1");
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A4B OK"));
        c_write
            .write_all(b"A4C SEARCH BEFORE 01-Jan-2020\r\n")
            .await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "* SEARCH");
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A4C OK"));
        c_write.write_all(b"A4D SEARCH LARGER 10\r\n").await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "* SEARCH 1");
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A4D OK"));
        c_write.write_all(b"A4E SEARCH SMALLER 10\r\n").await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "* SEARCH");
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A4E OK"));

        // FETCH BODY.PEEK[]<0.5> returns "From:" without setting \Seen
        c_write
            .write_all(b"A5 FETCH 1 (BODY.PEEK[]<0.5>)\r\n")
            .await?;
        let hdr = lines.next_line().await?.unwrap_or_default();
        assert!(hdr.contains("BODY[]<0> {5}"));
        let body_line = lines.next_line().await?.unwrap_or_default();
        assert_eq!(body_line, "From:)");
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A5 OK"));

        // Verify \Seen was NOT added by BODY.PEEK
        let current = repos.list_references("alice", &FolderId::inbox()).await?;
        assert!(!current[0].flags.contains(&meghaduta_domain::Flag::Seen));

        // FETCH BODYSTRUCTURE
        c_write.write_all(b"A6 FETCH 1 (BODYSTRUCTURE)\r\n").await?;
        let bs = lines.next_line().await?.unwrap_or_default();
        assert!(bs.contains("BODYSTRUCTURE (\"TEXT\" \"PLAIN\""));
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A6 OK"));

        // Cross-process IDLE detects delivery written directly to repo without EventBus
        c_write.write_all(b"A7 IDLE\r\n").await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "+ idling");
        let m2 = Mail::new(env, Message::from_bytes(Bytes::from_static(b"Hi 2")));
        repos.store(&m2).await?;
        repos
            .append_reference("alice", &FolderId::inbox(), m2.id, FlagSet::new())
            .await?;
        let push = tokio::time::timeout(Duration::from_secs(2), lines.next_line())
            .await
            .map_err(|_| ImapError::Io(std::io::Error::other("idle poll timed out")))??
            .unwrap_or_default();
        assert_eq!(push, "* 2 EXISTS");

        c_write.write_all(b"DONE\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A7 OK"));

        c_write.write_all(b"A8 LOGOUT\r\n").await?;
        let _ = lines.next_line().await?;
        let _ = lines.next_line().await?;
        let _ = server_task.await;
        Ok(())
    }
}
