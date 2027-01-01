//! RFC 9051 IMAP4rev2 server state machine with RFC 2177 `IDLE` push capability.
//!
//! Enforces MeghaDūta's IMAP invariants:
//! - Strictly monotonic 32-bit unsigned UIDs and `UIDVALIDITY`.
//! - Unauthenticated sessions cannot execute mailbox data commands.
//! - Real-time `IDLE` push notifications driven by `meghaduta-events::EventBus`.

pub mod codec;
pub mod command;
pub mod error;
pub mod fetch_fmt;
pub mod search_ast;
pub mod server;
pub mod session;

pub use codec::{ImapCodec, MAX_IMAP_LINE_LEN};
pub use command::{
    ImapCommand, ParseImapError, SequenceRange, SequenceSet, StoreAction, TaggedCommand,
};
pub use error::ImapError;
pub use fetch_fmt::{format_bodystructure, format_envelope, format_internaldate};
pub use search_ast::{parse_search_expr, SearchExpr};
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

        async fn insert_reference(
            &self,
            user: &str,
            folder: &FolderId,
            mail_id: MailId,
            flags: FlagSet,
        ) -> Result<MessageReference, DomainError> {
            self.append_reference(user, folder, mail_id, flags).await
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
            let mut guard = self.refs.lock().await;
            let mut removed = Vec::new();
            guard.retain(|r| {
                if r.flags.contains(&meghaduta_domain::Flag::Deleted) {
                    removed.push(r.mail_id);
                    false
                } else {
                    true
                }
            });
            Ok(removed)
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

    #[tokio::test]
    async fn imap_v040_folder_ops_append_move_bodystructure_and_boolean_search(
    ) -> Result<(), ImapError> {
        let repos = Arc::new(MemRepos::default());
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
        );
        let (mut client, mut server) = tokio::io::duplex(16384);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });
        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;

        c_write.write_all(b"B1 LOGIN alice secret\r\n").await?;
        let _ = lines.next_line().await?;

        c_write.write_all(b"B2 NAMESPACE\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("* NAMESPACE"));
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("B2 OK"));

        c_write.write_all(b"B3 LIST \"\" \"%\"\r\n").await?;
        let mut list_out = String::new();
        loop {
            let l = lines.next_line().await?.unwrap_or_default();
            list_out.push_str(&l);
            list_out.push('\n');
            if l.starts_with("B3 OK") {
                break;
            }
        }
        assert!(list_out.contains("\\Sent"));
        assert!(list_out.contains("\\Trash"));

        // APPEND a real multipart message literal
        let raw_mp = concat!(
            "From: alice@example.org\r\n",
            "To: bob@example.org\r\n",
            "Subject: Multipart Check\r\n",
            "Content-Type: multipart/mixed; boundary=\"bnd\"\r\n\r\n",
            "--bnd\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n\r\n",
            "Part one text\r\n",
            "--bnd\r\n",
            "Content-Type: application/pdf\r\n\r\n",
            "PDFBYTES\r\n",
            "--bnd--\r\n"
        );
        c_write
            .write_all(format!("B4 APPEND INBOX (\\Flagged) {{{}}}\r\n", raw_mp.len()).as_bytes())
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+ Ready"));
        c_write.write_all(raw_mp.as_bytes()).await?;
        c_write.write_all(b"\r\n").await?;
        let app_resp = lines.next_line().await?.unwrap_or_default();
        assert!(app_resp.contains("APPENDUID"));

        c_write.write_all(b"B5 SELECT INBOX\r\n").await?;
        let mut sel_out = String::new();
        loop {
            let l = lines.next_line().await?.unwrap_or_default();
            sel_out.push_str(&l);
            if l.starts_with("B5 OK") {
                break;
            }
        }
        assert!(sel_out.contains("HIGHESTMODSEQ"));

        // Recursive multipart BODYSTRUCTURE & ENVELOPE
        c_write
            .write_all(b"B6 FETCH 1 (BODYSTRUCTURE ENVELOPE INTERNALDATE MODSEQ)\r\n")
            .await?;
        let fetch_l = lines.next_line().await?.unwrap_or_default();
        assert!(fetch_l.contains("\"MIXED\""));
        assert!(fetch_l.contains("\"APPLICATION\" \"PDF\""));
        assert!(fetch_l.contains("ENVELOPE"));
        assert!(fetch_l.contains("MODSEQ"));
        let _ = lines.next_line().await?;

        // Section fetch BODY.PEEK[1]
        c_write.write_all(b"B7 FETCH 1 (BODY.PEEK[1])\r\n").await?;
        let sec_hdr = lines.next_line().await?.unwrap_or_default();
        assert!(sec_hdr.contains("BODY[1]"));
        let sec_body = lines.next_line().await?.unwrap_or_default();
        assert!(sec_body.contains("Part one text"));
        loop {
            if lines
                .next_line()
                .await?
                .unwrap_or_default()
                .starts_with("B7 OK")
            {
                break;
            }
        }

        // Boolean SEARCH AST: OR + NOT + HEADER + UID
        c_write
            .write_all(b"B8 SEARCH OR (FLAGGED NOT SEEN) (HEADER \"Subject\" \"Missing\")\r\n")
            .await?;
        assert_eq!(lines.next_line().await?.unwrap_or_default(), "* SEARCH 1");
        let _ = lines.next_line().await?;

        c_write
            .write_all(b"B9 STATUS INBOX (MESSAGES UNSEEN HIGHESTMODSEQ)\r\n")
            .await?;
        let st = lines.next_line().await?.unwrap_or_default();
        assert!(st.contains("MESSAGES 1"));
        assert!(st.contains("UNSEEN 1"));
        let _ = lines.next_line().await?;

        // MOVE to Archive
        c_write.write_all(b"B10 MOVE 1 Archive\r\n").await?;
        let mut mv_out = String::new();
        loop {
            let l = lines.next_line().await?.unwrap_or_default();
            mv_out.push_str(&l);
            if l.starts_with("B10 OK") {
                break;
            }
        }
        assert!(mv_out.contains("COPYUID"));
        assert!(mv_out.contains("* 1 EXPUNGE"));

        // Malformed command must reply with tagged BAD per RFC 9051.
        c_write.write_all(b"B10B LIST  %\r\n").await?;
        let bad_resp = lines.next_line().await?.unwrap_or_default();
        assert!(bad_resp.starts_with("B10B BAD "), "got: {bad_resp}");

        // Comma-separated sequence set and ENABLE QRESYNC (RFC 5161 / 7162).
        c_write.write_all(b"B10C ENABLE QRESYNC\r\n").await?;
        assert_eq!(
            lines.next_line().await?.unwrap_or_default(),
            "* ENABLED QRESYNC"
        );
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("B10C OK"));
        let parsed = TaggedCommand::parse("T1 FETCH 1,3:5 (UID FLAGS)")
            .map_err(|err| ImapError::Framing(format!("{err:?}")))?;
        assert!(matches!(parsed.command, ImapCommand::Fetch { .. }));
        let app_dt =
            TaggedCommand::parse("T2 APPEND \"INBOX\" \"30-Dec-2026 09:01:00 +0000\" {10}")
                .map_err(|err| ImapError::Framing(format!("{err:?}")))?;
        assert!(matches!(
            app_dt.command,
            ImapCommand::Append { size: 10, .. }
        ));
        let sel_cs = TaggedCommand::parse("T3 SELECT \"INBOX\" (CONDSTORE)")
            .map_err(|err| ImapError::Framing(format!("{err:?}")))?;
        assert!(matches!(sel_cs.command, ImapCommand::Select(ref name) if name == "INBOX"));

        c_write.write_all(b"B11 LOGOUT\r\n").await?;
        let _ = lines.next_line().await?;
        let _ = lines.next_line().await?;
        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn imap_throttles_failed_logins_and_lowercases_user() -> Result<(), ImapError> {
        let repos = Arc::new(MemRepos::default());
        let throttle = meghaduta_security::LoginThrottle::new(2, Duration::from_secs(60));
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
            repos,
            Arc::new(AcceptAllAuth),
            EventBus::new(),
        )
        .with_login_throttle(throttle.clone());

        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });
        let (r, mut w) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(r).lines();
        let _ = lines.next_line().await?;
        w.write_all(b"L1 LOGIN ALICE wrong1\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("AUTHENTICATIONFAILED"));
        w.write_all(b"L2 LOGIN alice wrong2\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("AUTHENTICATIONFAILED"));
        w.write_all(b"L3 LOGIN alice secret\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("Too many failed attempts"));
        assert!(throttle.is_locked("alice"));
        w.write_all(b"L4 LOGOUT\r\n").await?;
        let _ = server_task.await;
        Ok(())
    }
}
