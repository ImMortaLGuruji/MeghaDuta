//! RFC 1939 POP3 legacy retrieval daemon with exclusive mailbox locking.
//!
//! Enforces MeghaDūta's POP3 invariants:
//! - Exclusive per-user mailbox lock during active POP3 sessions.
//! - Messages marked `DELE` are only purged upon successful `QUIT` (cancelled by `RSET`).
//! - TLS required before `PASS` per `CryptoPolicy` (RFC 8314).

pub mod codec;
pub mod command;
pub mod error;
pub mod lock;
pub mod server;
pub mod session;

pub use codec::{Pop3Codec, MAX_POP3_LINE_LEN};
pub use command::{ParsePop3Error, Pop3Command};
pub use error::Pop3Error;
pub use lock::{Pop3LockGuard, Pop3LockManager};
pub use server::Pop3Server;
pub use session::{Pop3Config, Pop3Session};

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;
    use meghaduta_domain::{
        DomainError, EmailAddress, Envelope, Flag, FlagSet, FolderId, FolderInfo, ForwardPath,
        Hostname, Mail, MailId, MailRepository, MailboxRepository, Message, MessageReference,
        ReversePath, Uid, UidValidity,
    };
    use meghaduta_security::{CryptoPolicy, SecurityError};
    use secrecy::{ExposeSecret, SecretString};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use time::OffsetDateTime;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Mutex;

    struct TestAuth;

    #[async_trait]
    impl meghaduta_security::AuthVerifier for TestAuth {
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
            let mut expunged = Vec::new();
            guard.retain(|r| {
                if r.flags.contains(&Flag::Deleted) {
                    expunged.push(r.mail_id);
                    false
                } else {
                    true
                }
            });
            Ok(expunged)
        }
    }

    #[tokio::test]
    async fn pop3_exclusive_lock_retr_dele_and_quit_purge() -> Result<(), Pop3Error> {
        let repos = Arc::new(MemRepos::default());
        let env = Envelope::new(
            ReversePath::Null,
            vec![ForwardPath::new(EmailAddress::parse("alice@example.org")?)],
            Hostname::parse("mx.example.com")?,
            100,
        )?;
        let mail = Mail::new(
            env,
            Message::from_bytes(Bytes::from_static(b"Subject: Hi\r\n\r\nBody")),
        );
        repos.store(&mail).await?;
        repos
            .append_reference("alice", &FolderId::inbox(), mail.id, FlagSet::new())
            .await?;

        let locks = Pop3LockManager::new();
        let cfg = Pop3Config {
            hostname: "pop3.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(5),
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        };

        let mut s1 = Pop3Session::new(
            cfg.clone(),
            true,
            repos.clone(),
            repos.clone(),
            Arc::new(TestAuth),
            locks.clone(),
        );
        let (mut c1, mut sv1) = tokio::io::duplex(4096);
        let t1 = tokio::spawn(async move { s1.run(&mut sv1).await });

        let (r1, mut w1) = tokio::io::split(&mut c1);
        let mut l1 = BufReader::new(r1).lines();
        assert!(l1.next_line().await?.unwrap_or_default().starts_with("+OK"));

        w1.write_all(b"USER alice\r\n").await?;
        assert!(l1.next_line().await?.unwrap_or_default().starts_with("+OK"));
        w1.write_all(b"PASS secret\r\n").await?;
        assert!(l1.next_line().await?.unwrap_or_default().starts_with("+OK"));

        // Second concurrent POP3 session for alice MUST be rejected with -ERR [IN-USE]
        let mut s2 = Pop3Session::new(
            cfg,
            true,
            repos.clone(),
            repos.clone(),
            Arc::new(TestAuth),
            locks,
        );
        let (mut c2, mut sv2) = tokio::io::duplex(4096);
        let t2 = tokio::spawn(async move { s2.run(&mut sv2).await });
        let (r2, mut w2) = tokio::io::split(&mut c2);
        let mut l2 = BufReader::new(r2).lines();
        let _ = l2.next_line().await?;
        w2.write_all(b"USER alice\r\n").await?;
        let _ = l2.next_line().await?;
        w2.write_all(b"PASS secret\r\n").await?;
        assert!(l2
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("[IN-USE]"));
        w2.write_all(b"QUIT\r\n").await?;
        let _ = t2.await;

        // Session 1 marks DELE 1 and QUITs -> expunged
        w1.write_all(b"STAT\r\n").await?;
        assert!(l1
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK 1 "));
        w1.write_all(b"DELE 1\r\n").await?;
        assert!(l1.next_line().await?.unwrap_or_default().starts_with("+OK"));
        w1.write_all(b"QUIT\r\n").await?;
        assert!(l1.next_line().await?.unwrap_or_default().starts_with("+OK"));
        let _ = t1.await;

        assert!(repos
            .list_references("alice", &FolderId::inbox())
            .await?
            .is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn pop3_top_and_plaintext_auth_rejection() -> Result<(), Pop3Error> {
        let repos = Arc::new(MemRepos::default());
        let env = Envelope::new(
            ReversePath::Null,
            vec![ForwardPath::new(EmailAddress::parse("alice@example.org")?)],
            Hostname::parse("mx.example.com")?,
            100,
        )?;
        let mail = Mail::new(
            env,
            Message::from_bytes(Bytes::from_static(
                b"From: bob@example.org\r\nSubject: Top\r\n\r\nline1\r\nline2\r\nline3\r\n",
            )),
        );
        repos.store(&mail).await?;
        repos
            .append_reference("alice", &FolderId::inbox(), mail.id, FlagSet::new())
            .await?;

        let cfg = Pop3Config {
            hostname: "pop3.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(5),
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        };

        // Plaintext USER must be rejected when require_tls_for_auth = true
        let mut s_plain = Pop3Session::new(
            cfg.clone(),
            false,
            repos.clone(),
            repos.clone(),
            Arc::new(TestAuth),
            Pop3LockManager::new(),
        );
        let (mut cp, mut svp) = tokio::io::duplex(4096);
        let tp = tokio::spawn(async move { s_plain.run(&mut svp).await });
        let (rp, mut wp) = tokio::io::split(&mut cp);
        let mut lp = BufReader::new(rp).lines();
        let _ = lp.next_line().await?;
        wp.write_all(b"USER alice\r\n").await?;
        assert!(lp
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("[PRIVACYREQUIRED]"));
        wp.write_all(b"QUIT\r\n").await?;
        let _ = tp.await;

        // TLS session supports CAPA (TOP) and TOP 1 1 returns headers + 1 body line only
        let mut s_tls = Pop3Session::new(
            cfg,
            true,
            repos.clone(),
            repos,
            Arc::new(TestAuth),
            Pop3LockManager::new(),
        );
        let (mut ct, mut svt) = tokio::io::duplex(4096);
        let tt = tokio::spawn(async move { s_tls.run(&mut svt).await });
        let (rt, mut wt) = tokio::io::split(&mut ct);
        let mut lt = BufReader::new(rt).lines();
        let _ = lt.next_line().await?;
        wt.write_all(b"CAPA\r\n").await?;
        let mut capa = String::new();
        loop {
            let l = lt.next_line().await?.unwrap_or_default();
            if l == "." {
                break;
            }
            capa.push_str(&l);
            capa.push(' ');
        }
        assert!(capa.contains("TOP"));

        wt.write_all(b"USER alice\r\n").await?;
        let _ = lt.next_line().await?;
        wt.write_all(b"PASS secret\r\n").await?;
        let _ = lt.next_line().await?;
        wt.write_all(b"TOP 1 1\r\n").await?;
        assert!(lt.next_line().await?.unwrap_or_default().starts_with("+OK"));
        let mut top_lines = Vec::new();
        loop {
            let l = lt.next_line().await?.unwrap_or_default();
            if l == "." {
                break;
            }
            top_lines.push(l);
        }
        assert!(top_lines.iter().any(|l| l == "line1"));
        assert!(!top_lines.iter().any(|l| l == "line2"));

        wt.write_all(b"QUIT\r\n").await?;
        let _ = lt.next_line().await?;
        let _ = tt.await;
        Ok(())
    }

    #[tokio::test]
    async fn pop3_throttles_failed_logins_and_lowercases_user() -> Result<(), Pop3Error> {
        let repos = Arc::new(MemRepos::default());
        let throttle = meghaduta_security::LoginThrottle::new(2, Duration::from_secs(60));
        let cfg = Pop3Config {
            hostname: "pop3.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(5),
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        };
        let mut session = Pop3Session::new(
            cfg,
            true,
            repos.clone(),
            repos,
            Arc::new(TestAuth),
            Pop3LockManager::new(),
        )
        .with_login_throttle(throttle.clone());

        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });
        let (r, mut w) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(r).lines();
        let _ = lines.next_line().await?;
        w.write_all(b"USER ALICE\r\n").await?;
        let _ = lines.next_line().await?;
        w.write_all(b"PASS wrong1\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("[AUTH]"));
        w.write_all(b"PASS wrong2\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("[AUTH]"));
        w.write_all(b"PASS secret\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .contains("Too many failed attempts"));
        assert!(throttle.is_locked("alice"));
        w.write_all(b"QUIT\r\n").await?;
        let _ = server_task.await;
        Ok(())
    }
}
