//! Core domain entities, five decoupled lifecycles, value objects, and repository port traits.
//!
//! `meghaduta-domain` sits at the heart of Layer 3 (Mail Platform). It contains
//! zero concrete I/O, SQL, or network socket types, enforcing:
//! - **"Parse, Don't Validate"** value objects ([`EmailAddress`], [`Hostname`], [`FolderId`]).
//! - **Five decoupled lifecycles** ([`Mail`], [`MessageReference`], [`MailMetadata`], [`Delivery`], Search).
//! - **Inward-depending repository ports** ([`MailRepository`], [`MailboxRepository`],
//!   [`MetadataRepository`], [`DeliveryRepository`], [`DnsResolver`]).

pub mod arc;
pub mod auth_processors;
pub mod auth_results;
pub mod delivery;
pub mod dkim_crypto;
pub mod dkim_signer;
pub mod dmarc_report;
pub mod error;
pub mod events;
pub mod ids;
pub mod mail;
pub mod mailbox;
pub mod metadata;
pub mod ports;
pub mod processor;
pub mod sieve;
pub mod value_objects;

pub use arc::{ArcChainValidation, ArcSealer, ArcValidationResult, ArcValidator};
pub use auth_processors::{organizational_domain, DkimProcessor, DmarcProcessor, SpfProcessor};
pub use auth_results::{prepend_auth_results, strip_forged_auth_results, AuthenticationResults};
pub use delivery::{Delivery, DeliveryStatus, RetryPolicy};
pub use dkim_crypto::RingDkimVerifier;
pub use dkim_signer::{sign_and_prepend_all, DkimAlgorithm, DkimSigner};
pub use dmarc_report::{
    build_forensic_report, DmarcAggregateRecord, DmarcAggregateReport, DmarcDisposition,
    DmarcObservation, DmarcReportCollector, DmarcReportRateLimiter,
};
pub use error::DomainError;
pub use events::{DomainEvent, MailEventPayload};
pub use ids::{DeliveryId, FolderId, MailId, Uid, UidValidity};
pub use mail::{Envelope, Mail, Message, DEFAULT_MAX_RECIPIENTS};
pub use mailbox::{Flag, FlagSet, FolderInfo, MessageReference};
pub use metadata::{AuthVerdict, MailMetadata};
pub use ports::{
    AttachmentBlobRef, BlobStore, DeliveryRepository, DnsResolver, MailRepository,
    MailboxLockRepository, MailboxRepository, MetadataRepository, MxRecord,
};
pub use processor::{MailProcessor, ProcessingContext, ProcessorOutcome, ProcessorOutput};
pub use sieve::{
    is_auto_reply_suppressed, parse_sieve, SieveAction, SieveAddressPart, SieveEvaluation,
    SieveMatch, SieveRule, SieveScript, SieveTest, VacationRecord, VacationTracker,
    MAX_SIEVE_DEPTH, MAX_SIEVE_REDIRECTS, MAX_SIEVE_RULES, MAX_SIEVE_SCRIPT_BYTES,
};
pub use value_objects::{
    EmailAddress, ForwardPath, Hostname, ReversePath, MAX_DOMAIN_LEN, MAX_LOCAL_PART_LEN,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn email_address_parse_enforces_rfc_bounds() -> Result<(), DomainError> {
        let addr = EmailAddress::parse("Alice.Example@Mail.MeghaDuta.DEV")?;
        assert_eq!(addr.local_part(), "Alice.Example");
        assert_eq!(addr.domain(), "mail.meghaduta.dev");
        assert_eq!(addr.to_string(), "Alice.Example@mail.meghaduta.dev");

        assert!(EmailAddress::parse("no-at-sign").is_err());
        assert!(EmailAddress::parse(".leading@example.com").is_err());
        assert!(EmailAddress::parse("a..b@example.com").is_err());
        assert!(EmailAddress::parse("bad\n@example.com").is_err());
        assert!(EmailAddress::parse(&format!("{}@example.com", "a".repeat(65))).is_err());

        // RFC 6532 SMTPUTF8 + IDNA punycode normalization
        let utf8 = EmailAddress::parse_smtputf8("josé@bücher.example")?;
        assert_eq!(utf8.local_part(), "josé");
        assert_eq!(utf8.domain(), "xn--bcher-kva.example");
        assert!(!utf8.is_mixed_script_homograph());

        // Mixed-script homograph heuristic (Latin 'a' + Cyrillic 'а' U+0430)
        let spoof = EmailAddress::parse_smtputf8("a\u{0430}dmin@example.com")?;
        assert!(spoof.is_mixed_script_homograph());
        Ok(())
    }

    #[test]
    fn identifiers_reject_path_traversal() -> Result<(), DomainError> {
        assert!(FolderId::parse("../etc").is_err());
        assert!(FolderId::parse("foo/bar").is_err());
        assert!(FolderId::parse("foo\\bar").is_err());
        assert!(FolderId::parse("foo\0bar").is_err());
        assert!(FolderId::parse(".hidden").is_err());

        let inbox = FolderId::parse("inbox")?;
        assert!(inbox.is_inbox());
        assert_eq!(inbox.as_str(), "INBOX");

        let id = MailId::new();
        let parsed = MailId::parse(&id.to_string())?;
        assert_eq!(parsed, id);
        assert!(MailId::parse("../bad").is_err());
        Ok(())
    }

    #[test]
    fn envelope_and_mail_enforce_invariants() -> Result<(), DomainError> {
        let ehlo = Hostname::parse("mx1.example.com")?;
        let rcpt = ForwardPath::new(EmailAddress::parse("bob@example.org")?);

        // Empty recipients rejected.
        assert!(Envelope::new(ReversePath::Null, vec![], ehlo.clone(), 100).is_err());

        // Over recipient cap rejected.
        assert!(Envelope::new(
            ReversePath::Null,
            vec![rcpt.clone(), rcpt.clone()],
            ehlo.clone(),
            1
        )
        .is_err());

        let env = Envelope::new(ReversePath::Null, vec![rcpt], ehlo, 100)?;
        let msg = Message::from_bytes(Bytes::from_static(b"Subject: Hi\r\n\r\nBody"));
        let mail = Mail::new(env, msg);
        assert_eq!(mail.message.size_bytes(), 19);
        Ok(())
    }

    #[test]
    fn retry_policy_backoff_caps_cleanly() {
        let policy = RetryPolicy {
            max_attempts: 10,
            initial_backoff_secs: 60,
            max_backoff_secs: 600,
        };
        assert_eq!(policy.backoff_for_attempt(1).as_secs(), 60);
        assert_eq!(policy.backoff_for_attempt(2).as_secs(), 120);
        assert_eq!(policy.backoff_for_attempt(3).as_secs(), 240);
        assert_eq!(policy.backoff_for_attempt(4).as_secs(), 480);
        assert_eq!(policy.backoff_for_attempt(5).as_secs(), 600);
    }
}
