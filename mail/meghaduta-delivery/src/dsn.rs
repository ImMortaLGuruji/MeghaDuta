//! RFC 3464 Non-Delivery Report (DSN / Bounce) generator.

use bytes::Bytes;
use meghaduta_domain::{
    Delivery, DomainError, EmailAddress, Envelope, ForwardPath, Hostname, Mail, Message,
    ReversePath,
};

/// Generates RFC 3464 Non-Delivery Report (DSN) bounce messages for permanent failures.
#[derive(Debug, Clone)]
pub struct DsnGenerator {
    local_hostname: Hostname,
    postmaster: EmailAddress,
}

impl DsnGenerator {
    /// Creates a new [`DsnGenerator`] using `postmaster@<local_hostname>`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if constructing the postmaster address fails.
    pub fn new(local_hostname: Hostname) -> Result<Self, DomainError> {
        let postmaster = EmailAddress::parse(&format!("postmaster@{local_hostname}"))?;
        Ok(Self {
            local_hostname,
            postmaster,
        })
    }

    /// Builds an RFC 3464 `multipart/report` bounce [`Mail`] addressed to
    /// `original_sender` with `ReversePath::Null` (`<>`) and `Auto-Submitted: auto-replied`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if envelope construction fails.
    pub fn build_dsn(
        &self,
        original_sender: &EmailAddress,
        failed_delivery: &Delivery,
        reason: &str,
    ) -> Result<Mail, DomainError> {
        let envelope = Envelope::new(
            ReversePath::Null,
            vec![ForwardPath::new(original_sender.clone())],
            self.local_hostname.clone(),
            1,
        )?;

        let date = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc2822)
            .unwrap_or_else(|_| "Thu, 01 Jan 1970 00:00:00 +0000".to_string());
        let msg_id = uuid::Uuid::now_v7();
        let boundary = format!("----=_DSN_{msg_id}");
        let status_code = extract_enhanced_status(reason).unwrap_or("5.0.0");

        let body = format!(
            "From: Mail Delivery System <{}>\r\n\
             To: <{}>\r\n\
             Date: {date}\r\n\
             Message-ID: <dsn-{msg_id}@{}>\r\n\
             Subject: Undelivered Mail Returned to Sender\r\n\
             Auto-Submitted: auto-replied\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/report; report-type=delivery-status; boundary=\"{boundary}\"\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: 7bit\r\n\
             \r\n\
             This is the MeghaDuta mail delivery system at {}.\r\n\
             \r\n\
             Your message (MailId: {}) could not be delivered to <{}>.\r\n\
             Diagnostic: {}\r\n\
             \r\n\
             --{boundary}\r\n\
             Content-Type: message/delivery-status\r\n\
             \r\n\
             Reporting-MTA: dns; {}\r\n\
             Arrival-Date: {date}\r\n\
             \r\n\
             Final-Recipient: rfc822; {}\r\n\
             Action: failed\r\n\
             Status: {status_code}\r\n\
             Diagnostic-Code: smtp; {}\r\n\
             \r\n\
             --{boundary}--\r\n",
            self.postmaster,
            original_sender,
            self.local_hostname,
            self.local_hostname,
            failed_delivery.mail_id,
            failed_delivery.recipient,
            reason,
            self.local_hostname,
            failed_delivery.recipient,
            reason
        );

        Ok(Mail::new(envelope, Message::from_bytes(Bytes::from(body))))
    }
}

fn extract_enhanced_status(reason: &str) -> Option<&str> {
    reason.split_whitespace().find(|tok| {
        let mut parts = tok.split('.');
        matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None)
                if a.len() == 1
                    && a.bytes().all(|x| matches!(x, b'2' | b'4' | b'5'))
                    && !b.is_empty()
                    && b.bytes().all(|x| x.is_ascii_digit())
                    && !c.is_empty()
                    && c.bytes().all(|x| x.is_ascii_digit())
        )
    })
}
