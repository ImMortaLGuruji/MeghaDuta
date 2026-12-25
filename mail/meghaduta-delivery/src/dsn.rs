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

    /// Builds an RFC 3464 bounce [`Mail`] addressed to `original_sender` with `ReversePath::Null` (`<>`).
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

        let body = format!(
            "From: Mail Delivery System <{}>\r\n\
             To: <{}>\r\n\
             Subject: Undelivered Mail Returned to Sender\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             \r\n\
             This is the MeghaDuta mail delivery system at {}.\r\n\
             \r\n\
             Your message (MailId: {}) could not be delivered to <{}>.\r\n\
             Diagnostic: {}\r\n",
            self.postmaster,
            original_sender,
            self.local_hostname,
            failed_delivery.mail_id,
            failed_delivery.recipient,
            reason
        );

        Ok(Mail::new(envelope, Message::from_bytes(Bytes::from(body))))
    }
}
