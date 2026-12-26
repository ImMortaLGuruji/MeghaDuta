//! Canonical domain events emitted across MeghaDūta subsystems.

use serde::{Deserialize, Serialize};

use crate::{AuthVerdict, DeliveryId, FolderId, MailId};

/// Re-exported generic [`meghaduta_events::DomainEvent`] envelope.
pub type DomainEvent = meghaduta_events::DomainEvent<MailEventPayload>;

/// Immutable domain facts emitted onto `meghaduta-events::EventBus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MailEventPayload {
    /// An inbound or submitted message was accepted and persisted.
    MailAccepted {
        /// Canonical message identifier.
        mail_id: MailId,
    },
    /// SPF evaluation completed for a message.
    SpfVerified {
        /// Canonical message identifier.
        mail_id: MailId,
        /// SPF verdict.
        verdict: AuthVerdict,
    },
    /// DKIM verification completed for a message.
    DkimVerified {
        /// Canonical message identifier.
        mail_id: MailId,
        /// DKIM verdict.
        verdict: AuthVerdict,
    },
    /// DMARC policy evaluation completed for a message.
    DmarcEvaluated {
        /// Canonical message identifier.
        mail_id: MailId,
        /// DMARC verdict.
        verdict: AuthVerdict,
    },
    /// A message reference was stored in a user mailbox folder.
    MailStored {
        /// Recipient mailbox owner.
        user: String,
        /// Canonical message identifier.
        mail_id: MailId,
        /// Destination folder.
        folder: FolderId,
    },
    /// An outbound delivery attempt failed permanently or transiently.
    DeliveryFailed {
        /// Outbound delivery identifier.
        delivery_id: DeliveryId,
        /// Whether the failure is permanent (`true`) or transient (`false`).
        permanent: bool,
    },
}
