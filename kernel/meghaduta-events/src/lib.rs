//! In-process asynchronous Domain Event bus preserving causal tracing IDs.
//!
//! Governed by ADR-012:
//! - **Facts, Not Commands:** Events describe immutable past occurrences.
//! - **Observation, Not Control Flow:** The event bus MUST NOT drive primary
//!   mail processing; subscriber lag or absence never aborts publisher execution.

use std::fmt::Debug;

use async_trait::async_trait;
use time::OffsetDateTime;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Default bounded capacity of the in-process broadcast channel.
pub const DEFAULT_EVENT_BUS_CAPACITY: usize = 1024;

/// Errors returned when consuming or dispatching domain events.
#[derive(Debug, thiserror::Error)]
pub enum EventError {
    /// A subscriber lagged behind the broadcast buffer and missed events.
    #[error("event subscriber lagged by {skipped} events")]
    Lagged {
        /// Number of skipped events.
        skipped: u64,
    },

    /// The event bus channel has been closed.
    #[error("event bus channel closed")]
    Closed,

    /// A subscriber handler failed while processing an event.
    #[error("event subscriber handler failed: {0}")]
    HandlerFailed(String),
}

/// Immutable domain event envelope carrying causal tracing identifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainEvent<T> {
    /// Unique identifier for this specific event occurrence.
    pub event_id: Uuid,
    /// Distributed W3C/session trace identifier.
    pub trace_id: Uuid,
    /// End-to-end transaction correlation identifier (e.g., SMTP ingress session).
    pub correlation_id: Uuid,
    /// Identifier of the direct parent event that caused this event.
    pub causation_id: Uuid,
    /// UTC timestamp when the fact occurred.
    pub timestamp: OffsetDateTime,
    /// Immutable domain fact payload.
    pub payload: T,
}

impl<T> DomainEvent<T> {
    /// Creates a root [`DomainEvent`] where `causation_id` equals `event_id`.
    #[must_use]
    pub fn root(trace_id: Uuid, correlation_id: Uuid, payload: T) -> Self {
        let event_id = Uuid::now_v7();
        Self {
            event_id,
            trace_id,
            correlation_id,
            causation_id: event_id,
            timestamp: OffsetDateTime::now_utc(),
            payload,
        }
    }

    /// Creates a child [`DomainEvent`] inheriting `trace_id` and `correlation_id`
    /// and setting `causation_id` to `parent.event_id`.
    #[must_use]
    pub fn caused_by<P>(parent: &DomainEvent<P>, payload: T) -> Self {
        Self {
            event_id: Uuid::now_v7(),
            trace_id: parent.trace_id,
            correlation_id: parent.correlation_id,
            causation_id: parent.event_id,
            timestamp: OffsetDateTime::now_utc(),
            payload,
        }
    }
}

/// Asynchronous observer subscribing to immutable [`DomainEvent<T>`] facts.
#[async_trait]
pub trait EventSubscriber<T: Clone + Send + Sync + 'static>: Send + Sync {
    /// Handles a single observed domain event.
    ///
    /// # Errors
    ///
    /// Returns [`EventError`] if the subscriber could not process the event.
    async fn handle(&self, event: DomainEvent<T>) -> Result<(), EventError>;
}

/// In-process publish-subscribe bus backed by `tokio::sync::broadcast`.
#[derive(Debug, Clone)]
pub struct EventBus<T: Clone> {
    sender: broadcast::Sender<DomainEvent<T>>,
}

impl<T: Clone> EventBus<T> {
    /// Creates a new [`EventBus`] with [`DEFAULT_EVENT_BUS_CAPACITY`].
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_EVENT_BUS_CAPACITY)
    }

    /// Creates a new [`EventBus`] with an explicit bounded channel capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let bounded = capacity.max(1);
        let (sender, _) = broadcast::channel(bounded);
        Self { sender }
    }

    /// Publishes an immutable [`DomainEvent<T>`] to all active subscribers.
    ///
    /// Returns the number of active subscribers that received the event.
    /// Never fails or blocks even if zero subscribers are attached.
    pub fn publish(&self, event: DomainEvent<T>) -> usize {
        self.sender.send(event).unwrap_or(0)
    }

    /// Creates a new broadcast receiver subscribed to future events.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<DomainEvent<T>> {
        self.sender.subscribe()
    }
}

impl<T: Clone> Default for EventBus<T> {
    fn default() -> Self {
        Self::new()
    }
}

/// Receives the next [`DomainEvent<T>`] from a broadcast receiver, mapping
/// channel errors into [`EventError`].
///
/// # Errors
///
/// Returns [`EventError::Lagged`] if events were dropped due to slow consumption,
/// or [`EventError::Closed`] if the bus has been dropped.
pub async fn recv_event<T: Clone>(
    rx: &mut broadcast::Receiver<DomainEvent<T>>,
) -> Result<DomainEvent<T>, EventError> {
    rx.recv().await.map_err(|err| match err {
        broadcast::error::RecvError::Lagged(skipped) => EventError::Lagged { skipped },
        broadcast::error::RecvError::Closed => EventError::Closed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causal_chain_preserves_trace_and_correlation() {
        let trace = Uuid::now_v7();
        let corr = Uuid::now_v7();
        let root = DomainEvent::root(trace, corr, "MailAccepted");
        assert_eq!(root.causation_id, root.event_id);

        let child = DomainEvent::caused_by(&root, "MailStored");
        assert_eq!(child.trace_id, trace);
        assert_eq!(child.correlation_id, corr);
        assert_eq!(child.causation_id, root.event_id);
        assert_ne!(child.event_id, root.event_id);
    }

    #[tokio::test]
    async fn publisher_succeeds_with_zero_or_lagged_subscribers() -> Result<(), EventError> {
        let bus = EventBus::with_capacity(2);
        let trace = Uuid::now_v7();
        let corr = Uuid::now_v7();

        // Zero subscribers: publish returns 0 and does not fail.
        assert_eq!(bus.publish(DomainEvent::root(trace, corr, 1)), 0);

        let mut rx = bus.subscribe();
        assert_eq!(bus.publish(DomainEvent::root(trace, corr, 2)), 1);
        assert_eq!(bus.publish(DomainEvent::root(trace, corr, 3)), 1);
        assert_eq!(bus.publish(DomainEvent::root(trace, corr, 4)), 1);

        // Slow subscriber lagged on capacity 2.
        assert!(matches!(
            recv_event(&mut rx).await,
            Err(EventError::Lagged { skipped: 1 })
        ));
        let next = recv_event(&mut rx).await?;
        assert_eq!(next.payload, 3);
        Ok(())
    }
}
