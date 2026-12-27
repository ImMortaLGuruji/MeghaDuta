# ADR-012 - In-Process Domain Event Bus via tokio::sync::broadcast

## Status

**Accepted**

---

## Context

As messages move through MeghaDūta, secondary subsystems need notification of state changes:

- An IMAP daemon must notify active `IDLE` client connections when a new message is committed to a folder (`MailStored`).
- A telemetry subsystem must record email authentication outcomes (`SpfVerified`, `DkimVerified`, `DmarcEvaluated`).
- A search indexing worker must enqueue an index update task (`MailIndexed`).

Tightly coupling these observers directly into the core SMTP ingress or storage pipelines creates brittle temporal coupling and violates the Single Responsibility Principle.

Conversely, relying on an in-memory event bus to drive the primary mail delivery pipeline introduces critical risks: if the server restarts while an in-memory event is pending, the message processing job is permanently lost. Additionally, introducing an external message broker (RabbitMQ, Kafka, Redis) introduces prohibitive operational overhead for a self-contained, educational server.

---

## Decision

**Implement an in-process, asynchronous publish-subscribe Domain Event Bus (`meghaduta-events`) backed by Tokio broadcast channels (`tokio::sync::broadcast`), governed by two strict architectural invariants:**

1. **Facts, Not Commands:** Domain events represent immutable facts that have already occurred (`MailAccepted`, `MailStored`, `DeliveryFailed`). They describe past occurrences; they cannot be rejected or cancelled.
2. **Observation, Not Control Flow:** The Event Bus is strictly an observation and notification mechanism for completed state transitions. It is **explicitly forbidden** from driving primary mail-processing control flow. Primary mail processing is authoritatively driven by the durable Queue Service (`meghaduta-queue`) and Sequential/DAG Executor (`meghaduta-scheduler`).

---

## Rationale & Alternatives

| Approach                                                   | Evaluation                                                                                                                                                                      | Decision                            |
| :--------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :---------------------------------- |
| **In-Process Tokio Broadcast Channel**                     | Zero external infrastructure dependencies; asynchronous non-blocking dispatch; type-safe event subscriptions; lightweight memory footprint; ideal for in-process notifications. | **Accepted**                        |
| **Direct Synchronous Method Calls**                        | Tightly couples protocol daemons to search indexers, telemetry, and IMAP notification actors. Violates separation of concerns.                                                  | Rejected                            |
| **External Distributed Message Broker (Kafka / RabbitMQ)** | Guarantees durable cross-node event streaming, but adds prohibitive deployment complexity and operational friction for an educational single-node v0.1.0 MVP.                   | Deferred to future clustered phases |

---

## Consequences & References

### Positive

- **Decoupled Observability:** Protocol daemons and storage engines emit domain events without knowing what subscribers exist.
- **Traceability:** Every event carries a `trace_id`, `correlation_id`, and `causation_id`, enabling complete causal graph reconstruction during distributed debugging.
- **Safety Against Crash Loss:** Because primary mail delivery relies on durable disk spools rather than the in-memory event bus, dropping broadcast events during an abrupt crash cannot cause message loss.

### Constraints

- The in-memory broadcast channel has a bounded capacity. Slow subscribers that fail to consume events in time will encounter `RecvError::Lagged`, missing real-time notifications.
- The Event Bus is strictly **in-process** (`tokio::sync::broadcast`) and must not be assumed to provide persistence or cross-process/distributed delivery in v0.1.0. When daemons run as separate OS processes (Deployment Model 2), `imapd` detects new deliveries via OS filesystem notifications (`notify`/polling on `$MAILDIR/new/`) or local IPC rather than the in-process Event Bus.

### Cross-References

- [System Architecture §14 (Inter-Service Communication)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §20 (Logging & Observability)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Crate Architecture §3 (meghaduta-events)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- [GLOSSARY.md (Normative Definitions for Domain Event, Causation ID, Correlation ID)](../../GLOSSARY.md)
