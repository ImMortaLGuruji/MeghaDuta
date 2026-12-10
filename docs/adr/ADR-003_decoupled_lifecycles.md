# ADR-003 - Decoupled Domain Lifecycles vs Monolithic Aggregate

## Status

**Accepted**

---

## Context

In traditional mail server designs, email state is frequently consolidated into a single monolithic data model (e.g., an all-encompassing `Message` or `Mail` record). This monolithic aggregate combines the raw RFC 5322 payload, transport envelope, mailbox folder assignments, read/flag status, analytical security scores, outbound retry counts, and search tokens into a single mutable entity.

This monolithic approach introduces critical architectural failure modes:

1. **DKIM Invalidation:** In-place mutation of headers or bodies (e.g., injecting analytical headers or rewriting flags) alters message octets, breaking cryptographic DKIM signatures and non-repudiation.
2. **Storage Inefficiency & Duplication:** When a message is delivered to multiple local recipients or organized into multiple folders, duplicating the entire message body wastes disk space and I/O bandwidth.
3. **Lock Contention:** Concurrent operations - such as an IMAP client toggling a `\Seen` flag while an outbound worker updates delivery retry counts - cause lock contention and transaction race conditions across unrelated concerns.
4. **Lifecycle Mismatch:** Outbound delivery jobs have an ephemeral retry lifecycle that terminates upon delivery or bounce, whereas stored mail content is permanent and immutable.

---

## Decision

**Reject the monolithic aggregate anti-pattern. Decouple email state into five independent, distinct lifecycles governed by dedicated repository contracts:**

```
+-------------------------------------------------------------------------+
| FIVE DECOUPLED DOMAIN LIFECYCLES                                        |
|                                                                         |
|  1. Mail: Immutable message content and transport envelope.            |
|  2. Mailbox: User-visible organization and mutable flag state.          |
|  3. Metadata: Derived analytical state produced by pipeline processing. |
|  4. Delivery: Outbound transmission lifecycle and retry schedules.      |
|  5. Search: Rebuildable derived index projection.                       |
+-------------------------------------------------------------------------+
```

1. **`Mail` (Immutable Message Content):** Represents the exact bytes accepted from the wire. Once committed to `MailRepository`, message payloads and envelopes are strictly read-only.
2. **`Mailbox` (Folder Reference & Mutable State):** Does not own message content; stores lightweight `MessageReference` records (`MailId`, folder-scoped IMAP `Uid`, and mutable `FlagSet`) managed via `MailboxRepository`.
3. **`Metadata` (Derived Observations):** Analytical state (SPF/DKIM/DMARC verdicts, spam scores, language tags) maintained with an independent lifecycle via `MetadataRepository`, without mutating raw message payloads.
4. **`Delivery` (Outbound Transmission):** Tracks recipient-specific outbound delivery attempts, exponential backoff schedules, and remote MX responses via `DeliveryRepository` (port trait defined in `meghaduta-domain`).
5. **`Search` (Derived Projection):** Non-authoritative, rebuildable inverted search index that can be completely re-indexed from canonical storage at any time.

---

## Rationale & Alternatives

| Approach                           | Evaluation                                                                                                                                                                                                              | Decision     |
| :--------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **Five Decoupled Lifecycles**      | Enforces payload immutability preserving cryptographic DKIM integrity; eliminates payload duplication across folders; isolates IMAP flag updates from delivery retries; enables clean multi-repository storage mapping. | **Accepted** |
| **Monolithic Aggregate**           | Direct in-place mutation of a single struct. Leads to DKIM signature corruption, high concurrency contention, and tight coupling between delivery tracking and storage.                                                 | Rejected     |
| **Document/Blob Store Everything** | Storing all message metadata and flags inside a single JSON/BSON document per message. Suffers from high write amplification whenever a flag is toggled.                                                                | Rejected     |

---

## Consequences & References

### Positive

- **Cryptographic Preservation:** Raw RFC 5322 payloads remain strictly untouched, guaranteeing DKIM signature validity.
- **Zero-Copy Multi-Filing:** Multiple `MessageReference` records in different folders can point to a single `MailId` without duplicating bytes on disk.
- **Independent Persistence Mapping:** In v0.1.0, `Mail`, `Mailbox`, and `Metadata` map to Maildir (`meghaduta-storage-maildir`), while `Delivery` maps to `FilesystemDeliveryRepository` (`meghaduta-storage-maildir`) under `$SPOOL_DIR/delivery/` (implementing the domain-defined `DeliveryRepository` port, isolated from `QueueStorage` / `FilesystemQueueStorage` under `$SPOOL_DIR/queue/`). In v0.2.0, `Mailbox` and `Metadata` seamlessly transition to SQLite without altering `Mail` storage.
- **Safe Concurrency:** Concurrently updating IMAP flags on a mailbox does not contend with background queue workers delivering outbound copies.

### Constraints

- Relational integrity between `MailId` and `MessageReference` must be maintained during message deletion (`expunge` logic must ensure all references are removed before unlinking payload bytes).
- System components must pass `Arc<Mail>` references rather than raw mutable structs.

### Cross-References

- [System Architecture §3 (Design Principles - Principles 1, 2, 7)](../03_architecture.md#3-design-principles)
- [System Architecture §11 (Component Overview & Decoupled Lifecycles)](../03_architecture.md#11-component-overview)
- [System Architecture §16 (Storage Architecture)](../03_architecture.md#16-storage-architecture)
- [Crate Architecture §3 (meghaduta-domain)](../04_crates.md#1-meghaduta-domain)
- [GLOSSARY.md (Normative Definitions for Mail, Mailbox, Metadata, Delivery)](../../GLOSSARY.md)
