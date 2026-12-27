# meghaduta-domain

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-domain/`  
**Status:** Implemented (`RingDkimVerifier` RSA-SHA256 & Ed25519 + recursive SPF)

Canonical entities for the five decoupled lifecycles (`Mail`, `MessageReference`, `MailMetadata`, `Delivery`, Search), "Parse, Don't Validate" value objects, repository/DNS ports, and SPF/DKIM/DMARC processors.

---

## Responsibility & Public API

**Primary exports / interface:** `Mail`, `Envelope`, `Message`, `MailId`, `DeliveryId`, `FolderId`, `Uid`, `UidValidity`, `EmailAddress`, `Hostname`, `ReversePath`, `ForwardPath`, `Flag`, `FlagSet`, `MessageReference`, `MailMetadata`, `AuthVerdict`, `Delivery`, `DeliveryStatus`, `RetryPolicy`, `AttachmentBlobRef`, `BlobStore`, `MailRepository`, `MailboxRepository`, `MailboxLockRepository`, `MetadataRepository`, `DeliveryRepository`, `DnsResolver`, `MailProcessor`, `DkimSignatureVerifier`, `RingDkimVerifier`, `SpfProcessor`, `DkimProcessor`, `DmarcProcessor`, `extract_header`, `DomainError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 08 - SPF, DKIM, DMARC & ARC](../../docs/handbook/part3_security/ch08_spf_dkim_dmarc_and_arc.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `bytes`, `serde`, `uuid`, `time`, `ring`, `meghaduta-events`
- **MUST NOT depend on:** `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Raw `Mail` bytes are immutable (`bytes::Bytes`).
- IDs reject `/`, `\`, `..`, `\0`, and control characters.
- `DkimProcessor` fails closed (`TempError`, never `Pass`) when no `DkimSignatureVerifier` is attached (ADR-015).

---

## Testing

```sh
cargo test -p meghaduta-domain
```

---

## RFC & Architecture References

- **RFCs:** RFC 5321, RFC 5322, RFC 7208, RFC 6376, RFC 7489, RFC 8301, RFC 8463
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
