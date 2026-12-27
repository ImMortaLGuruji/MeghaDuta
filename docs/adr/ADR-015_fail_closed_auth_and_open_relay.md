# ADR-015 - Fail-Closed Domain Authentication & Open-Relay Prevention

## Status

**Accepted (v0.1.0)**

---

## Context

Pre-release review of the v0.1.0 implementation uncovered two critical security defects in inbound SMTP processing:

1. **Unverified DKIM Passing DMARC:** `DkimProcessor` previously returned `AuthVerdict::Pass` whenever a `DKIM-Signature` header contained `d=`/`s=` tags and the sender's DNS TXT record published a key `p=` of length >= 160 characters - without performing header/body canonicalization, SHA-256 `bh=` digest comparison, or RSA/Ed25519 signature verification over `b=`. An attacker could forge any `DKIM-Signature` header and bypass DMARC `p=reject`.
2. **Port 25 Open Relay:** `SmtpSession` unconditionally accepted any `RCPT TO` domain on Port 25, and `worker` routed any recipient domain not matching `server.hostname` to outbound relay. This both created an open relay and misrouted legitimate mail for apex domains (e.g., `alice@example.com` when `hostname = "mx1.example.com"`).

---

## Decision

1. **Fail-Closed DKIM (`DkimSignatureVerifier` port):** `meghaduta-domain::DkimProcessor` MUST NEVER emit `AuthVerdict::Pass` without a real cryptographic verifier attached via `DkimProcessor::with_verifier(...)`. When unconfigured, it validates tag presence and key hygiene (rejecting `l=`, missing `b=`/`bh=`, and `<1024`-bit keys) and returns `AuthVerdict::TempError`.
2. **Explicit `server.local_domains`:** `meghaduta-config::ServerSection` declares `local_domains: Vec<String>`.
   - Unauthenticated Port 25 `RCPT TO` rejects any domain outside `local_domains` (and `server.hostname`) with `550 5.7.1 Relaying denied`.
   - `worker`'s `RouteRecipientsTask` uses the same `local_domains` list to distinguish local Maildir delivery from outbound relay.
3. **Fail-Closed Two-Phase Ingress:** If `IngressNotifier::on_mail_accepted` fails after `MailRepository::store`, `smtpd` performs best-effort `mail_repo.delete(&mail.id)` and returns `451 4.3.0 Temporary queue failure` instead of `250 OK`.

---

## Consequences

- Forged `DKIM-Signature` headers can no longer bypass DMARC `p=reject`.
- Port 25 cannot be abused as an open relay.
- Messages are never acknowledged with `250 OK` unless both payload and `ProcessingJob` are durably persisted.
- Follow-up milestone: **Completed in `v0.2.0`** via `meghaduta_domain::RingDkimVerifier` (`rsa-sha256` >= 2048-bit + `ed25519-sha256`), wired into `smtpd` via `DmarcProcessor::with_verifier`. `DkimProcessor::new` remains fail-closed when no verifier is attached.
