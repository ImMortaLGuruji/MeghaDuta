# ADR-016 - RFC 3464 DSN Generation & Cross-Process Notification Boundaries

## Status

**Accepted (v0.1.0)**

---

## Context

Pre-release review of the v0.1.0 implementation identified three reliability gaps across outbound bounces and multi-daemon access:

1. **Non-RFC-3464 & Orphaned Bounces:** `DsnGenerator` emitted a plain `text/plain` message missing `multipart/report`, `message/delivery-status`, `Date:`, `Message-ID:`, and `Auto-Submitted: auto-replied`, and `DeliveryService::mark_permanent_failure` stored the bounce in `MailRepository` without scheduling a `Delivery` record.
2. **IPv4-Mapped IPv6 SSRF Bypass:** `is_routable_ipv6` did not inspect `::ffff:0:0/96` addresses such as `::ffff:127.0.0.1` or `::ffff:169.254.169.254`.
3. **Cross-User IMAP `IDLE` Leak & Closed-Bus Busy Loop:** `MailEventPayload::MailStored` lacked a `user` field, waking every user idling on `INBOX`, and `EventError::Closed` did not exit the `IDLE` loop.

---

## Decision

1. **RFC 3464 DSNs + Bounce Scheduling:** `DsnGenerator::build_dsn` emits a valid `multipart/report; report-type=delivery-status` message containing both a human-readable `text/plain` part and a machine-readable `message/delivery-status` part, with `ReversePath::Null` (`<>`) and `Auto-Submitted: auto-replied`. `DeliveryService::mark_permanent_failure` schedules a `Delivery` record for the bounce so it is actually transmitted (and avoids bounce loops because its envelope sender is `<>`).
2. **IPv4-Mapped IPv6 Unwrapping:** `ssrf::is_routable_ipv6` calls `ip.to_ipv4_mapped()` and delegates to `is_routable_ipv4`.
3. **User-Scoped `MailStored` Event:** `MailEventPayload::MailStored` carries `user: String`. `ImapSession::handle_idle` filters on both `user` and `folder`, resyncs counts on `Lagged`, and terminates `IDLE` cleanly on `Closed`.
4. **Cross-Process Note (`v0.2.0` update):** Because `EventBus` is strictly in-process (`ADR-012`), `ImapSession::handle_idle` now also polls the `(count, max_uid)` watermark every `2s` (configurable via `.with_idle_poll_interval`) to wake clients on deliveries committed by separate `worker` processes.
