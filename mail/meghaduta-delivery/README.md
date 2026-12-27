# meghaduta-delivery

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-delivery/`  
**Status:** Implemented (plain TCP relay; outbound STARTTLS planned)

Outbound MX planner with SSRF/self-MX loop prevention, dot-stuffed SMTP client relay engine, exponential backoff retries, and RFC 3464 `multipart/report` DSN generator.

---

## Responsibility & Public API

**Primary exports / interface:** `DeliveryService`, `DeliveryPlanner`, `DeliveryTarget`, `OutboundRelayEngine`, `RelayOutcome`, `DsnGenerator`, `dot_stuff`, `is_routable_ip`, `is_self_mx`, `DeliveryError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 03 - Message Format & SMTP](../../docs/handbook/part2_protocols/ch03_message_format_and_smtp.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `bytes`, `time`, `tracing`, `uuid`, `meghaduta-domain`, `meghaduta-networking`
- **MUST NOT depend on:** `meghaduta-queue`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Blocks loopback, RFC 1918, link-local, CGNAT, multicast, ULA, and IPv4-mapped IPv6 targets.
- Generated RFC 3464 DSNs use `ReversePath::Null` (`<>`), `Auto-Submitted: auto-replied`, and are scheduled in `DeliveryRepository`.
- Tries remaining MX addresses/targets on transient `4xx` before deferring.

---

## Testing

```sh
cargo test -p meghaduta-delivery
```

---

## RFC & Architecture References

- **RFCs:** RFC 5321 §4.5.2/§5.1, RFC 3464, RFC 3834
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
