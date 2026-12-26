# meghaduta-delivery

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-delivery/`  
**Status:** Implemented (plain TCP relay; outbound STARTTLS planned)

Outbound MX planner with SSRF/self-MX loop prevention, dot-stuffed SMTP client relay engine, exponential backoff retries, and RFC 3464 `multipart/report` DSN generator.

---

## Responsibility & Public API

**Primary exports / interface:** `DeliveryService`, `DeliveryPlanner`, `DeliveryTarget`, `OutboundRelayEngine`, `RelayOutcome`, `DsnGenerator`, `dot_stuff`, `is_routable_ip`, `is_self_mx`, `DeliveryError`

See `src/` for full rustdoc documentation and the companion guide: [docs/deep_dives/01_rfc5322_and_smtp_reference.md](../../docs/deep_dives/01_rfc5322_and_smtp_reference.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `bytes`, `chrono`, `tracing`, `uuid`, `meghaduta-domain`, `meghaduta-networking`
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
- **Full Crate Architecture:** [`docs/04_crates.md`](../../docs/04_crates.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
