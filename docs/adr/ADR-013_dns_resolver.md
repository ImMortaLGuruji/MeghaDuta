# ADR-013 - Hickory DNS as Asynchronous DNS & MX Resolver

## Status

**Accepted**

---

## Context

A modern Mail Transfer Agent relies continuously on the Domain Name System (DNS) for transport routing and security:

- **Inbound Verification:** Querying SPF TXT records (RFC 7208), fetching DKIM public key TXT records (RFC 6376), checking DMARC policy TXT records (RFC 7489), and verifying Forward-Confirmed Reverse DNS (FCrDNS / PTR records).
- **Outbound Delivery:** Resolving destination MX records, sorting them by numeric preference, and resolving fallback A / AAAA records.

In an asynchronous runtime (Tokio), DNS resolution presents two critical technical hurdles:

1. **Blocking I/O:** Standard library resolution (`std::net::ToSocketAddrs`) delegates to the operating system's synchronous `getaddrinfo(3)` call. Executing blocking network I/O inside async worker threads starves Tokio runtime reactors and triggers severe latency spikes.
2. **Missing Record Types:** Standard library DNS primitives only support hostname-to-IP resolution; they cannot query MX, TXT, or PTR records, which are mandatory for email transport.

---

## Decision

**Adopt `hickory-resolver` (formerly `trust-dns-resolver`) as the standard asynchronous DNS resolver engine, implementing the `DnsResolver` domain port trait (defined in `meghaduta-domain`) within the Layer 5 adapter `meghaduta-dns-hickory`.**

---

## Rationale & Alternatives

| DNS Resolver                      | Evaluation                                                                                                                                                          | Decision     |
| :-------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :----------- |
| **`hickory-resolver`**            | Native Tokio asynchronous resolver; full support for MX, TXT, A, AAAA, PTR, and SRV records; support for DNSSEC validation; pure Rust with zero C-FFI dependencies. | **Accepted** |
| **Standard Library (`std::net`)** | Synchronous blocking calls; lacks support for MX and TXT records required for email routing and cryptographic authentication.                                       | Rejected     |
| **`c-ares` (via Rust bindings)**  | Asynchronous, but requires compiling and linking a legacy C library; complicates cross-compilation and introduces C FFI risks.                                      | Rejected     |
| **Custom Raw UDP/TCP Client**     | Writing a bespoke DNS parser distracts from the project's primary email focus and increases the risk of subtle DNS parsing vulnerabilities.                         | Rejected     |

---

## Consequences & References

### Positive

- **Non-Blocking In-Band Validation:** Inbound SPF, DKIM, and DMARC checks execute concurrently without blocking Tokio worker threads.
- **Port/Adapter Decoupling:** Domain logic and SMTP/delivery engines interact strictly with the `DnsResolver` trait defined in `meghaduta-domain`, enabling deterministic unit testing via mock resolvers (`MockDnsResolver`) without depending on Layer 5.
- **DNSSEC Readiness:** `hickory-resolver` supports DNSSEC cryptographic validation, providing a path forward for DANE (RFC 7672) verification in future roadmap phases.

### Constraints

- External DNS timeouts must be strictly bounded (e.g., 5 seconds) to prevent slow upstream nameservers from stalling inbound SMTP transactions.
- Inbound DNS responses must be cached with respect to TTL to minimize redundant upstream network round-trips.
- **Implementation Note (v0.2.0):** `meghaduta-dns-hickory::HickoryDnsResolver` implements `DnsResolver` with a 5-second `tokio::time::timeout` and DNSSEC validation enabled (`opts.validate = true`). In `v0.2.0`, `SpfProcessor` performs recursive `include:`/`a`/`mx`/`redirect=` evaluation within the RFC 7208 10-lookup / 2-void-lookup budgets, and `RingDkimVerifier` performs RSA-SHA256 & Ed25519 DKIM signature and SHA-256 `bh=` verification.

### Cross-References

- [System Architecture §10.1 (Two-Phase Ingress Execution Model)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §17 (Network Architecture)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Crate Architecture §4 (meghaduta-dns-hickory)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- [Understanding Email §1 & §3 (MX Records & Address Resolution)](../handbook/part1_foundations/ch01_anatomy_of_internet_email.md)
