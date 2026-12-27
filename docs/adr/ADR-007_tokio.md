# ADR-007 - Tokio as Async Runtime

## Status

**Accepted**

---

## Context

MeghaDūta must handle high-throughput concurrent I/O across heterogeneous protocols - SMTP, IMAP, and POP3 - with potentially hundreds of concurrent active connections. In Rust, asynchronous network I/O requires a runtime to multiplex events and schedule tasks.

Rust intentionally omits a built-in async runtime from its standard library. A foundational runtime dependency must be selected.

---

## Decision

**Adopt Tokio as the standard asynchronous runtime across the MeghaDūta workspace.**

---

## Rationale & Alternatives

| Runtime Option                                  | Evaluation                                                                                                                                                                   | Decision     |
| :---------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **Tokio**                                       | Industry-standard work-stealing reactor with extensive production validation. First-class compatibility with networking ecosystem (`rustls`, `hickory-resolver`, `tracing`). | **Accepted** |
| **async-std**                                   | API mirrors standard library, but has smaller ecosystem adoption and requires translation layers to interface with Tokio-native networking libraries.                        | Rejected     |
| **smol**                                        | Minimalist embeddable runtime; lacks out-of-the-box integrations for TLS, high-throughput DNS, and distributed tracing.                                                      | Rejected     |
| **Direct OS primitives (`epoll` / `io_uring`)** | Maximizes raw kernel performance, but the prohibitive development and maintenance burden detracts from the project's educational focus on mail systems architecture.         | Rejected     |

---

## Consequences & References

### Positive

- Unified asynchronous primitives (`TcpListener`, `TcpStream`, channels, cancellation tokens).
- First-class support across the Rust server ecosystem.
- Simplified asynchronous testing via `#[tokio::test]`.
- Work-stealing scheduler prevents thread starvation during mixed I/O and cryptographic workloads.

### Negative & Constraints

- Compile-time overhead from runtime dependencies.
- Library crates MUST NOT instantiate their own runtime; the runtime is constructed exclusively at the Application composition roots (`smtpd`, `imapd`, `pop3d`, `worker`).

### Cross-References

- [System Architecture §2 (Architectural Philosophy)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §17 (Network Architecture)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §24 (Architectural Decision Records)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
