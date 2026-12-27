# ADR-014 - Strongly Typed Error Architecture with thiserror and anyhow

## Status

**Accepted**

---

## Context

In an RFC-compliant mail system, error handling directly governs protocol behavior and message reliability:

- Transient errors (e.g., remote MTA temporary 4xx response, temporary DNS failure, full disk) must trigger exponential backoff retry scheduling.
- Permanent errors (e.g., remote MTA 5xx rejection, invalid recipient syntax, DMARC hard reject) must terminate delivery and generate Non-Delivery Reports (NDRs).
- Protocol errors must map cleanly to RFC 5321 enhanced status codes (e.g., `550 5.7.1`).

Using unstructured errors (untyped strings or dynamic trait objects like `Box<dyn Error>`) in library crates creates critical defects:

- Callers cannot programmatically match on error variants to make routing or retry decisions.
- Error causality is lost, obscuring whether an error is retryable or fatal.
- Contextual information is lost across async boundaries.

Conversely, hand-writing `std::fmt::Display` and `std::error::Error` boilerplate for hundreds of error variants across 27 crates introduces significant boilerplate and maintenance overhead.

---

## Decision

**Establish a strict architectural division between error definitions in library/domain crates and error reporting in application binaries:**

1. **Library and Domain Crates (`kernel/`, `mail/`, `protocols/`, `infrastructure/`):**
   - MUST define strongly typed, domain-specific error enums using the `thiserror` derive macro.
   - MUST NOT use `anyhow` or dynamic trait objects (`Box<dyn Error>`).
   - MUST implement `std::error::Error` for all error types.
   - Every error variant MUST clearly distinguish whether it represents a transient (retryable) or permanent failure.
2. **Application Binaries (`apps/*`):**
   - MAY use `anyhow::Result` at top-level `main()` entry points to attach operational context (`.context("Failed to bind port 25")`) and capture backtraces for operator diagnosis.

```rust
// Library / Domain crate error example:
#[derive(Debug, thiserror::Error)]
pub enum SmtpError {
    #[error("Client line exceeded maximum RFC 5321 length of 1000 octets")]
    LineTooLong,
    #[error("Protocol syntax violation: bare LF encountered without preceding CR")]
    BareLfNotAllowed,
    #[error("I/O error during socket stream: {0}")]
    Io(#[from] std::io::Error),
    #[error("In-band policy rejection: {code} {enhanced_status} {message}")]
    PolicyRejected {
        code: u16,
        enhanced_status: &'static str,
        message: String,
    },
}
```

---

## Rationale & Alternatives

| Error Strategy                                        | Evaluation                                                                                                                                                                      | Decision     |
| :---------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :----------- |
| **`thiserror` for Libraries / `anyhow` for Binaries** | Industry-standard idiomatic Rust; compile-time exhaustive matching for domain logic; zero-boilerplate enum derivations; rich contextual error chains at application roots.      | **Accepted** |
| **`anyhow` Everywhere**                               | Erases error types into dynamic heap-allocated trait objects. Prevents queue workers and SMTP state machines from matching on error causes (e.g., distinguishing 4xx from 5xx). | Rejected     |
| **Hand-Crafted Error Boilerplate**                    | Massive maintenance burden across 27 crates; prone to inconsistent formatting and missing error causes.                                                                         | Rejected     |
| **Untyped String Errors (`Result<T, String>`)**       | Primitive obsession; fragile string matching; forbidden by project engineering standards.                                                                                       | Rejected     |

---

## Consequences & References

### Positive

- **Deterministic Protocol Responses:** SMTP state machines can cleanly map `SmtpError::PolicyRejected` to wire responses without string parsing.
- **Automated Retry Classification:** Queue and delivery workers can inspect error enums to differentiate transient network drops from permanent policy bounces.
- **Zero Library Panics:** Forces exhaustive handling of all failure modes at compile time.

### Constraints

- Every new error variant must include a descriptive, actionable format string in its `#[error("...")]` attribute.
- Error enums must not leak internal implementation details of lower layers across domain boundaries (e.g., mapping storage I/O into a domain-level `StorageError`).

### Cross-References

- [System Architecture §3 (Design Principles - Principle 6)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §24 (Architectural Decision Records)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Implementation Guide §1.1 (Error Handling Architecture)](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md)
- [Crate Architecture §1.1 (Crate Conventions)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
