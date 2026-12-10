# ADR-001 - Rust as Primary Systems Programming Language

## Status

**Accepted**

---

## Context

MeghaDūta is an educational, standards-oriented, functional Internet email server. Mail servers are exposed to the public Internet, process untrusted heterogeneous text and binary data, and must maintain 24/7 uptime without memory corruption or service degradation.

Historically, major Internet Mail Transfer Agents (MTAs) such as Sendmail, Postfix, and Exim were authored in C. While performant, C mail servers have suffered decades of critical security vulnerabilities:

- Remote code execution (RCE) via heap buffer overflows in string formatting and header parsing.
- Use-after-free and double-free flaws during session teardown and signal handling.
- Memory corruption in complex, recursive MIME parsers and Base64/Quoted-Printable decoders.
- Concurrency bugs when multi-processing or multi-threading access shared spool files.

A programming language must be chosen that provides the performance and low-level control required for systems networking while offering robust guarantees against common classes of software defects.

---

## Decision

**Adopt Rust (Edition 2021, 1.80+) as the universal implementation language across the entire MeghaDūta workspace.**

---

## Rationale & Alternatives

| Language Option | Strengths & Tradeoffs                                                                                                                                                                                                                                                             | Decision     |
| :-------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **Rust**        | Compile-time memory safety without a garbage collector; affine type system eliminating use-after-free and data races; zero-cost concurrency via `Send` and `Sync`; expressive algebraic data types (`enum`, `Result<T, E>`); rich async networking ecosystem (`tokio`, `rustls`). | **Accepted** |
| **C / C++**     | Maximum raw speed and legacy standard library integration. Rejected due to the absence of memory safety invariants, leading to persistent buffer overflow vulnerabilities in network parsers.                                                                                     | Rejected     |
| **Go**          | Fast compilation and built-in lightweight goroutines. Rejected due to non-deterministic Garbage Collection (GC) pauses during multi-megabyte message ingestion, lack of affine types/ownership semantics, and runtime panics on `nil` pointer dereferences.                       | Rejected     |
| **Java / C#**   | Robust ecosystems and type systems. Rejected due to heavy runtime footprints, garbage collection overhead, and lack of deterministic OS resource control (e.g., precise POSIX `fsync` control).                                                                                   | Rejected     |

---

## Consequences & References

### Positive

- **Memory Safety by Construction:** Eliminates buffer overflows, dangling pointers, and data races at compile time.
- **Predictable Footprint:** No garbage collector pauses or unbounded memory inflation during high-volume or large-attachment processing.
- **Exhaustive Error Modeling:** The algebraic `Result<T, E>` pattern forces explicit handling of I/O failures, DNS timeouts, and protocol violations.
- **Deterministic Resource Cleanup:** RAII (`Drop`) automatically closes sockets and file descriptors, preventing resource exhaustion attacks.

### Negative & Constraints

- **Steeper Learning Curve:** Borrow checker rules and lifetime annotations introduce cognitive overhead for new contributors.
- **Compilation Latency:** Compile times are longer than in C or Go, necessitating strict modularization into a 27-crate workspace.
- **Safe Rust Invariant:** 100% safe Rust is mandated across all domain, protocol, and storage crates. Any unavoidable `unsafe` (e.g., low-level POSIX flags) must be strictly isolated with a `// SAFETY:` rationale.

### Cross-References

- [System Architecture §2 (Architectural Philosophy)](../03_architecture.md#2-architectural-philosophy)
- [System Architecture §3 (Design Principles)](../03_architecture.md#3-design-principles)
- [System Architecture §24 (Architectural Decision Records)](../03_architecture.md#24-architectural-decision-records)
- [Implementation Guide §1 (Engineering Standards & Idiomatic Rust)](../05_implementation.md#chapter-1--engineering-standards--idiomatic-rust)
