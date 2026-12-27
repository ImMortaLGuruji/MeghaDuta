# ADR-006 - DAG Scheduler vs Sequential Processor Pipeline

## Status

**Accepted** - Sequential pipeline implementation for v0.1.0 MVP; concurrent Directed Acyclic Graph (DAG) execution specified for future versions.

---

## Context

MeghaDūta's processing model requires executing a set of Processors over an accepted Mail entity and its associated ProcessingJob. The order in which these Processors execute, and whether any may execute concurrently, affects both correctness and latency.

Two approaches were evaluated:

- **Option A - Fixed sequential pipeline:** Processors execute in a statically defined order, one at a time. Order is determined at composition time.
- **Option B - Declarative DAG-based scheduling:** Each Processor declares its input dependencies and output products. The Scheduler computes the execution graph at startup and executes independent Processors concurrently.

For the comprehensive specification of the execution graph, the Functional Output Pattern, and concurrency invariants, see [System Architecture §15 (Mail Flow Pipeline)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md).

---

## Decision

**Design to the DAG model. Implement a Sequential Executor for v0.1.0.**

The Processor trait interface is designed to be forward-compatible with both sequential and DAG execution:

- Processors declare their input requirements and typed outputs.
- In v0.1.0, a sequential executor invokes Processors in topological order.
- Future versions will replace the executor with the concurrent wave-based DAG Scheduler without modifying individual Processor implementations.

---

## Rationale

1. **Forward-Compatibility:** Specifying the DAG model upfront prevents Processors from hardcoding assumptions about predecessor or successor stages. Processors declare what data they require rather than knowing their position in a chain.
2. **Bounded v0.1.0 Scope:** The concurrent DAG Scheduler requires cycle detection, topological wave partitioning, parallel task supervision, and reduction barriers. Implementing this concurrently with SMTP, IMAP, storage, and MIME parsing would concentrate delivery risk in the scheduler.
3. **Equivalence at Degree-1 Parallelism:** A sequential executor running in topological order is mathematically equivalent to a DAG executor constrained to single-task concurrency.

---

## Alternatives Considered

### A1 - Fixed sequential pipeline with no dependency declarations

Simplest implementation. Rejected because adding new Processors requires manually editing pipeline code and re-evaluating ordering assumptions across the entire system.

### A2 - Concurrent DAG Scheduler from day one

Maximum parallelism immediately. Deferred for v0.1.0 because the implementation complexity increases risk without proportional educational benefit during initial protocol development.

### A3 - Middleware chain (tower-service style)

Linear linked chain where each service calls the next. Rejected because a linear chain cannot express parallel branches (e.g., executing SPF, DKIM, and MIME parsing concurrently).

---

## Consequences & References

### Positive

- Processor interface is forward-compatible with DAG execution.
- Bounded initial complexity for v0.1.0.
- Sequential executor is straightforward to test and debug deterministically.
- Dependency declarations provide built-in documentation and startup validation.

### Negative

- Multi-core parallelism is not exploited in v0.1.0.
- Contributors must understand that the initial execution model is sequential while adhering to DAG decoupling invariants.

### Cross-References

- [System Architecture §11 (Component Overview)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §15 (Mail Flow Pipeline)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §24 (Architectural Decision Records)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Crate Architecture §4 (meghaduta-scheduler)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
