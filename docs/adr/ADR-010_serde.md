# ADR-010 - serde for Serialization

## Status

**Accepted**

---

## Context

MeghaDūta processes serialization and deserialization across multiple system boundaries: configuration files (TOML), domain event audit records (JSON/bincode), storage metadata indices, and structured security telemetry. A unified, type-safe serialization framework is required across the workspace.

---

## Decision

**Adopt `serde` as the universal serialization and deserialization framework across all MeghaDūta crates.**

---

## Rationale & Alternatives

| Approach                                                 | Evaluation                                                                                                                              | Decision     |
| :------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **`serde` Framework**                                    | Zero-copy deserialization; format-agnostic abstraction (`Serialize` / `Deserialize`); ecosystem ubiquity; compile-time safety.          | **Accepted** |
| **Manual per-type parsing (`FromStr` / custom writers)** | Prohibitive boilerplate; fragile maintenance; high risk of subtle parsing bugs across protocol changes.                                 | Rejected     |
| **Protocol Buffers / FlatBuffers**                       | Excellent for RPC, but requires external schema compilers (`protoc`), extra build steps, and generates alien types unidiomatic in Rust. | Rejected     |

---

## Consequences & References

### Positive

- A single derive macro (`#[derive(Serialize, Deserialize)]`) enables serialization across TOML, JSON, and binary formats.
- Centralized field attributes (`#[serde(rename = "...")]`, `#[serde(default)]`) enable backward-compatible schema evolution.
- Direct integration with `secrecy` prevents sensitive credentials from leaking into serialized strings.

### Evolution Invariants

- Additive changes MUST declare `#[serde(default)]` to prevent deserialization errors on legacy payloads.
- Deprecated fields MUST retain `#[serde(alias = "...")]` attributes across at least one minor release cycle.

### Cross-References

- [System Architecture §14 (Inter-Service Communication)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §20 (Logging & Observability)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §24 (Architectural Decision Records)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
