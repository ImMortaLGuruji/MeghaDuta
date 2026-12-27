# ADR-009 - TOML as Configuration Format

## Status

**Accepted**

---

## Context

The Configuration Subsystem requires a human-readable, schema-validatable file format for operator configuration. The format must support nested sections, explicit data types, and inline operator comments.

---

## Decision

**Adopt TOML (Tom's Obvious Minimal Language) as the standard configuration syntax for MeghaDūta.**

---

## Rationale & Alternatives

| Format   | Evaluation                                                                                                                                   | Decision     |
| :------- | :------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **TOML** | Explicit static typing; syntax familiar to Rust developers (`Cargo.toml`); first-class comment support; maps cleanly to nested Rust structs. | **Accepted** |
| **YAML** | Vulnerable to implicit type coercion (e.g., country code `NO` interpreted as boolean `false`); indentation errors common in manual editing.  | Rejected     |
| **JSON** | Prohibits inline comments; strict quoting syntax increases editing friction; lacks native datetime syntax.                                   | Rejected     |
| **INI**  | Lacks standard syntax for arbitrary nested hierarchies and heterogeneous lists.                                                              | Rejected     |

---

## Consequences & References

### Positive

- Strict, unambiguous data types (integers, floats, strings, booleans, timestamps).
- Seamless deserialization via `serde` and the `toml` crate.
- Supports comprehensive inline documentation for server operators.

### Constraints

- All configuration files MUST specify a top-level `version = 1` integer field to support automated forward migrations.
- Dynamic key-value dictionaries should be modeled as arrays of tables (`[[table]]`) rather than arbitrary keys.

### Cross-References

- [System Architecture §19 (Configuration System)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §24 (Architectural Decision Records)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Crate Architecture §2 (meghaduta-config)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
