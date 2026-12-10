# Per-Crate README Template

Copy this template when creating a new crate. Replace all bracketed placeholders.

---

````markdown
# [crate-name]

**Architectural layer:** [Platform Kernel | Mail Platform | Protocol Ingress | Infrastructure Adapter | Application]  
**Workspace path:** `[kernel|mail|protocols|infrastructure|apps]/[crate-name]/`

[One sentence: what question does this crate answer or what problem does it solve?]

---

## Responsibility

[One paragraph. What does this crate own? What is it solely responsible for?]

---

## Non-Responsibilities

This crate explicitly does NOT own:

- **[concern]:** Handled by `[crate-name]`.
- **[concern]:** Handled by `[crate-name]`.

This boundary exists because [one sentence rationale - what coupling would exist if this crate owned these concerns?]

---

## Public API

The primary public interface this crate exports:

```rust
/// [Doc comment: purpose and invariants]
pub trait [TraitName] {
    // ...
}

/// [Doc comment: purpose and invariants]
pub struct [StructName] {
    // ...
}
```

See `src/lib.rs` for the complete public API.

---

## Dependencies

**This crate depends on:**

| Crate          | Reason                       |
| -------------- | ---------------------------- |
| `[crate-name]` | [Why this dependency exists] |

**This crate is used by:**

| Crate          | How it uses this crate |
| -------------- | ---------------------- |
| `[crate-name]` | [How]                  |

**This crate MUST NOT depend on:**

| Crate          | Reason                                                            |
| -------------- | ----------------------------------------------------------------- |
| `[crate-name]` | [Architectural constraint - e.g., would violate layer separation] |

---

## Configuration

Configuration keys owned by this crate (read from the `[section]` TOML section):

| Key             | Type     | Default   | Hot reload | Description   |
| --------------- | -------- | --------- | ---------- | ------------- |
| `[section.key]` | `[type]` | `[value]` | [Yes/No]   | [Description] |

---

## Error Types

| Error variant          | Meaning                  | Retryable |
| ---------------------- | ------------------------ | --------- |
| `[ErrorType::Variant]` | [What caused this error] | [Yes/No]  |

---

## Invariants

The following invariants MUST hold at all times:

- [Invariant 1 - a property that must always be true]
- [Invariant 2]

---

## Testing

Run this crate's tests:

```sh
cargo test -p [crate-name]
```

The test suite covers:

- [What unit tests verify]
- [What integration tests verify]
- [If applicable: which RFC sections are compliance-tested]

Contract tests (for trait implementations):

```sh
cargo test -p [crate-name] --test contract
```

---

## RFC References

| RFC     | Section | Implemented feature |
| ------- | ------- | ------------------- |
| RFC [N] | §[N.N]  | [Feature]           |

---

## Implementation Notes

[Optional: any non-obvious implementation decisions, known limitations,
or references to relevant ADRs that contributors should understand
before modifying this crate.]
````
