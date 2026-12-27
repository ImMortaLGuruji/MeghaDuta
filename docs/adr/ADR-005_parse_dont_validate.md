# ADR-005 - "Parse, Don't Validate" & Defense-in-Depth Parser Bomb Guardrails

## Status

**Accepted**

---

## Context

Mail servers ingest arbitrary, untrusted octet streams from the public Internet. Historically, mail daemons have suffered from two pervasive design flaws in input processing:

1. **Primitive Obsession & Parser Differential Exploits:** Passing raw strings (`String`, `&str`) throughout application layers and performing ad-hoc boolean validation checks (`if is_valid_email(&addr)`) leaves internal components vulnerable to invalid states. Furthermore, when different subsystems parse the same string using slightly divergent regular expressions or grammars, attackers can exploit **parser differentials** to bypass security policies or execute SMTP command injection (e.g., line-smuggling via bare `<LF>`).
2. **Parser Bombs & Resource Exhaustion (DoS):** Attackers craft maliciously structured emails to exhaust server CPU and memory:
   - **MIME Nesting Bombs:** Thousands of recursively nested `multipart/*` parts causing call-stack exhaustion.
   - **Part Multiplying Bombs:** Enormous numbers of tiny MIME boundaries exhausting heap memory.
   - **Line-Buffer Overflows:** Continuous streams of bytes without `<CRLF>` line terminators overflowing read buffers.
   - **Slowloris Connection Starvation:** Trickling single bytes at 29-second intervals to monopolize active connection slots.

---

## Decision

**Adopt the "Parse, Don't Validate" design philosophy and establish non-negotiable defense-in-depth resource ceilings across all network decoders and parsers:**

### 1. Strongly Typed Domain Value Objects

Inputs are parsed into strongly typed domain objects at system ingress boundaries. Once constructed, invalid states are unrepresentable in the type system:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EmailAddress {
    local_part: String,
    domain: String,
}
```

Downstream components (storage, queue, delivery) rely entirely on `EmailAddress` and `Envelope` without re-validating grammar.

### 2. Normative Parser Resource Ceilings

Every decoder and streaming parser enforces RFC 2119 upper bounds:

| Threat Vector                 | Exploit Mechanism                                      | MeghaDūta Invariant (RFC 2119)                                               |
| :---------------------------- | :----------------------------------------------------- | :--------------------------------------------------------------------------- |
| **Line-Buffer Overflow**      | Stream of bytes without `<CRLF>`                       | Line length MUST NOT exceed 1,000 octets (RFC 5321 §4.5.3.1.6).              |
| **Line Smuggling Attack**     | Bare `<LF>` interpreted differently by downstream MTAs | Bare `<LF>` sequences MUST be strictly rejected; lines must end in `<CRLF>`. |
| **Dot-Stuffing Boundary Bug** | Forgetting to unstuff leading dot                      | Wire algorithm strictly unstuffs `..` $\to$ `.` and stuffs `.` $\to$ `..`.   |
| **MIME Nesting Bomb**         | Thousands of nested `multipart/*` containers           | MIME tree recursion depth MUST NOT exceed 10 levels.                         |
| **Part Multiplying Bomb**     | Tens of thousands of tiny MIME parts                   | Total MIME parts MUST NOT exceed 1,000 per message.                          |
| **Header Flooding**           | Megabytes of repeated header lines                     | Total header block MUST NOT exceed 65,536 octets (64 KB).                    |
| **Slowloris DoS**             | Transmitting 1 byte every 29 seconds                   | Connection inactivity timeout MUST abort session after 30 seconds.           |

---

## Rationale & Alternatives

| Strategy                                   | Evaluation                                                                                                                                                             | Decision     |
| :----------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **"Parse, Don't Validate" with Hard Caps** | Prevents illegal state propagation by construction; eliminates parser differentials; hard bounded ceilings protect memory and CPU from algorithmic complexity attacks. | **Accepted** |
| **Ad-Hoc Boolean Validation**              | Validating raw strings with regex before each operation. Fragile, violates DRY, and permits unvalidated strings to accidentally leak into deep subsystems.             | Rejected     |
| **Unbounded Recursive Parsing**            | Recursively parsing arbitrary MIME structures without depth caps. Guarantees stack overflows and process termination when handling weaponized inputs.                  | Rejected     |

---

## Consequences & References

### Positive

- **Type-Level Correctness:** Once an `EmailAddress` or `Envelope` exists, it is guaranteed to conform to RFC 5321 grammar.
- **Resilience Against Malicious Payloads:** Parser bombs are rejected early with deterministic error codes before consuming significant CPU cycles or memory.
- **Prevention of Line Smuggling:** Strict enforcement of `<CRLF>` and rejection of bare `<LF>` prevents synchronization and header injection attacks against downstream MTAs.

### Constraints

- Codecs must maintain explicit octet counters on incoming buffers and terminate connections immediately when a ceiling is breached.
- Legitimate messages exceeding the strict caps (e.g., heavily nested automated reports) will be rejected with an appropriate 5xx error.

### Cross-References

- [System Architecture §2.2 ("Parse, Don't Validate")](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §9 (Trust Boundaries)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §17.2 (Wire Framing & Framing Invariants)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §18.2 (Parser Bomb Mitigations)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §18 (Security Architecture)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
