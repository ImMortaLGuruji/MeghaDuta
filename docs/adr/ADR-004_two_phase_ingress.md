# ADR-004 - Two-Phase Ingress Execution Model

## Status

**Accepted**

---

## Context

When receiving an inbound email over SMTP (RFC 5321), a Mail Transfer Agent must decide when and how to validate message policies, when to assume custody, and how to execute downstream processing.

Historically, email systems have adopted one of two flawed extremes:

1. **Fully Synchronous Processing:** The server holds the SMTP TCP connection open while executing all downstream work: deep MIME parsing, antivirus scanning, spam heuristics, local mailbox delivery, and full-text indexing. This stalls the remote sender's connection, exhausts TCP connection pools, triggers client timeouts, and exposes the server to denial-of-service vulnerabilities.
2. **Pure Asynchronous "Accept-Then-Bounce":** The server returns `250 OK` immediately upon receiving `DATA`, assuming legal custody before validating domain authenticity or content safety. If subsequent background evaluation rejects the message, the server must generate a Non-Delivery Report (NDR/DSN bounce). Because spammers forge the envelope reverse-path (`MAIL FROM`), sending bounces sends unsolicited mail to innocent victims - a destructive phenomenon known as **backscatter spam** that rapidly leads to global IP blacklisting.

A balanced execution model is required that provides in-band policy enforcement without stalling the SMTP transport socket.

---

## Decision

**Adopt a Two-Phase Ingress Execution Model across the MeghaDūta SMTP ingress engine:**

```
[Remote MTA]            [meghaduta-smtp]       [MailRepository]     [meghaduta-queue]      [Scheduler / Delivery]
     │                         │                      │                     │                       │
     │── 1. TCP Handshake ────>│                      │                     │                       │
     │── 2. EHLO / STARTTLS ──>│                      │                     │                       │
     │── 3. MAIL FROM/RCPT TO >│                      │                     │                       │
     │                         │── Check Policy ─────>│                     │                       │
     │<── 250 OK ──────────────│                      │                     │                       │
     │                         │                      │                     │                       │
     │── 4. DATA [Stream] ────>│                      │                     │                       │
     │                         │── Stage Buffer ─────>│                     │                       │
     │                         │                      │                     │                       │
     │========= PHASE 1: SYNCHRONOUS IN-BAND VALIDATION ====================│                       │
     │                         │                      │                     │                       │
     │                         │── SPF/DKIM/DMARC ───>│                     │                       │
     │                         │<─ Validation Verdict │                     │                       │
     │                         │   [If Reject: 550]   │                     │                       │
     │                         │                      │                     │                       │
     │========= PHASE 2: INGRESS DURABILITY & ASYNC YIELD ==================│                       │
     │                         │                      │                     │                       │
     │                         │── Persist Mail ─────>│                     │                       │
     │                         │   (POSIX tmp->new)   │                     │                       │
     │                         │<─ MailId Committed ──│                     │                       │
     │                         │                      │                     │                       │
     │                         │── Enqueue Job ────────────────────────────>│                       │
     │                         │   (ProcessingJob)    │                     │                       │
     │                         │<── Job Persisted ──────────────────────────│                       │
     │                         │                      │                     │                       │
     │<── 250 OK: Accepted ────│                      │                     │                       │
     │    (Custody Assumed)    │                      │                     │                       │
     │                         │                      │                     │── Dispatch Job ──────>│
     │                         │                      │                     │   (Sequential Exec)   │
```

- **Phase 1 (Synchronous In-Band Policy Validation):**
  - _Port 25 (Inbound Relay):_ During the active SMTP transaction, the server synchronously evaluates reverse-path syntax, recipient existence, DNS SPF records, cryptographic DKIM signatures, and DMARC alignment. If the message fails domain authentication policy (e.g., DMARC `p=reject`), the server returns `550 5.7.1 Command rejected` in-band. Custody is never assumed, and the sending MTA is responsible for notifying the sender.
  - _Port 587 / 465 (Authenticated Submission):_ Inbound SPF/DKIM/DMARC checks are skipped (submitters connect from dynamic/residential IPs). Instead, Phase 1 enforces mandatory TLS, SASL authentication, and **sender authorization** (verifying that `MAIL FROM` and `From:` belong to the authenticated account), returning `550 5.7.1` on unauthorized sender spoofing.
- **Phase 2 (Ingress Durability Commit & Asynchronous Yield):** Upon passing Phase 1, the raw message payload is committed to `MailRepository` (POSIX atomic `tmp/` $\to$ `new/`), and a `ProcessingJob` is durably recorded in `meghaduta-queue`. Only after durable persistence does the server return `250 2.0.0 OK: Message accepted for delivery`. The socket session terminates cleanly, and subsequent operations (MIME parsing, metadata sidecar writing, mailbox assignment, outbound DKIM signing, and outbound relay) execute asynchronously under the Sequential Executor. (If a crash occurs between `MailRepository` commit and `QueueStorage` persistence, `250 OK` is not sent and a background reconciliation sweep cleans up orphaned `Mail` entries.)

---

## Rationale & Alternatives

| Ingress Strategy              | Strengths & Tradeoffs                                                                                                                                                                                     | Decision     |
| :---------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **Two-Phase Ingress**         | Rejects unauthenticated/forged mail in-band, eliminating backscatter spam entirely; returns fast 250 OK after durable commit; bounds socket latency while offloading heavy parsing to background workers. | **Accepted** |
| **Pure Synchronous Pipeline** | Executes all processors while holding the socket. Causes unacceptable connection stalls, high tail latencies ($> 5\text{s}$), and frequent client timeout disconnections.                                 | Rejected     |
| **Pure Asynchronous Ingress** | Accepts all mail immediately with `250 OK`. Generates massive backscatter bounce loops for spoofed spam, resulting in IP reputation destruction.                                                          | Rejected     |

---

## Consequences & References

### Positive

- **Elimination of Backscatter Spam:** Hard authentication failures are rejected on the wire before assuming custody.
- **Bounded Socket Latency Target:** In-band validation is constrained to DNS lookups and cryptographic signature hashing, with a design performance target of $< 100\text{ ms}$ under normal network conditions.
- **Durability Guarantee:** The server never issues a `250 OK` acknowledgment before the message octets are durably flushed to non-volatile disk via `fsync`.
- **Resource Protection:** Deep recursive parsing and full-text search indexing are kept out of the critical network path.

### Constraints

- Synchronous Phase 1 requires non-blocking asynchronous DNS resolution (`hickory-dns`) to prevent slow external DNS servers from blocking worker threads.
- In-band checks must enforce a strict timeout (e.g., 5 seconds for DNS lookups) before falling back to temporary `451 4.7.1` deferrals.

### Cross-References

- [System Architecture §10.1 (Two-Phase Ingress Execution Model)](../03_architecture.md#101-two-phase-ingress-execution-model)
- [System Architecture §15 (Mail Flow Pipeline)](../03_architecture.md#15-mail-flow-pipeline)
- [Understanding Email §5 (Cryptographic Invariants & Authentication Protocols)](../01_understanding_email.md#chapter-5--cryptographic-invariants--authentication-protocols)
- [Crate Architecture §1 (meghaduta-smtp)](../04_crates.md#1-meghaduta-smtp)
