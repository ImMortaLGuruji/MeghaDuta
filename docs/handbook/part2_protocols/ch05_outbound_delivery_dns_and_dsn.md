# Chapter 5 - Outbound Delivery, DNS & DSNs

> **Part II: Protocols on the Wire**  
> **Previous:** [Chapter 4 - MIME, Encodings & Parser Defense](ch04_mime_encodings_and_parser_defense.md) | **Next:** [Chapter 6 - IMAP4rev2, IDLE & POP3](ch06_imap_idle_and_pop3.md)

Receiving mail is only half the job of an MTA. Whenever a user submits mail to an external domain (say `bob@remote-org.example`), MeghaDūta creates a durable **`Delivery`** record, discovers the remote server through DNS, defends against SSRF and routing loops, speaks SMTP as a _client_, retries transient errors with exponential backoff, and emits an RFC 3464 bounce if delivery permanently fails.

---

## 5.1 DNS Resolution Rules for Email (RFC 5321 §5.1)

HTTP looks up `A`/`AAAA` directly. Email first asks DNS for **MX (Mail Exchanger)** records:

```text
$ dig MX remote-org.example
remote-org.example.  300  IN  MX  10 mx1.remote-org.example.
remote-org.example.  300  IN  MX  20 mx2.remote-org.example.
```

1. **Sort by ascending preference:** Lower integer = higher priority (`10` tried before `20`). Equal preferences should be shuffled to distribute load.
2. **Resolve each exchange hostname to `A`/`AAAA` IP addresses.**
3. **Implicit MX fallback (`NODATA`):** If a domain exists (`NOERROR`) but publishes **no MX records**, RFC 5321 §5.1 says fall back to querying `A`/`AAAA` for the domain name itself.
   - Crucial distinction in `meghaduta-dns-hickory` (`hickory-resolver 0.26.4`): `NetError::Dns(DnsError::NoRecordsFound(_))` maps to **`Ok(vec![])`** (not an error!), so implicit MX fallback and `AuthVerdict::None` work cleanly.
4. **Null MX (RFC 7505):** A single record `MX 0 .` explicitly announces _"this domain accepts NO email"_ (permanent failure, do not fall back to `A`).
5. **DNSSEC Validation (`dnssec-ring`):** With `opts.validate = true`, bogus/forged DNS responses fail with `DnsError::DnssecBogus` and are marked **`retryable: false`** so poisoned answers are never treated as valid.
6. **Bounded Timeout:** `DEFAULT_DNS_TIMEOUT = 5s` prevents unresponsive upstream nameservers from stalling ingress or delivery workers.

---

## 5.2 SSRF & Self-MX Loop Prevention

An outbound MTA connects to **attacker-controlled DNS names**. Without strict destination IP validation, an attacker can create `evil.example IN MX 10 internal.evil.example` pointing to `127.0.0.1`, `169.254.169.254` (cloud metadata!), or `10.0.0.5` and use your mail server as an **internal port scanner or SSRF pivot**.

### Blocked IP Ranges (`mail/meghaduta-delivery/src/ssrf.rs`)

| Family   | Blocked Range / Type                               | Why Blocked                                                                                   |
| :------- | :------------------------------------------------- | :-------------------------------------------------------------------------------------------- |
| IPv4     | `127.0.0.0/8`                                      | Loopback (connects back to host itself)                                                       |
| IPv4     | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`    | RFC 1918 private networks                                                                     |
| IPv4     | `169.254.0.0/16`                                   | Link-local / cloud IMDS (`169.254.169.254`)                                                   |
| IPv4     | `0.0.0.0/8`, `100.64.0.0/10`, multicast, broadcast | Unspecified / CGNAT / non-routable                                                            |
| IPv6     | `::1`, `::`, `fc00::/7`, `fe80::/10`, multicast    | Loopback, unspecified, ULA, link-local                                                        |
| **IPv6** | **`::ffff:127.0.0.1` (`to_ipv4_mapped()`)**        | **IPv4-mapped IPv6 bypass!** Checked by unmapping back to IPv4 and re-running the IPv4 guard. |

### Self-MX Loop Prevention

If a domain's MX record resolves to MeghaDūta's own `local_host` (a misconfigured domain or deliberate loop), `DeliveryPlanner` refuses to relay to itself instead of spinning until `max_hops` or disk exhaustion.

---

## 5.3 The Outbound Relay Engine & Retry State Machine

```mermaid
stateDiagram-v2
    [*] --> Queued : worker routes non-local rcpt
    Queued --> Attempting : list_due(batch_size)
    Attempting --> Delivered : 250 OK (custody transferred)
    Attempting --> TransientFailure : 4xx / network timeout / DNS TempError
    TransientFailure --> Attempting : next_attempt_at <= now
    TransientFailure --> PermanentFailure : attempts >= max_attempts
    Attempting --> PermanentFailure : 5xx / SSRF / self-MX / Null MX
    PermanentFailure --> [*] : Emit RFC 3464 DSN bounce
    Delivered --> [*]
```

### Multi-MX `4xx` Fallback & Exponential Backoff

When delivering to `remote-org.example` with `[mx1, mx2]`:

- If `mx1` returns `450` (temporary greylisting/busy) or times out, **continue trying `mx2`** in the same batch rather than aborting immediately!
- If _every_ MX returns `4xx`, transition `Delivery` to `TransientFailure`, increment `attempts`, and schedule `next_attempt_at` using `RetryPolicy::backoff_for_attempt`:

$$\text{delay}(\text{attempt}) = \min\!\left(\text{initial\_backoff} \times 2^{\text{attempt}-1},\ \text{max\_backoff}\right)$$

With MeghaDūta's defaults (`initial_backoff_secs = 60`, `max_backoff_secs = 14,400` = 4 hours, `max_attempts = 10`):

- Attempt 1 failure -> retry in **60 s**
- Attempt 2 -> **2 min**
- Attempt 3 -> **4 min**
- Attempt 4 -> **8 min**
- Attempt 5 -> **16 min**
- ...capped at **4 hours** until `max_attempts` is exhausted.

### Outbound Dot-Stuffing

`OutboundRelayEngine` behaves identically to a compliant SMTP client:

1. Opens TCP stream with bounded timeout.
2. Reads `220`, sends `EHLO <local_host>`.
3. Sends `MAIL FROM:<reverse_path>`, `RCPT TO:<recipient>`, `DATA`.
4. **Dot-stuffs** every line starting with `.` (`0x2E`) and terminates with `<CRLF>.<CRLF>`.
5. Checks reply class (`2xx` = Delivered, `4xx` = try next MX / defer, `5xx` = PermanentFailure).
6. Sends `QUIT`.

---

## 5.4 RFC 3464 Delivery Status Notifications (DSNs)

When a `Delivery` reaches `PermanentFailure`, the sender must be told - without triggering an infinite bounce loop!

`DsnGenerator` constructs a standards-compliant **RFC 3464 `multipart/report; report-type=delivery-status`** message:

```text
MAIL FROM:<>                                    <-- Null reverse-path (NO bounces of bounces!)
RCPT TO:<original-sender@local.test>
DATA
From: MAILER-DAEMON@mx1.meghaduta.dev
To: original-sender@local.test
Subject: Undelivered Mail Returned to Sender
Date: Sat, 26 Dec 2026 10:20:00 +0000
Message-ID: <dsn-uuid@mx1.meghaduta.dev>
Auto-Submitted: auto-replied                    <-- Stops auto-responder loops (RFC 3834)
MIME-Version: 1.0
Content-Type: multipart/report; report-type=delivery-status; boundary="dsn-boundary"

--dsn-boundary
Content-Type: text/plain; charset=utf-8

Your message to bob@remote-org.example could not be delivered:
550 5.1.1 User unknown

--dsn-boundary
Content-Type: message/delivery-status

Reporting-MTA: dns; mx1.meghaduta.dev
Arrival-Date: Sat, 26 Dec 2026 10:19:58 +0000

Final-Recipient: rfc822; bob@remote-org.example
Action: failed
Status: 5.0.0
Diagnostic-Code: smtp; 550 5.1.1 User unknown

--dsn-boundary--
```

Three critical loop-prevention invariants:

1. **`MAIL FROM:<>` (null sender):** If the original sender address itself bounces, RFC 5321 forbids generating a bounce for a null-sender message.
2. **`Auto-Submitted: auto-replied`:** Tells vacation responders and ticket bots (RFC 3834) not to reply to this DSN.
3. **Suppress DSN if the failed message itself had `ReversePath::Null`.**

---

## Where We Go Next

Email now flows reliably _in_ (Chapters 3-4) and _out_ (Chapter 5). Once a message lands in a recipient's mailbox, how do phones, laptops, and desktop clients read, flag, search, delete, and receive instant push notifications?

In **[Chapter 6 - IMAP4rev2, IDLE & POP3](ch06_imap_idle_and_pop3.md)**, we dissect both retrieval protocols side by side - including UID invariants, exact `EXPUNGE` sequence math, `BODY.PEEK` partials, Tantivy-backed `SEARCH`, cross-process `IDLE` watermark polling, and exclusive POP3 locking.
