# ADR-011 - rustls for Transport Layer Security

## Status

**Accepted**

---

## Context

Modern email transport mandates robust cryptographic encryption over the wire:

- Inbound opportunistic and mandatory STARTTLS for SMTP (RFC 3207).
- Implicit TLS message submission on port 465 (RFC 8314).
- Secure mailbox access for IMAP on port 993 and POP3 on port 995 (RFC 8314).
- Outbound SMTP client transport to remote MX destinations.

Historically, TLS in C mail daemons and many Rust applications has been handled via OpenSSL. However, OpenSSL introduces significant engineering liabilities:

- A long history of critical memory safety vulnerabilities (e.g., Heartbleed, buffer overflows).
- Complex C-library dependencies that complicate cross-compilation and containerized deployment.
- A vast, legacy cryptographic surface area supporting insecure ciphers (SSLv3, TLS 1.0, TLS 1.1, RC4, CBC-mode ciphers).

A modern, memory-safe TLS library must be selected for MeghaDūta.

---

## Decision

**Adopt `rustls` as the standard Transport Layer Security (TLS) engine across all MeghaDūta protocol listeners and outbound transport clients.**

---

## Rationale & Alternatives

| TLS Library                   | Evaluation                                                                                                                                                                                                              | Decision     |
| :---------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------- |
| **`rustls`**                  | Authored in 100% safe Rust; impervious to C-style memory corruption bugs; strictly supports modern TLS 1.3 and secure TLS 1.2 profiles; no external C dependencies; seamless integration with Tokio via `tokio-rustls`. | **Accepted** |
| **OpenSSL (`openssl` crate)** | Universal compatibility, but exposes the server to C memory vulnerabilities, requires dynamic C runtime libraries, and carries legacy insecure cipher bloat.                                                            | Rejected     |
| **`native-tls`**              | Delegates to OS-native TLS (Schannel on Windows, Security framework on macOS, OpenSSL on Linux). Results in non-deterministic cross-platform behavior and cipher divergence.                                            | Rejected     |

---

## Consequences & References

### Positive

- **Memory-Safe Cryptographic Perimeter:** Eliminates entire classes of memory corruption attacks at the TLS termination boundary.
- **Enforced Modern Cryptography:** Legacy, insecure protocols (SSLv2, SSLv3, TLS 1.0, TLS 1.1) cannot be accidentally negotiated.
- **Frictionless Cross-Platform Compilation:** Pure Rust compilation eliminates linker errors and OpenSSL version mismatches during deployment.

### Constraints

- `rustls` does not support obsolete ciphers. Ancient, non-compliant remote MTAs attempting connection with legacy ciphers will fail to negotiate TLS (falling back to cleartext relay if opportunistic, or dropping if mandatory).
- ALPN and server SNI configuration must be managed through `rustls::ServerConfig`.
- **v0.1.0 Implementation Note:** `meghaduta-networking::TlsConfig` enforces `TLS13` and `TLS12` only and loads PEM certificates via `TlsConfig::from_pem_files` across `smtpd`, `imapd`, and `pop3d`. Outbound `OutboundRelayEngine` (`meghaduta-delivery`) currently connects over plain TCP port 25; opportunistic outbound `STARTTLS` is targeted for **v0.1.x**, with DANE (RFC 7672) and MTA-STS (RFC 8461) in **v1.0.0**.

### Cross-References

- [System Architecture §17.1 (Tokio Asynchronous Network Reactor)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [System Architecture §18.1 (Platform Security vs. Email Authentication)](../handbook/part5_architecture/ch12_system_architecture_and_lifecycles.md)
- [Crate Architecture §5 (meghaduta-networking)](../handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- [Understanding Email §4 (Wire Protocol Execution & Framing Invariants)](../handbook/part1_foundations/ch01_anatomy_of_internet_email.md)
