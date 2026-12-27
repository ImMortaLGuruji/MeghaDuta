# Security Policy - MeghaDūta

The security posture of **MeghaDūta** is foundational to its mission as an educational and robust email platform.

---

## Supported Versions

| Version                            | Supported                                |
| :--------------------------------- | :--------------------------------------- |
| `0.2.0`                            | Active release                           |
| `0.1.0`                            | Previous MVP release (upgrade recommended)|
| `0.1.0-alpha` (Pre-implementation) | Specification and security audit reviews |

---

## Reporting a Vulnerability

If you discover a potential security vulnerability in MeghaDūta's code or documentation, please report it responsibly:

- via GitHub Private Vulnerability Reporting
- Please provide a detailed description of the issue, reproduction steps, affected crates, and impact assessment.
- We will acknowledge receipt within 48 hours and coordinate disclosure after remediation.

Please **do not** report security vulnerabilities via public GitHub issues.

---

## Security Architecture & Invariants

MeghaDūta enforces three strict layers of defensive engineering:

### 1. Platform Security vs. Email-Domain Authentication & Policy

- **User / Client Authentication:** SASL mechanisms (PLAIN, LOGIN) over mandatory TLS protect client access on submission (ports 587/465) and retrieval (IMAP 993 / POP3 995), with per-IP/account rate limiting, constant-time verification, and strict sender authorization (`MAIL FROM` / `From:` must belong to the authenticated user).
- **Email-Domain Authentication and Policy:** SPF (RFC 7208, recursive `include:`/`a`/`mx`/`redirect=` with 10-lookup and 2-void-lookup limits and cycle detection), DKIM (RFC 6376 / 8301 / 8463, `RingDkimVerifier` verifying RSA-SHA256 >= 2048-bit and Ed25519 signatures and rejecting risky `l=` length tags), and DMARC (RFC 7489) evaluate sender domain authenticity and policy alignment in-band during the SMTP transaction (port 25).

### 2. Parser Defense & Anti-DoS Invariants

To eliminate Denial of Service through parser exhaustion or algorithmic complexity attacks:

- **Line Length Ceiling:** Strictly 1000 octets (RFC 5321 §4.5.3.1.6). Longer lines are rejected immediately with `500`.
- **SMTP Smuggling & Header Defenses:** Bare Line Feeds (`\n` without preceding `\r`), bare `<CR>`, `NUL` (`0x00`), and duplicate `From:` headers are rejected (`500 5.5.2` / `550 5.7.1`); `BDAT`/`CHUNKING` is disabled (`502 5.5.1`).
- **MIME Recursion Depth:** Strictly bounded to 10 nested container levels.
- **MIME Part Limit:** Strictly bounded to 1,000 parts per message.
- **Header Block Ceiling:** Total header block must not exceed 65,536 bytes (64 KB).
- **Message Size & Recipient Caps:** `SIZE` is bounded (default 35 MB / 36,700,160 bytes) and `RCPT TO` is capped (default 100 per transaction).
- **Timeouts & Abuse Controls:** Connection inactivity timeout aborts at 30 seconds alongside a bounded total session/`DATA` duration; consecutive `5xx` syntax/auth errors trigger disconnection; `VRFY`/`EXPN` are disabled on port 25.

### 3. Network & Filesystem Boundary Defenses

- **Outbound SSRF Prevention:** `meghaduta-delivery` rejects MX/A/AAAA targets resolving to loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, RFC 1918 private networks, or IPv4-mapped IPv6 bypasses (`::ffff:127.0.0.1` via `to_ipv4_mapped()`), and prevents self-MX loops.
- **Path Traversal Prevention:** `FolderId`, `MailId`, and `DeliveryId` are strictly validated against `/`, `\`, `..`, `\0`, and control characters before constructing Maildir++ or sidecar paths. `FilesystemBlobStore` only accepts 64-character lowercase hex SHA-256 digests.

### 4. Memory & Secret Hygiene

- All passwords, private keys, and SASL credentials must be wrapped in `secrecy::SecretString` / `secrecy::SecretBox<T>` (aliased as `meghaduta_security::Secret<T>`), redacted from logs/traces, and deterministically wiped upon drop via `zeroize::Zeroize`.
- 100% safe Rust is enforced globally via `unsafe_code = "forbid"` in the workspace root `Cargo.toml`.
