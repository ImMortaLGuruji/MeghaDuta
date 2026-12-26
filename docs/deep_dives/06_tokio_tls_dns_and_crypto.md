# Deep Dive 6 - Async Tokio, TLS/PKI, DNSSEC & Cryptography

> **Purpose:** Self-contained primer on the runtime, networking, DNS, and cryptographic foundations powering MeghaDūta.

---

## 1. Tokio Async Runtime Internals & Pitfalls

### 1.1 Event Loops Without Threads-Per-Connection

A blocking C server needs 1 OS thread (~8 MB stack + kernel scheduler overhead) per TCP socket. Tokio multiplexes **tens of thousands of sockets** onto a handful of worker threads (usually 1 per CPU core) using OS readiness APIs (`epoll` on Linux, `kqueue` on macOS/BSD, `IOCP` on Windows).

### 1.2 Golden Rule: Never Block an Async Worker Thread

- **Bad:** Calling `std::net::ToSocketAddrs`, `std::thread::sleep`, or CPU-heavy Argon2id hashing synchronously on the main Tokio worker starves _every other_ socket sharing that thread.
- **Good:** Use `hickory-resolver` (async UDP/TCP), `tokio::time::sleep`, `tokio::fs`, and for heavy CPU work in high-throughput production servers wrap Argon2id inside `tokio::task::spawn_blocking`.

### 1.3 `tokio::select!` Cancellation Safety

When two branches race in `tokio::select!`, the losing future is **dropped immediately at its last `.await` point**:

- **Safe:** `broadcast::Receiver::recv()` (no message consumed until ready), `TcpStream::read_buf(&mut bytes_mut)` (bytes stay in `read_buf`).
- **Dangerous:** Partial state inside a custom multi-step async fn - never put non-idempotent multi-`.await` workflows inside a `select!` branch!
- **Busy-loop trap:** Never match a permanently-closed channel with `{}` inside a `loop { tokio::select! { ... } }` - it resolves immediately on every poll, burning 100% CPU. (MeghaDūta fixed this in `ImapSession::handle_idle` when `EventError::Closed` occurs.)

---

## 2. TLS 1.2 vs TLS 1.3 & X.509 / PEM / DER

### 2.1 File Formats Demystified

- **DER:** Compact binary ASN.1 encoding of certificates and keys.
- **PEM:** Base64-encoded DER wrapped in `-----BEGIN <LABEL>-----` / `-----END <LABEL>-----` lines:
  - `CERTIFICATE` - X.509 public certificate (leaf + intermediates = `fullchain.pem`).
  - `PRIVATE KEY` - **PKCS#8** algorithm-agnostic private key (modern default from `openssl genpkey` / Let's Encrypt).
  - `RSA PRIVATE KEY` - legacy **PKCS#1** RSA private key.
  - `EC PRIVATE KEY` - legacy **SEC1** elliptic-curve private key.
    _(MeghaDūta's `TlsConfig::from_pem_files` parses all three private key formats.)_

### 2.2 TLS 1.3 Handshake (1-RTT) vs TLS 1.2 (2-RTT)

```mermaid
sequenceDiagram
    participant Client
    participant Server

    Note over Client,Server: TLS 1.3 Handshake (1-RTT)
    Client->>Server: ClientHello (key_share, cipher suites, SNI)
    Server-->>Client: ServerHello (key_share) + EncryptedExtensions, Cert, CertVerify, Finished
    Client->>Server: Finished + Encrypted App Data
```

- **Perfect Forward Secrecy (PFS):** Ephemeral Diffie-Hellman (`X25519` / `P-256`) ensures compromising the server's long-term private key _later_ cannot decrypt captured past traffic.
- **Eliminated legacy surface:** `rustls` permanently omits SSLv2/v3, TLS 1.0/1.1, RC4, 3DES, MD5, static RSA key exchange, and renegotiation.

### 2.3 Implicit TLS vs `STARTTLS` Downgrade Attack

- **`STARTTLS` (Port 587 / Port 25):** Starts in plaintext. An active MITM can replace `250-STARTTLS` with `250-XXXXXXXX` (_STRIPTLS_ attack), forcing plaintext fallback.
- **Implicit TLS (Ports 465 / 993 / 995, RFC 8314):** TLS handshake happens **before any SMTP/IMAP/POP3 bytes**. No downgrade surface exists.

---

## 3. Password Hashing, Constant-Time Equality & Secret Hygiene

### 3.1 Why SHA-256 Is Wrong for Passwords

SHA-256 runs at billions of hashes/second on a GPU. If `users.db` leaks, weak passwords crack in seconds.

**Argon2id** (Password Hashing Competition winner, RFC 9106) is **memory-hard** (defeats GPU/ASIC cracking) and hybrid data-dependent/independent (defeats side-channel cache timing). It emits self-describing **PHC strings**:

```text
$argon2id$v=19$m=19456,t=2,p=1$<base64-salt>$<base64-hash>
```

- `m=19456` - 19 MiB RAM per hash
- `t=2` - 2 iterations
- `p=1` - 1 lane of parallelism
- Random per-user salt prevents rainbow tables and identical-password detection.

### 3.2 Timing Side-Channels

- **Byte comparison:** Standard `==` returns `false` on the first mismatching byte. An attacker measuring nanoseconds learns how many prefix bytes matched. Use `constant_time_eq` (XOR accumulator over all bytes).
- **Username enumeration:** Returning immediately when a user is absent (skipping Argon2id) takes < 0.01 ms vs ~50 ms for an existing user. MeghaDūta's `FileAuthVerifier::verify` runs a dummy Argon2id check for unknown usernames so both paths take comparable time.

### 3.3 `secrecy` & `zeroize`

- **`SecretString` / `SecretBox<T>` (`secrecy` 0.10):** Redacts `Debug`/`Display` to `[REDACTED]`, forces explicit `.expose_secret()` audit points at call sites, and forbids accidental serialization or logging.
- **`zeroize::Zeroize`:** Overwrites sensitive RAM buffers with zeros on drop (using volatile writes so the compiler optimizer cannot eliminate the wipe as "dead store").

---

## 4. DNS Resolution & DNSSEC for Email

Email depends on five DNS record types:

- **`A` / `AAAA`:** Hostname → IPv4 / IPv6 address.
- **`MX`:** Domain → `(preference, exchange_hostname)` mail servers.
- **`TXT`:** Free-form strings hosting SPF (`v=spf1`), DKIM (`v=DKIM1`), DMARC (`v=DMARC1`).
- **`PTR`:** Reverse IP → hostname (checked via **FCrDNS**: `PTR(ip) == host` AND `ip ∈ A/AAAA(host)`).
- **`TLSA`:** DANE (RFC 7672) pinning TLS certificates in DNSSEC-signed zones.

### `NXDOMAIN` vs `NODATA` vs `SERVFAIL`

| DNS Response             | Meaning                                                                    | Correct Email Behavior                                                                             |
| :----------------------- | :------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------- |
| **`NXDOMAIN`**           | Domain does not exist at all                                               | Empty record set (`NoRecordsFound`) → permanent bounce or `AuthVerdict::None`.                     |
| **`NODATA`**             | Domain exists, just has no record of this type (e.g., no `MX` or no `TXT`) | For `MX`: **implicit fallback to `A`/`AAAA` (RFC 5321 §5.1)**! For SPF/DMARC: `AuthVerdict::None`. |
| **`SERVFAIL` / Timeout** | Broken DNSSEC or unreachable authoritative server                          | **Transient** (`Retry` / `451` / `AuthVerdict::TempError`).                                        |

**DNSSEC** signs DNS RRsets in a chain of trust from the root zone (`.`) → TLD (`.com`) → domain (`example.com`), preventing cache-poisoning attackers from redirecting your MX or forging fake DKIM public keys.
