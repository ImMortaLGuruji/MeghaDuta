# Lab 2 - SPF, DKIM & DMARC Audit

> **Previous:** [Lab 1 - Raw SMTP & Framing](lab_01_raw_smtp_and_framing.md) | **Next:** [Lab 3 - Crash Consistency & Maildir++](lab_03_crash_consistency_maildir.md)  
> **Companion Reading:** [Chapter 8 - SPF, DKIM, DMARC & ARC](../handbook/part3_security/ch08_spf_dkim_dmarc_and_arc.md)

**Time:** 20 minutes | **Goal:** Query real-world DNS authentication records, count SPF lookup budgets, verify alignment truth tables, and run MeghaDūta's cryptographic DKIM & recursive SPF tests.

---

## Exercise 1: Query Real DNS Records

Run `dig` (or `Resolve-DnsName` on Windows PowerShell) against any major domain (e.g., `github.com` or `gmail.com`):

```sh
dig +short TXT github.com
dig +short TXT _dmarc.github.com
dig +short TXT pf2023._domainkey.github.com
```

Look for:

- `v=spf1 ...` (notice `include:` mechanisms and `-all` vs `~all`)
- `v=DMARC1; p=...; rua=...`
- `v=DKIM1; k=rsa; p=...`

---

## Exercise 2: Count the RFC 7208 10-Lookup Budget

Trace every `include:`, `a`, `mx`, `exists`, and `redirect=` recursively for one domain's `v=spf1` record:

| Mechanism                  | Consumes lookup budget? |   Void lookup if empty?   |
| :------------------------- | :---------------------: | :-----------------------: |
| `ip4:198.51.100.0/24`      |           No            |            No             |
| `ip6:2001:db8::/32`        |           No            |            No             |
| `include:_spf.example.net` |  **Yes (+1)** + nested  |   No (unless DNS fails)   |
| `a` / `mx`                 |      **Yes (+1)**       | **Yes** (if empty answer) |
| `all`                      |           No            |            No             |

Verify that exceeding `MAX_SPF_LOOKUPS = 10` or `MAX_SPF_VOID_LOOKUPS = 2` yields `PermError`.

---

## Exercise 3: Run MeghaDūta's Live Auth & Crypto Tests

```sh
cargo test -p meghaduta-domain auth_processors dkim_crypto
```

Inspect the three tests that just passed:

1. `forged_dkim_header_does_not_bypass_dmarc_reject` - proves fail-closed `DkimProcessor::new` returns `TempError` (never fake `Pass`), triggering `550 5.7.1`.
2. `spf_recursive_include_mx_and_cycle_detection` - proves `include:` -> `mx` resolves and `loop.example` terminates with `PermError`.
3. `ed25519_dkim_sign_verify_and_tamper_detection` - generates a real Ed25519 keypair, signs a message with `relaxed/relaxed` canonicalization, verifies `Pass`, then flips 1 byte in body and `Subject:` and verifies `Fail`.

---

## Check Your Understanding (with Answers)

1. **Why does MeghaDūta reject DKIM headers containing `l=`?**
   - _Answer:_ `l=` restricts `bh=` hashing to the first `N` bytes, allowing attackers to append malicious content after byte `N` without breaking the signature.
2. **If SPF returns `Pass` on `bounce@esp.example` and `From:` is `ceo@bank.example`, does DMARC pass?**
   - _Answer:_ No - SPF is not aligned with `bank.example`. Unless an aligned DKIM signature passes, DMARC fails and enforces `p=`.
3. **Why does `RingDkimVerifier` unwrap ASN.1 `SubjectPublicKeyInfo` for RSA keys?**
   - _Answer:_ DNS `p=` records wrap RSA public keys in DER `SubjectPublicKeyInfo`, while `ring::signature::RSA_PKCS1_2048_8192_SHA256` expects the inner PKCS#1 `RSAPublicKey` sequence.
