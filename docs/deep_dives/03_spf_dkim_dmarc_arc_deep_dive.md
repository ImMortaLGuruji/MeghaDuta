# Deep Dive 3 - SPF, DKIM, DMARC & ARC (Complete Technical Manual)

> **Purpose:** Everything required to understand, debug, audit, and implement email-domain authentication and policy (RFC 7208, 6376, 7489, 8301, 8617) without referring to external specs.

---

## 1. Platform Authentication vs Email-Domain Authentication

Never confuse these two concepts:

- **User / Client Authentication (Platform Security):** _"Is this TCP client allowed to submit mail or read Alice's inbox?"_ Uses TLS + SASL `PLAIN`/`LOGIN` + Argon2id passwords on ports 587/465/993/995.
- **Email-Domain Authentication (SPF, DKIM, DMARC):** _"Is this remote MTA on Port 25 authorized to send mail claiming to be from `example.com`?"_ Uses DNS TXT records and asymmetric cryptography. No user password is involved.

---

## 2. Sender Policy Framework - SPF (RFC 7208)

### 2.1 What SPF Checks

SPF validates **one question**: _Is the connecting TCP client IP authorized by the domain in the SMTP `MAIL FROM` envelope (or `EHLO` domain if `MAIL FROM:<>` is null)?_

SPF does **not** inspect the RFC 5322 `From:` header shown to humans!

### 2.2 DNS Record Grammar

Published as a TXT record at the domain apex:

```dns
example.com. IN TXT "v=spf1 ip4:198.51.100.0/24 ip6:2001:db8::/32 include:_spf.mailhost.example -all"
```

Mechanisms are evaluated **left to right**; the first match returns its qualifier:

|   Qualifier   | Meaning                                                    | Result     |
| :-----------: | :--------------------------------------------------------- | :--------- |
| `+` (default) | Pass                                                       | `Pass`     |
|      `-`      | Hard fail                                                  | `Fail`     |
|      `~`      | Soft fail (suspicious, don't outright reject on SPF alone) | `SoftFail` |
|      `?`      | Neutral (no assertion)                                     | `Neutral`  |

| Mechanism                   |      Requires DNS Lookup?      | Semantics                                                           |
| :-------------------------- | :----------------------------: | :------------------------------------------------------------------ |
| `ip4:<cidr>` / `ip6:<cidr>` |               No               | Matches client IP directly against IPv4/IPv6 CIDR block.            |
| `a` / `a:<domain>/<cidr>`   |            **Yes**             | Resolves A/AAAA for target domain.                                  |
| `mx` / `mx:<domain>/<cidr>` | **Yes** (+ A/AAAA for each MX) | Resolves MX exchanges, then their A/AAAA records.                   |
| `include:<domain>`          |      **Yes** (recursive!)      | Evaluates target domain's SPF; only `Pass` matches the `include`.   |
| `exists:<domain>`           |            **Yes**             | Matches if an A lookup returns any record (macro-heavy).            |
| `ptr`                       |     **Yes** (deprecated!)      | Reverse + forward DNS check; slow and discouraged by RFC 7208 §5.5. |
| `redirect=<domain>`         |            **Yes**             | Modifier (evaluated only if nothing else matched).                  |
| `all`                       |               No               | Catch-all at the end (always matches).                              |

### 2.3 The 10-Lookup & 2-Void-Lookup DoS Limits (RFC 7208 §4.6.4)

An attacker could publish `include:a.evil` → `include:b.evil` → ... triggering thousands of DNS queries per inbound email (DNS amplification DoS). Therefore RFC 7208 mandates:

- **Max 10 DNS-querying mechanisms/modifiers** (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) across the entire recursive evaluation. Exceeding 10 → `PermError`.
- **Max 2 void lookups** (queries returning `NXDOMAIN` or zero answers). Exceeding 2 → `PermError`.
- `ip4`, `ip6`, and `all` cost **0 lookups** (always prefer CIDR blocks!).

### 2.4 All 7 SPF Results

`None` (no record), `Neutral` (`?all` or no match), `Pass` (`+`), `Fail` (`-`), `SoftFail` (`~`), `TempError` (DNS timeout/SERVFAIL → return `451`), `PermError` (syntax error, >10 lookups, >2 void lookups, multiple `v=spf1` records).

---

## 3. DomainKeys Identified Mail - DKIM (RFC 6376 & RFC 8301)

### 3.1 What DKIM Proves

A domain signs selected RFC 5322 headers and a SHA-256 hash of the body with its private key, placing the result in `DKIM-Signature:`. Any receiver can fetch the public key from DNS at:

```text
<selector>._domainkey.<domain>   IN TXT
```

Example:

```dns
s2026._domainkey.example.com. IN TXT "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."
```

Because DKIM signs **content** (not the connecting IP), it **survives simple store-and-forward relaying** where SPF breaks!

### 3.2 `DKIM-Signature` Tags

```text
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com;
    s=s2026; t=1766700000;
    h=from:to:subject:date:message-id;
    bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;
    b=dzdVyOfAKCdLXdJOc9G2q8LoXSlEniSbav+yuU4zGeeruD00lszZVoG4ZHRNiYzR...
```

| Tag        | Meaning                                                                            | Security Rule                                                                                                   |
| :--------- | :--------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------- |
| `v=1`      | Version                                                                            | Always `1`.                                                                                                     |
| `a=`       | Algorithm (`rsa-sha256`, `ed25519-sha256`)                                         | **RFC 8301:** Reject `rsa-sha1` and RSA keys `< 1024` bits (prefer `2048`-bit RSA or Ed25519).                  |
| `c=`       | Canonicalization (`header/body`)                                                   | `simple` or `relaxed` (e.g., `relaxed/relaxed`).                                                                |
| `d=`       | Signing domain                                                                     | Checked for DMARC alignment against visible `From:`.                                                            |
| `s=`       | Selector                                                                           | Forms `<s._domainkey.d>` DNS query.                                                                             |
| `h=`       | Signed header names (colon-separated)                                              | **Must include `from`** (RFC 6376 §5.4). Beware replay attacks if `subject`/`to`/`date` are omitted.            |
| `bh=`      | Base64 SHA-256 hash of canonicalized body                                          | Must match recomputed body hash **byte for byte**.                                                              |
| `b=`       | Base64 signature over canonicalized headers + `DKIM-Signature` (with `b=` emptied) | Must verify cryptographically against DNS `p=`.                                                                 |
| `l=`       | Body length limit (optional)                                                       | **Dangerous!** Lets an attacker append arbitrary unsigned text/HTML after byte `l`. MeghaDūta **rejects** `l=`. |
| `p=` (DNS) | Base64 public key                                                                  | Empty `p=` means **key revoked** → `Fail`.                                                                      |

### 3.3 Canonicalization Algorithms Step-by-Step

**`simple` header:** unchanged bytes.  
**`relaxed` header:**

1. Lowercase the header name (`From` → `from`).
2. Unfold continuation lines (remove `<CRLF>` before `SP`/`HTAB`).
3. Collapse consecutive `SP`/`HTAB` runs into a single `SP`.
4. Trim whitespace before `:` and after `:`, and trailing whitespace before `<CRLF>`.

Example: `Subject:  Hello\r\n\tWorld  \r\n` → `subject:Hello World\r\n`.

**`simple` body:**

- Empty body becomes `\r\n`.
- Strip extra empty trailing lines, leaving a single `\r\n` at end.

**`relaxed` body:**

1. Remove trailing `SP`/`HTAB` from the end of every line.
2. Collapse any run of `SP`/`HTAB` _inside_ a line to a single `SP`.
3. Remove all empty lines at the **end** of the body.
4. Ensure non-empty body ends with a single `\r\n`.

### 3.4 Exact Verification Algorithm

1. Extract & unfold `DKIM-Signature`. Verify `v=1`, `d=`, `s=`, `bh=`, `b=` exist and `l=` is absent.
2. Verify `from` appears in `h=` (and no unsigned duplicate `From:` exists).
3. Canonicalize the body per `c=` body mode → compute SHA-256 → Base64-compare against `bh=` (mismatch = `Fail`).
4. Fetch `<s._domainkey.d>` TXT record. Check `p=` is non-empty and RSA key ≥ 1024 bits (RFC 8301).
5. Build signing input: for each header name in `h=` (consuming **bottom-to-top** if repeated!), append canonicalized header + `\r\n`, then append the canonicalized `DKIM-Signature` header itself with the value of `b=` emptied (no trailing `\r\n`).
6. Verify cryptographic signature `b=` over signing input using public key `p=`.

> **MeghaDūta v0.1.0 Status (Fail-Closed):** See [`ADR-015`](../adr/ADR-015_fail_closed_auth_and_open_relay.md). `DkimProcessor` enforces tag/key hygiene and exposes the `DkimSignatureVerifier` port trait, **returning `TempError` (never a fake `Pass`)** until the `ring`-backed RSA-SHA256 / Ed25519 verifier is implemented in `v0.1.x`.

---

## 4. DMARC - Domain-based Message Authentication, Reporting & Conformance (RFC 7489)

### 4.1 Why Neither SPF Nor DKIM Alone Stops Phishing

- An attacker registers `evil.example`, publishes valid SPF + DKIM for `evil.example`, and sends:
  - `MAIL FROM:<a@evil.example>` → **SPF Pass**!
  - `DKIM-Signature: d=evil.example` → **DKIM Pass**!
  - `From: "CEO" <ceo@bank.example>` → **Human only sees `bank.example`!**

### 4.2 Identifier Alignment

Published at `_dmarc.<from-domain>` IN TXT:

```dns
_dmarc.bank.example. IN TXT "v=DMARC1; p=reject; sp=reject; aspf=r; adkim=r; pct=100; rua=mailto:dmarc@bank.example"
```

DMARC passes **if and only if**:

- `(SPF == Pass AND align(MAIL FROM domain, From domain, aspf))` **OR**
- `(DKIM == Pass AND align(DKIM d= domain, From domain, adkim))`

- **Relaxed (`r`, default):** Organizational domains match (e.g., `mail.bank.example` aligns with `bank.example`). Production systems use the **Public Suffix List (PSL)** so `co.uk` is not treated as an organizational domain!
- **Strict (`s`):** Exact FQDN match required (`mail.bank.example` ≠ `bank.example`).

### 4.3 Policy Actions

| `p=`         | Action on DMARC Fail                                                                                |
| :----------- | :-------------------------------------------------------------------------------------------------- |
| `none`       | Accept & deliver (monitoring mode; send aggregate `rua` XML reports).                               |
| `quarantine` | Accept, route to Junk/Spam folder or tag for review.                                                |
| `reject`     | **Refuse in-band during SMTP `DATA` with `550 5.7.1`** - never accept & bounce (zero backscatter!). |

---

## 5. Forwarding & ARC (RFC 8617 - Post-v0.1.x Roadmap)

When a mailing list or auto-forwarder relays mail:

1. It changes the connecting IP → **SPF breaks** (or fails alignment after SRS rewriting).
2. It adds `[List-Tag]` to `Subject:` or a footer to the body → **DKIM breaks**.
3. If the original sender had `p=reject`, the final receiver would wrongly drop the message!

**ARC (Authenticated Received Chain)** lets intermediaries seal the authentication verdicts they saw on arrival in a chain of `ARC-Authentication-Results`, `ARC-Message-Signature`, and `ARC-Seal` headers (`i=1, 2, ...`), allowing downstream receivers to weigh trusted forwarders.
