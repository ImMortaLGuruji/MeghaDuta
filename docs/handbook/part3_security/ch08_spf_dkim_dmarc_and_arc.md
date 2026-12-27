# Chapter 8 - SPF, DKIM, DMARC & ARC

> **Part III: Trust, Cryptography & Security**  
> **Previous:** [Chapter 7 - Transport Security, TLS & Secrets](ch07_transport_crypto_and_secrets.md) | **Next:** [Chapter 9 - POSIX Durability & Maildir++](../part4_storage/ch09_posix_durability_and_maildir.md)

Remember from [Chapter 1](../part1_foundations/ch01_anatomy_of_internet_email.md) that SMTP separates the **envelope sender** (`MAIL FROM:`) from the **display header** (`From:`), and neither is authenticated by RFC 5321. Solving domain spoofing required layering three complementary DNS-backed standards (plus a fourth for mailing lists): **SPF**, **DKIM**, **DMARC**, and **ARC**.

```mermaid
flowchart TB
    IN["Inbound Port 25 Message\n(Client IP + MAIL FROM + Headers + Body)"]
    SPF["1. SPF (RFC 7208)\nDoes Client IP match MAIL FROM domain's DNS?\n(Recursive: ip4, ip6, a, mx, include, redirect)"]
    DKIM["2. DKIM (RFC 6376 / 8301 / 8463)\nDo headers & body verify against d= / s= DNS key?\n(RingDkimVerifier: RSA-SHA256 & Ed25519)"]
    DMARC["3. DMARC (RFC 7489)\nDoes SPF or DKIM PASS *and* ALIGN with visible From:?\nCheck _dmarc.<from-domain> policy"]
    PASS["Accept (250 OK)\nPersist MailMetadata"]
    QUAR["Quarantine Hook\n(p=quarantine)"]
    REJ["Reject In-Band\n550 5.7.1 (p=reject)"]

    IN --> SPF
    IN --> DKIM
    SPF --> DMARC
    DKIM --> DMARC
    DMARC -->|"Pass (aligned)"| PASS
    DMARC -->|"Fail + p=quarantine"| QUAR
    DMARC -->|"Fail + p=reject"| REJ
    DMARC -->|"Fail + p=none"| PASS
```

---

## 8.1 SPF - Sender Policy Framework (RFC 7208)

SPF answers a narrow question: _"Is the connecting TCP peer IP authorized to emit mail for the `MAIL FROM` domain (or `EHLO` domain when `MAIL FROM:<>`)?"_

Domain owners publish a TXT record at the domain apex:

```text
example.com.  IN  TXT  "v=spf1 ip4:198.51.100.0/24 ip6:2001:db8::/32 mx include:_spf.google.com -all"
```

### Qualifiers (Prefixes)

|    Prefix     | Verdict    | Meaning                                   |
| :-----------: | :--------- | :---------------------------------------- |
| `+` (default) | `Pass`     | Explicitly authorized                     |
|      `-`      | `Fail`     | Explicitly forbidden ("hardfail")         |
|      `~`      | `SoftFail` | Not authorized, transitional ("softfail") |
|      `?`      | `Neutral`  | No assertion                              |

### Mechanism Evaluation & CIDR Bit-Masking

Mechanisms are evaluated **strictly left to right**; the first match terminates evaluation:

- **`ip4:<addr>[/<prefix>]` / `ip6:<addr>[/<prefix>]`:** No DNS query. Compares `(ip & mask) == (network & mask)` using bitmasks (`!0u32 << (32 - prefix)` for IPv4; `!0u128 << (128 - prefix)` for IPv6, handling `/0` and `/128` carefully to avoid shift overflow!).
- **`a` / `a:<domain>[/<cidr>]`:** Resolves `A`/`AAAA` for the current (or named) domain.
- **`mx` / `mx:<domain>[/<cidr>]`:** Resolves `MX` records, then `A`/`AAAA` for each exchange.
- **`include:<domain>`:** Recursively evaluates another domain's SPF record. Only a nested `Pass` triggers the outer qualifier (`-include:` flips it to `Fail`); nested `Fail`/`SoftFail`/`Neutral`/`None` simply continues scanning the outer record!
- **`redirect=<domain>`:** Replaces evaluation if no prior mechanism matched.
- **`all`:** Always matches (fallback rule).

### Anti-Amplification DNS Budgets (RFC 7208 §4.6.4)

Because an attacker controls `MAIL FROM`, malicious SPF records can turn a mail server into a DNS DDoS amplifier or infinite loop (`loop.example` -> `include:loop.example`).

`meghaduta-domain::SpfProcessor` enforces a shared `SpfBudget` across every recursive hop:

- **`MAX_SPF_LOOKUPS = 10`** total DNS-triggering mechanisms (`a`, `mx`, `ptr`, `include`, `exists`, `redirect`). Exceeding 10 -> **`AuthVerdict::PermError`**.
- **`MAX_SPF_VOID_LOOKUPS = 2`** lookups returning empty/NODATA responses. Exceeding 2 -> **`AuthVerdict::PermError`**.
- **`visited: HashSet<String>`** detects `include:` / `redirect=` cycles immediately -> **`AuthVerdict::PermError`**.

### SPF's Blind Spots

1. **Ignores the `From:` header** users actually see.
2. **Breaks on forwarding:** When `bob@university.edu` auto-forwards mail from `alice@bank.com` to `bob@gmail.com`, Gmail sees the **university's IP**, not the bank's IP -> SPF fails!

---

## 8.2 DKIM - DomainKeys Identified Mail (RFC 6376, 8301, 8463)

DKIM binds a cryptographic signature directly to the message headers and body, so **DKIM survives IP-changing forwarders** as long as headers/body stay intact.

### Anatomy of `DKIM-Signature`

```text
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed;
    d=example.org; s=s1;
    h=from:to:subject:date:message-id;
    bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;
    b=k7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=...
```

|  Tag  | Meaning                                                                         | Security Rule in MeghaDūta                                                                          |
| :---: | :------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------- |
| `v=`  | Version (`1`)                                                                   | Required                                                                                            |
| `a=`  | Algorithm (`rsa-sha256`, `ed25519-sha256`)                                      | Weak `rsa-sha1` rejected (`PermError`, RFC 8301)                                                    |
| `c=`  | Canonicalization `<hdr>/<body_canon>` (`simple` or `relaxed`)                   | Both implemented exactly in `dkim_crypto.rs`                                                        |
| `d=`  | Signing domain (SDID)                                                           | Used in DMARC alignment                                                                             |
| `s=`  | Selector                                                                        | Queries `<selector>._domainkey.<domain>` TXT                                                        |
| `h=`  | Colon-separated list of signed header names                                     | Matched **bottom-up** (RFC 6376 §5.4.2)                                                             |
| `bh=` | Base64 SHA-256 hash of canonicalized body                                       | Verified _before_ asymmetric signature check                                                        |
| `b=`  | Base64 signature over canonicalized `h=` + `DKIM-Signature` (with `b=` cleared) | Empty `b=` rejected                                                                                 |
| `l=`  | Partial body-length limit                                                       | **Rejected (`Fail`)**! Attackers can append forged content past byte `l=` while `bh=` still passes! |

### DNS Public Key Record

Query `<selector>._domainkey.<domain>` (using `Hostname::parse_dns_record_name`, which permits `_`):

```text
s1._domainkey.example.org.  IN  TXT  "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0..."
ed1._domainkey.example.org. IN  TXT  "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
```

- Empty `p=` means the key was **revoked** -> `AuthVerdict::Fail`.
- `k=rsa` requires strong key length (`ring::signature::RSA_PKCS1_2048_8192_SHA256`, enforcing >= 2048-bit RSA).
- `k=ed25519` expects a raw 32-byte public key (43-44 Base64 chars, RFC 8463).

### Step-by-Step Canonicalization (`mail/meghaduta-domain/src/dkim_crypto.rs`)

Because intermediate MTAs occasionally fold lines or normalize trailing spaces, DKIM supports two canonicalization modes:

| Mode          | Headers                                                                                                               | Body                                                                                                                                |
| :------------ | :-------------------------------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------- |
| **`simple`**  | Exact bytes preserved (including case & folding)                                                                      | Strip trailing empty CRLF lines; empty body becomes single `\r\n`                                                                   |
| **`relaxed`** | Lowercase header name, trim around `:`, unfold `\r\n`, collapse runs of `SP`/`HTAB` to single `SP`, trim trailing WSP | Trim trailing `SP`/`HTAB` per line, collapse internal WSP runs to single `SP`, strip trailing empty lines (empty body becomes `""`) |

**Exact signing input construction (RFC 6376 §3.7 & §5.4.2):**

1. Walk `h=` fields left to right. For each name, find the **bottom-most unused** matching header line in the message, mark it used, canonicalize it, and append `<CRLF>`.
2. Take the `DKIM-Signature` header itself, **clear the value between `b=` and the next `;` (or end)**, canonicalize it, and append **with NO trailing `<CRLF>`**.
3. Verify the RSA-SHA256 (after ASN.1 DER `SubjectPublicKeyInfo` unwrapping to raw PKCS#1 `RSAPublicKey`) or Ed25519 signature over those exact bytes using `ring::signature::UnparsedPublicKey`.

### Fail-Closed Design (`ADR-015`)

Notice the deliberate two-constructor design on `DkimProcessor`:

- `DkimProcessor::new(dns)` (no verifier attached) **never returns a fake `AuthVerdict::Pass`**; it validates header/key syntax and returns `AuthVerdict::TempError` so forged `DKIM-Signature` headers can never bypass DMARC `p=reject`!
- `DkimProcessor::with_verifier(dns, Arc::new(RingDkimVerifier::new()))` (wired in `apps/smtpd/src/main.rs`) performs real cryptographic verification and returns `Pass` only when both `bh=` and `b=` verify cryptographically.

---

## 8.3 DMARC - Alignment & Policy (RFC 7489)

SPF proves `MAIL FROM`. DKIM proves `d=`. **DMARC** ties them to the **`From:` header** users actually trust, and lets the domain owner publish an enforcement policy at `_dmarc.<from-domain>`:

```text
_dmarc.bank.example.  IN  TXT  "v=DMARC1; p=reject; adkim=s; aspf=r; rua=mailto:dmarc@bank.example"
```

### Alignment Truth Table

| Mode                       | `From:` Domain | Authenticated Domain (`MAIL FROM` or `d=`) |         Aligned?          |
| :------------------------- | :------------- | :----------------------------------------- | :-----------------------: |
| **Strict (`s`)**           | `bank.example` | `bank.example`                             |          **Yes**          |
| **Strict (`s`)**           | `bank.example` | `mail.bank.example`                        |          **No**           |
| **Relaxed (`r`, default)** | `bank.example` | `mail.bank.example`                        | **Yes** (same org domain) |
| **Relaxed (`r`)**          | `bank.example` | `evil-bank.example`                        |          **No**           |

> **DMARC passes** if and only if **`(SPF == Pass AND SPF aligned)` OR `(DKIM == Pass AND DKIM aligned)`**.

_(Note: MeghaDūta currently uses simplified last-two-label organizational-domain extraction; full Public Suffix List matching for multi-label TLDs like `.co.uk` is planned for a future release.)_

### Policy Enforcement (`p=`)

| Policy         | MeghaDūta Action (`DmarcProcessor`)                                                           |
| :------------- | :-------------------------------------------------------------------------------------------- |
| `p=none`       | Accept (`ProcessorOutcome::Continue`), record `AuthVerdict::Fail` in `MailMetadata`           |
| `p=quarantine` | Return `ProcessorOutcome::Quarantine` (invokes `IngressNotifier::on_mail_quarantined`)        |
| `p=reject`     | **Reject in-band** with **`550 5.7.1 DMARC policy reject`** during `DATA` (zero backscatter!) |

---

## 8.4 ARC - Authenticated Received Chain (RFC 8617)

When a **mailing list** receives Alice's DMARC-`p=reject` email, modifies `Subject:` by prepending `[rust-dev]`, and adds a footer:

- **SPF breaks** (mailing list IP != Alice's domain).
- **DKIM breaks** (`Subject:` and body changed).
- **DMARC fails** (`p=reject`)!

**ARC** solves this by letting the trusted intermediary seal the authentication verdicts it observed _before_ modifying the message into three chained header sets (`ARC-Authentication-Results`, `ARC-Message-Signature`, `ARC-Seal`, numbered `i=1`, `i=2`, ...). Downstream receivers can then inspect the chain to distinguish legitimate mailing-list relays from spoofers. _(ARC evaluation is planned beyond `v0.2.0`.)_

---

## 8.5 Complete Security Layer Matrix

| Layer           | Threat Stopped              | Mechanism                                                                  |
| :-------------- | :-------------------------- | :------------------------------------------------------------------------- |
| **Network**     | Slowloris, floods           | `ConnectionLimiter` (global + per-IP) + 30 s idle timeout                  |
| **Transport**   | Eavesdropping, MITM         | `rustls` TLS 1.2/1.3, Implicit TLS, `LOGINDISABLED`                        |
| **Submission**  | Password theft, open relay  | Argon2id + timing equalization, `local_domains`, sender auth               |
| **Framing**     | SMTP smuggling              | Strict `<CRLF>`, reject bare `<LF>`/`<CR>`/`NUL`, 1,000-octet cap          |
| **MIME Parser** | Bombs, header differentials | Depth `<= 10`, parts `<= 1,000`, header `<= 64 KiB`, no dup `From:`        |
| **Domain Auth** | `From:` spoofing, phishing  | Recursive SPF + `RingDkimVerifier` (RSA/Ed25519) + DMARC `550 5.7.1`       |
| **Outbound**    | SSRF, mail loops            | Private/loopback/`::ffff:` IPv4-mapped IPv6 block, self-MX block, `<>` DSN |

---

## Where We Go Next

A message has now survived hostile TCP framing, MIME bombs, TLS downgrade attempts, and cryptographic spoofing checks. Now comes the next systems-engineering hurdle: **durability and scale**.

In **Part IV: Storage, Durability & Full-Text Search**, we descend into the operating system kernel and storage engines:

- **[Chapter 9 - POSIX Durability & Maildir++](../part4_storage/ch09_posix_durability_and_maildir.md)** explains page caches, `fsync(2)`, `rename(2)`, Maildir++ layouts, and SHA-256 content-addressed attachment deduplication.
- **[Chapter 10 - SQLite WAL & Connection Pooling](../part4_storage/ch10_sqlite_wal_and_connection_pooling.md)** introduces ACID relational indexing, `BEGIN IMMEDIATE`, and cross-process leases.
- **[Chapter 11 - Full-Text Search with Tantivy](../part4_storage/ch11_full_text_search_with_tantivy.md)** builds a fast, strictly non-authoritative BM25 inverted index.
