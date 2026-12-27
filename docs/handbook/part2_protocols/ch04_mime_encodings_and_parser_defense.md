# Chapter 4 - MIME, Encodings & Parser Defense

> **Part II: Protocols on the Wire**  
> **Previous:** [Chapter 3 - Message Format & SMTP](ch03_message_format_and_smtp.md) | **Next:** [Chapter 5 - Outbound Delivery, DNS & DSNs](ch05_outbound_delivery_dns_and_dsn.md)

SMTP guarantees clean line framing, but its historical payload format only understood 7-bit US-ASCII lines shorter than 1,000 octets. **MIME (Multipurpose Internet Mail Extensions, RFC 2045-2049)** turns that flat text stream into a typed, recursive tree capable of carrying Unicode text, HTML, images, encrypted signatures, and arbitrary binary attachments - while making the MIME parser one of the most heavily attacked components of any mail server.

---

## 4.1 Core MIME Headers (RFC 2045 & RFC 2183)

| Header                       | Example                                                | Meaning                                                                                                       |
| :--------------------------- | :----------------------------------------------------- | :------------------------------------------------------------------------------------------------------------ |
| `MIME-Version:`              | `1.0`                                                  | Signals MIME semantics (must be `1.0`).                                                                       |
| `Content-Type:`              | `multipart/mixed; boundary="b1"`                       | Media type, subtype, and parameters (`charset`, `boundary`, `name`). Default: `text/plain; charset=us-ascii`. |
| `Content-Transfer-Encoding:` | `base64`, `quoted-printable`, `7bit`, `8bit`, `binary` | How raw bytes were encoded for wire transport.                                                                |
| `Content-Disposition:`       | `attachment; filename="report.pdf"`                    | `inline` (render in body) vs `attachment` (save as file).                                                     |
| `Content-ID:`                | `<logo@example.com>`                                   | Identifier for `cid:` inline HTML references inside `multipart/related`.                                      |

### Typed `ContentType` Hierarchy in `meghaduta-mime`

In `mail/meghaduta-mime/src/types.rs`, headers are parsed into strongly typed variants instead of raw stringly-typed bags:

- `ContentType::Text { subtype, charset }` (`text/plain`, `text/html`)
- `ContentType::Multipart { subtype, boundary }` (requires `boundary`, strictly `1..=70` octets!)
- `ContentType::Message { subtype }` (`message/rfc822`, `message/delivery-status`)
- `ContentType::Application { subtype }` (`application/pdf`, `application/octet-stream`)
- `ContentType::Other { media_type, subtype, params }`

---

## 4.2 Multipart Tree Structure

A `multipart/*` body splits into child **MIME entities**, each separated by `--<boundary><CRLF>` and terminated by `--<boundary>--`:

```mermaid
flowchart TD
    ROOT["Root: multipart/mixed; boundary='outer'"]
    ALT["Part 0: multipart/alternative; boundary='inner'"]
    TXT["Part 0.0: text/plain\n(quoted-printable)"]
    HTML["Part 0.1: text/html\n(base64)"]
    PDF["Part 1: application/pdf\n(base64, attachment)"]

    ROOT --> ALT
    ROOT --> PDF
    ALT --> TXT
    ALT --> HTML
```

Common multipart subtypes:

- **`multipart/mixed`:** Independent sequential parts (body + attachments).
- **`multipart/alternative`:** Same content in increasing richness (`text/plain` first, `text/html` last; clients pick the richest they support).
- **`multipart/related`:** Primary part (HTML) plus referenced resources (`cid:` images).
- **`multipart/signed`:** Payload + detached cryptographic signature (PGP/MIME, S/MIME).
- **`multipart/report`:** Machine-readable delivery reports / DSNs (RFC 3464, [Chapter 5](ch05_outbound_delivery_dns_and_dsn.md)).

### Boundary Rules & Preamble/Epilogue

- Text before the first `--boundary` is the **preamble** (ignored by MIME-aware clients; often says _"This is a multi-part message in MIME format."_).
- Text after `--boundary--` is the **epilogue** (ignored).
- A boundary must be unique and `1..=70` characters long (RFC 2046 §5.1.1).

---

## 4.3 Bit-Level Encoding Math

### 1. Base64 (RFC 2045 §6.8 / RFC 4648)

Base64 encodes **3 raw bytes (24 bits)** into **4 printable ASCII characters** (6 bits each) from the 64-symbol alphabet `A-Z` (`0..25`), `a-z` (`26..51`), `0-9` (`52..61`), `+` (`62`), `/` (`63`), with `=` for padding.

**Worked example:** Encode ASCII `"Man"` (`0x4D 0x61 0x6E`):

| Step            | Byte 0 (`'M'`)  | Byte 1 (`'a'`)  |          Byte 2 (`'n'`)           |
| :-------------- | :-------------: | :-------------: | :-------------------------------: |
| Decimal         |      `77`       |      `97`       |               `110`               |
| Binary (8-bit)  |   `01001101`    |   `01100001`    |            `01101110`             |
| Regroup (6-bit) | `010011` (`19`) | `010110` (`22`) | `000101` (`5`) \| `101110` (`46`) |
| Alphabet char   |     **`T`**     |     **`W`**     |        **`F`** \| **`u`**         |

Result: `"TWFu"`.

**Padding rules:**

- **1 remaining byte** (8 bits): pad to 12 bits with four `0` bits -> emit 2 chars + `==`.
- **2 remaining bytes** (16 bits): pad to 18 bits with two `0` bits -> emit 3 chars + `=`.
- **Overhead:** Exact size expansion is $\lceil n / 3 \rceil \times 4 \approx \mathbf{+33.3\%}$ (plus line wrapping every 76 chars per RFC 2045 §6.8, adding ~2.6% for `<CRLF>`).

**Decoding (`decode_base64`):** Ignore ASCII whitespace (`\r`, `\n`, `SP`, `HTAB`), group 4 symbols, validate padding placement (never `=` in positions 0 or 1, never non-`=` after `=`), and recombine 24 bits back into 1, 2, or 3 bytes.

### 2. Quoted-Printable (RFC 2045 §6.7)

Ideal for text that is mostly ASCII (e.g., English with occasional accented characters or euro signs):

- Printable ASCII bytes `33..=126` (except `=` `61`), `SP` (`32`), and `HTAB` (`9`) pass through literally.
- Any other byte (including `=` itself and high bytes `>= 128`) becomes **`=XX`** (two uppercase hex digits).
  - Example: UTF-8 `é` is `0xC3 0xA9` -> `=C3=A9`.
  - Example: literal `=` (`0x3D`) -> `=3D`.
- **Soft line break:** `=<CRLF>` wraps lines to `<= 76` chars without inserting a newline into the decoded output.
- **Trailing whitespace:** Spaces/tabs at the end of a line before `<CRLF>` must be encoded (`=20`, `=09`) so intermediate relays cannot silently strip them.

**Worked example:**

```text
Encoded:  Caf=C3=A9=20notes!=\r\n\r\nContinued on next line.
Decoded:  Café notes!Continued on next line.
```

### 3. RFC 2047 Encoded-Words (Non-ASCII Headers)

RFC 5322 headers cannot contain raw UTF-8 on legacy 7-bit relays. RFC 2047 wraps short header chunks as:

```text
=?<charset>?<encoding>?<encoded-text>?=
```

- `<encoding>` is **`B`** (Base64) or **`Q`** (Quoted-Printable variant where `_` represents space `0x20`).
- Example: `Subject: =?UTF-8?B?SGVsbG8gV29ybGQ=?=` decodes to `"Hello World"`.
- Example: `Subject: =?UTF-8?Q?Caf=C3=A9_Menu?=` decodes to `"Café Menu"`.
- MeghaDūta decodes these transparently via `Header::decoded_value()` -> `decode_rfc2047_words()`.

---

## 4.4 Parser-Bomb Attack Taxonomy & MeghaDūta Ceilings

Recursive MIME parsers are classic DoS and security-bypass targets:

| Attack                     | Mechanism                                    | Failure Without Guardrail        | MeghaDūta Ceiling (`meghaduta-mime`)             |
| :------------------------- | :------------------------------------------- | :------------------------------- | :----------------------------------------------- |
| **Deep nesting bomb**      | 10,000 nested `multipart/mixed` boundaries   | Stack overflow / OOM crash       | **`MAX_MIME_DEPTH = 10`**                        |
| **Part count explosion**   | 100,000 tiny leaf parts in one email         | CPU/heap exhaustion              | **`MAX_MIME_PARTS = 1,000`**                     |
| **Header block bloat**     | 50 MiB of `X-Pad:` headers                   | Buffer/regex DoS                 | **`MAX_HEADER_BLOCK_BYTES = 65,536` (64 KiB)**   |
| **Oversized line**         | 10 MiB line with no `<CRLF>`                 | Line-buffer OOM                  | **`MAX_LINE_LEN = 1,000` octets**                |
| **Smuggling / bare LF**    | `<LF>` without `<CR>`, or `NUL` byte         | Upstream/downstream desync       | **Strict `<CRLF>`, zero `NUL` bytes**            |
| **Duplicate `From:`**      | Two `From:` headers (`ceo@bank` + `me@evil`) | Verifier checks #1, MUA shows #2 | **`MimeError::DuplicateFromHeader`**             |
| **Malformed hex / Base64** | `=ZZ` or truncated Base64                    | Panic on unwrap/slice            | **Typed `MimeError::DecodeError` (zero panics)** |

```mermaid
flowchart LR
    RAW["Raw Bytes (bytes::Bytes)"]
    L1["1. Byte Scan:\nNo NUL, no bare LF/CR,\nlines <= 1,000 octets"]
    L2["2. Header Block:\n<= 64 KiB, no dup From:,\nparse Content-Type"]
    L3["3. Recursive Tree:\ndepth <= 10,\ntotal parts <= 1,000"]
    L4["4. Zero-Copy Output:\nMimeTree { root: MimePart }\nPartBody::Leaf(Bytes)"]

    RAW --> L1 --> L2 --> L3 --> L4
```

### Zero-Copy Design (`bytes::Bytes`)

Every `PartBody::Leaf(Bytes)` holds a **reference-counted slice** pointing directly into the original message buffer (`bytes::Bytes::slice`). Parsing a 25 MiB message produces a structured `MimeTree` without duplicating 25 MiB of raw payload across every MIME node! Only when `part.decode_body()` is explicitly called (for example during `worker`'s SHA-256 attachment deduplication) are Base64/QP bytes decoded.

---

## Where We Go Next

We now know how a mail server accepts an SMTP stream and safely parses its recursive MIME payload. Next, let's follow the _other_ direction: how does MeghaDūta discover destination servers via DNS, avoid Server-Side Request Forgery (SSRF) and mail loops, retry `4xx` failures, and generate standards-compliant RFC 3464 bounce messages?

Continue to **[Chapter 5 - Outbound Delivery, DNS & DSNs](ch05_outbound_delivery_dns_and_dsn.md)**.
