# Deep Dive 2 - MIME, Encodings & Parser-Bomb Defenses

> **Purpose:** Complete bit-level reference for RFC 2045-2049 (MIME), RFC 2047 (encoded headers), multipart boundary mechanics, and the adversarial inputs mail parsers face on the public Internet.

---

## 1. Why MIME Exists

Early RFC 821/822 assumed every email was 7-bit US-ASCII prose (`0x01..=0x7F`), with lines under 1,000 octets. Sending a PDF, PNG, or UTF-8 string like `MeghaDūta` directly broke legacy 7-bit relays (which masked off bit 7, turning `0xC5` into `0x45`!). MIME solves this purely at the message layer with five RFCs:

| RFC          | Scope                                                                                                             |
| :----------- | :---------------------------------------------------------------------------------------------------------------- |
| **RFC 2045** | Format of message bodies (`MIME-Version`, `Content-Type`, `Content-Transfer-Encoding`, Base64, Quoted-Printable). |
| **RFC 2046** | Media types (`text`, `image`, `audio`, `video`, `application`, `message`, `multipart`).                           |
| **RFC 2047** | Non-ASCII text inside RFC 5322 headers (`=?charset?encoding?encoded-text?=`).                                     |
| **RFC 2048** | Registration procedures for media types (later updated by RFC 6838).                                              |
| **RFC 2049** | Conformance criteria and examples.                                                                                |
| **RFC 2183** | `Content-Disposition` (`inline` vs `attachment; filename="..."`).                                                 |

---

## 2. Core MIME Headers

- **`MIME-Version: 1.0`** - Signals that MIME headers govern body interpretation.
- **`Content-Type: <type>/<subtype>; param="value"`** - Defaults to `text/plain; charset=us-ascii` when absent.
  - `text/plain; charset=utf-8`
  - `text/html; charset=utf-8`
  - `multipart/mixed; boundary="outer"` - unrelated parts (body + attachments)
  - `multipart/alternative; boundary="alt"` - same content in increasing fidelity (MUAs pick the _last_ part they can render: `text/html` after `text/plain`)
  - `multipart/related; boundary="rel"` - compound document where HTML references sibling parts via `Content-ID: <img1@example.com>` and `<img src="cid:img1@example.com">`
  - `multipart/report; report-type=delivery-status; boundary="dsn"` - RFC 3464 bounce reports
  - `message/rfc822` - an entire email encapsulated as an attachment
  - `application/pdf`, `application/octet-stream` - binary attachments
- **`Content-Transfer-Encoding`** - Describes how the raw payload was transformed for 7-bit transit:
  - `7bit` (default): US-ASCII only, lines ≤ 998 octets.
  - `8bit`: octets `0x80..=0xFF` allowed (requires SMTP `8BITMIME` extension), lines ≤ 998 octets, no `NUL`.
  - `binary`: arbitrary octets including `NUL`, no line-length guarantee (not safe over standard 7-bit SMTP `DATA`).
  - `quoted-printable`: preserves printable ASCII, escapes everything else as `=XX`.
  - `base64`: packs arbitrary binary bytes into 64 ASCII characters.

---

## 3. Base64 Encoding & Decoding - Bit-Level Walkthrough (RFC 2045 §6.8)

Base64 maps **3 raw bytes (24 bits)** → **4 printable 6-bit symbols** using alphabet `A-Z` (0-25), `a-z` (26-51), `0-9` (52-61), `+` (62), `/` (63), with `=` as padding.

**Example - encoding `"Hi!"` (`0x48 0x69 0x21`):**

```text
Bytes:       'H' = 0x48      'i' = 0x69      '!' = 0x21
Binary:      01001000        01101001        00100001
Regroup 6b:  010010   000110   100100   100001
Decimal:       18        6       36       33
Base64:        'S'      'G'      'k'      'h'
```

Result: `"SGkh"`.

**Padding rules (when input length is not a multiple of 3):**

- **1 remaining byte (8 bits):** split into two 6-bit groups (pad last with 4 zero bits) → 2 chars + `==`.
- **2 remaining bytes (16 bits):** split into three 6-bit groups (pad last with 2 zero bits) → 3 chars + `=`.
- **Size expansion:** $\lceil N / 3 \rceil \times 4 \approx 1.333\times$ raw size (plus `<CRLF>` wrapped every 76 chars per RFC 2045 §6.8).
- **Whitespace:** Decoders ignore ASCII whitespace (`\r`, `\n`, ` `, `\t`) inside MIME Base64 streams, and **must** reject invalid characters, excessive padding (`> 2` `=`), or non-padding bytes after `=`.

See [`mail/meghaduta-mime/src/encoding.rs`](../../mail/meghaduta-mime/src/encoding.rs) for MeghaDūta's strict implementation of `decode_base64`.

---

## 4. Quoted-Printable (RFC 2045 §6.7)

Ideal for mostly-ASCII text containing occasional accents or symbols:

- Printable ASCII bytes (`33..=60`, `62..=126`), spaces, and tabs remain verbatim (trailing spaces before `<CRLF>` must be encoded as `=20` so relays don't strip them).
- `=` (`0x3D`) and any byte outside printable ASCII are encoded as `=` followed by two uppercase hex digits (e.g., UTF-8 `ū` = `0xC5 0xAB` → `=C5=AB`).
- **Soft line break:** `=<CRLF>` at the end of a line keeps lines ≤ 76 characters without introducing a real newline when decoded.

**Example:**

```text
Subject: MeghaD=C5=ABta
A very long sentence wrapped safely for legacy relays =\r\nright here.
```

Decodes to `MeghaDūta` and `A very long sentence wrapped safely for legacy relays right here.`.

---

## 5. RFC 2047 Encoded-Words in Headers

Because `Content-Transfer-Encoding` applies only to **bodies**, headers like `Subject:` and `From:` display names use inline encoded-words:

```text
=?charset?encoding?encoded-text?=
```

- `charset`: e.g., `UTF-8`, `US-ASCII` (older mail may use `ISO-8859-1`).
- `encoding`: `B` (Base64) or `Q` (Quoted-Printable variant where `_` represents space `0x20`).
- **Example:** `=?UTF-8?B?SGVsbG8gV29ybGQ=?=` → `"Hello World"`.
- **Example:** `=?UTF-8?Q?MeghaD=C5=ABta_v0.1?=` → `"MeghaDūta v0.1"`.
- **Safety rule:** RFC 2047 encoded-words MUST NOT decode into header-injection characters (`\r`, `\n`, `\0`) that get re-serialized as raw header lines. MeghaDūta keeps raw `Header.value` intact and decodes on demand via `Header::decoded_value()`.

---

## 6. Multipart Boundary Mechanics (RFC 2046 §5.1.1)

Given `Content-Type: multipart/mixed; boundary="abc"`:

- **Delimiter line:** `--abc` (starts a new child part; note the two leading hyphens).
- **Closing delimiter:** `--abc--` (ends the container; everything after is the ignored _epilogue_).
- **Preamble:** Everything before the first `--abc` (ignored by MIME-aware MUAs, traditionally holds `"This is a multi-part message in MIME format."`).
- **Boundary length:** `1..=70` characters; must not appear inside any child body.
- **Recursive tree:** Each child part starts with its own miniature RFC 5322 header block (`Content-Type`, `Content-Transfer-Encoding`, `Content-Disposition`), blank `<CRLF><CRLF>`, and body - which can itself be another `multipart/*`!

---

## 7. Parser Bombs & Adversarial Edge Cases

| Attack                                       | How It Breaks Naive Parsers                                                                                                | MeghaDūta Ceiling                                                                                                                       |
| :------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- |
| **Nesting bomb**                             | 10,000 nested `multipart/mixed` containers trigger stack overflow in recursive descent.                                    | `MAX_MIME_DEPTH = 10`                                                                                                                   |
| **Part-multiplying bomb**                    | 500,000 tiny `--b\r\n\r\nx\r\n` parts exhaust heap RAM (`Vec<MimePart>`).                                                  | `MAX_MIME_PARTS = 1,000`                                                                                                                |
| **Header flooding**                          | 50 MB of `X-Spam: aaa...` headers stalls regexes and allocates huge maps.                                                  | `MAX_HEADER_BLOCK_BYTES = 65,536` (64 KB)                                                                                               |
| **Line-length overflow**                     | 100 MB line with no `<CRLF>` causes unbounded buffer growth.                                                               | `MAX_LINE_LEN = 1,000` octets                                                                                                           |
| **Parser differential (boundary confusion)** | Malformed unclosed boundaries or duplicate `Content-Type` headers make antivirus scan part A while the MUA renders part B. | Strict missing-closing-boundary rejection, `NUL` rejection, bare `<CR>`/`<LF>` rejection, duplicate `From:` rejection                   |
| **Zip/Base64 expansion**                     | Small compressed or repeated base64 payload expands on decode.                                                             | Bounded message `SIZE` (35 MiB default) + caller controls when `decode_body()` runs (lazy decoding via zero-copy `bytes::Bytes` slices) |

> **Honest v0.1.x implementation note:** `MimeParser` enforces zero-copy slicing over an in-memory `bytes::Bytes` buffer (preventing payload copies across the tree), rather than an incremental byte-by-byte async stream. If you add true streaming later, keep the exact same 4 hard ceilings above.
