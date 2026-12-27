# meghaduta-mime

**Architectural layer:** Mail Platform (Layer 3)  
**Workspace path:** `mail/meghaduta-mime/`  
**Status:** Implemented (bounded zero-copy slicing over `Bytes`)

Bounded RFC 2045-2049 recursive MIME parser with Base64, Quoted-Printable, and RFC 2047 encoded-word decoders.

---

## Responsibility & Public API

**Primary exports / interface:** `MimeParser`, `MimeTree`, `MimePart`, `PartBody`, `ContentType`, `TransferEncoding`, `Header`, `decode_base64`, `decode_quoted_printable`, `decode_rfc2047_words`, `MimeError`

See `src/` for full rustdoc documentation and the companion guide: [Ch 04 - MIME & Parser Defense](../../docs/handbook/part2_protocols/ch04_mime_encodings_and_parser_defense.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `bytes`, `memchr`, `meghaduta-domain`
- **MUST NOT depend on:** `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Line length <= 1,000 octets, header block <= 64 KB, depth <= 10, total parts <= 1,000.
- Rejects `NUL`, bare `<CR>`/`<LF>`, and duplicate top-level `From:` headers.

---

## Testing

```sh
cargo test -p meghaduta-mime
```

---

## RFC & Architecture References

- **RFCs:** RFC 2045-2049, RFC 2047
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
