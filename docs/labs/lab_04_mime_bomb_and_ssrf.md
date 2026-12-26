# Lab 4 - MIME Parser Bombs & SSRF Guardrails

**Goal:** Understand and run MeghaDūta's built-in DoS and SSRF defense tests.

---

## Step 1: Run the Bounded Parser & SSRF Unit Tests

```sh
cargo test -p meghaduta-mime
cargo test -p meghaduta-delivery ssrf_guard_blocks_private_loopback_and_link_local
```

Inspect [`mail/meghaduta-mime/src/lib.rs`](../../mail/meghaduta-mime/src/lib.rs) and [`mail/meghaduta-delivery/src/ssrf.rs`](../../mail/meghaduta-delivery/src/ssrf.rs).

## Step 2: Try Breaking Every Ceiling (Mental Model + Custom Test)

Add a temporary test in `meghaduta-mime` or `meghaduta-delivery` for each:

1. A message with a **1,001-octet line** → `MimeError::LineTooLong`.
2. A **12-level nested** `multipart/mixed` bomb → `MimeError::MaxDepthExceeded`.
3. **1,001 child parts** in one `multipart/mixed` → `MimeError::MaxPartsExceeded`.
4. **70 KB of `X-Pad:` headers** → `MimeError::HeaderBlockTooLarge`.
5. An IPv4-mapped IPv6 address **`::ffff:169.254.169.254`** (AWS/cloud metadata SSRF!) → `is_routable_ip(...) == false`.

## Reflection Questions

1. Why is `169.254.169.254` especially dangerous if an MTA connects to it via a malicious MX record?
2. Why does `MimeParser` check `NUL` bytes and bare `<LF>` even though `SmtpCodec` already checked them? _(Hint: defense-in-depth! Messages can enter via IMAP `APPEND` or disk replay.)_
