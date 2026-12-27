# Lab 4 - MIME Bombs & SSRF Defense

> **Previous:** [Lab 3 - Crash Consistency & Maildir++](lab_03_crash_consistency_maildir.md) | **Next:** [Lab 5 - Build a Custom Pipeline Processor](lab_05_build_custom_processor.md)  
> **Companion Reading:** [Chapter 4 - MIME & Parser Defense](../handbook/part2_protocols/ch04_mime_encodings_and_parser_defense.md) & [Chapter 5 - Outbound Delivery & SSRF](../handbook/part2_protocols/ch05_outbound_delivery_dns_and_dsn.md)

**Time:** 15 minutes | **Goal:** Verify every parser-bomb ceiling in `meghaduta-mime` and SSRF / IPv4-mapped IPv6 defenses in `meghaduta-delivery`.

---

## Exercise 1: Run MIME Guardrail Tests

```sh
cargo test -p meghaduta-mime
```

Verify each defense in `mail/meghaduta-mime/src/lib.rs`:

- **Line length > 1,000 octets** -> `MimeError::LineTooLong`
- **Bare `<LF>`** -> `MimeError::InvalidLineEnding`
- **`NUL` byte** -> `MimeError::NulByteNotAllowed`
- **Duplicate `From:`** -> `MimeError::DuplicateFromHeader`
- **11 nested multiparts** -> `MimeError::MaxDepthExceeded` (`MAX_MIME_DEPTH = 10`)
- **1,001 parts** -> `MimeError::MaxPartsExceeded` (`MAX_MIME_PARTS = 1000`)
- **Header block > 64 KiB** -> `MimeError::HeaderBlockTooLarge`

---

## Exercise 2: Run SSRF & Self-MX Tests

```sh
cargo test -p meghaduta-delivery
```

Inspect `mail/meghaduta-delivery/src/ssrf.rs`:

- Check how `IpAddr::V6(v6)` calls `v6.to_ipv4_mapped()` so an attacker publishing `AAAA ::ffff:127.0.0.1` or `::ffff:169.254.169.254` **cannot bypass IPv4 loopback/IMDS blocking**!
- Verify `DeliveryPlanner` also rejects MX exchanges pointing to `local_host` (self-MX loop prevention).

---

## Check Your Understanding (with Answers)

1. **Why is `PartBody::Leaf(Bytes)` zero-copy?**
   - _Answer:_ `Bytes::slice` returns a reference-counted view over the original message buffer without copying megabytes per node.
2. **How could an attacker bypass a naive IPv4-only SSRF check?**
   - _Answer:_ Using an IPv4-mapped IPv6 address such as `::ffff:127.0.0.1` or `::ffff:169.254.169.254`, or DNS rebinding pointing to RFC 1918 space.
3. **Why reject duplicate `From:` headers during both SMTP and MIME parsing?**
   - _Answer:_ If a DMARC verifier inspects the first `From:` while the recipient's MUA renders the second `From:`, attackers can pass DMARC with a spoofed display address.
