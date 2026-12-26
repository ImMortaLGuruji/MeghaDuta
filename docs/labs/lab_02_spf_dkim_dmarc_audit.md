# Lab 2 - Live SPF, DKIM & DMARC Audit

**Goal:** Inspect real DNS authentication records in the wild and trace how MeghaDūta's `auth_processors.rs` evaluates them.

---

## Step 1: Query Real Records with `dig` (or `Resolve-DnsName` on Windows)

```sh
# 1. MX records (lower preference = higher priority)
dig +short MX gmail.com

# 2. SPF record (count DNS-querying mechanisms: include/a/mx/exists/redirect!)
dig +short TXT gmail.com | grep v=spf1

# 3. DMARC policy
dig +short TXT _dmarc.gmail.com
```

## Step 2: Count the SPF 10-Lookup Budget

Expand one `include:` manually:

```sh
dig +short TXT _spf.google.com
```

Count every `include:`, `a`, `mx`, `ptr`, `exists:`, and `redirect=`. Note that `ip4:` and `ip6:` cost **0 lookups**.

## Step 3: Break & Test Alignment in Code

Read [`mail/meghaduta-domain/src/auth_processors.rs`](../../mail/meghaduta-domain/src/auth_processors.rs) and inspect the `forged_dkim_header_does_not_bypass_dmarc_reject` test:

- Why does `DkimProcessor::new(dns)` return `TempError` instead of `Pass`?
- What happens if `_dmarc.bank.example` says `p=reject; aspf=s` and `MAIL FROM` is `a@mail.bank.example` while `From:` is `ceo@bank.example`?
- Check `domains_align()` - which test covers strict vs relaxed alignment?

## Reflection Exercise

Pick a real domain you own or admire and write out its DMARC truth table assuming:

1. SPF `Pass` + unaligned, DKIM `None`
2. SPF `Fail`, DKIM `Pass` + aligned
3. Both fail under `p=reject` vs `p=quarantine` vs `p=none`.
