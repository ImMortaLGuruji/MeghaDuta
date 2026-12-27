# meghaduta-dns-hickory

**Architectural layer:** Infrastructure Adapter (Layer 5)  
**Workspace path:** `infrastructure/meghaduta-dns-hickory/`  
**Status:** Implemented

Async `DnsResolver` adapter backed by `hickory-resolver` with bounded 5s timeouts, DNSSEC validation enabled, proper `NoRecordsFound` handling, and `SpfLookupBudget`.

---

## Responsibility & Public API

**Primary exports / interface:** `HickoryDnsResolver`, `SpfLookupBudget`, `DnsError`, `DEFAULT_DNS_TIMEOUT`, `MAX_SPF_DNS_LOOKUPS`, `MAX_SPF_VOID_LOOKUPS`

See `src/` for full rustdoc documentation and the companion guide: [Ch 07 - TLS, Crypto & Secrets](../../docs/handbook/part3_security/ch07_transport_crypto_and_secrets.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `async-trait`, `tokio`, `tracing`, `hickory-resolver`, `meghaduta-domain`
- **MUST NOT depend on:** other `infrastructure/*`, `protocols/*`, `apps/*`

---

## Invariants

- Maps `NoRecordsFound` (`NXDOMAIN`/`NODATA`) to `Ok(vec![])` so RFC 5321 §5.1 implicit MX and SPF `None` work.
- Timeouts are bounded (default 5s).

---

## Testing

```sh
cargo test -p meghaduta-dns-hickory
```

---

## RFC & Architecture References

- **RFCs:** RFC 1035, RFC 5321 §5.1, RFC 7208 §4.6.4
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
