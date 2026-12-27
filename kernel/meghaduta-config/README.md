# meghaduta-config

**Architectural layer:** Platform Kernel (Layer 4)  
**Workspace path:** `kernel/meghaduta-config/`  
**Status:** Implemented

Layered TOML `version = 1` configuration loader with `#[serde(deny_unknown_fields)]`, `MEGHADUTA__*` environment overrides, `Configurable` trait, and `ConfigReloader` watch channel.

---

## Responsibility & Public API

**Primary exports / interface:** `ServerConfig`, `ServerSection`, `SmtpSection`, `ImapSection`, `Pop3Section`, `StorageSection`, `TlsSection`, `TelemetrySection`, `SecuritySection`, `load_config`, `parse_config_str`, `validate_config`, `ConfigReloader`, `ConfigError`

See `src/` for full rustdoc documentation and the companion guide: [docs/reference/config_and_cli.md](../../docs/reference/config_and_cli.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `thiserror`, `serde`, `toml`, `secrecy`, `tokio`
- **MUST NOT depend on:** `mail/*`, `protocols/*`, `infrastructure/*`, `apps/*`

---

## Invariants

- Top-level `version = 1` is required.
- Unknown or misspelled keys fail parsing strictly.
- Secrets (`admin_token`) use `secrecy::SecretString` and are redacted in logs.

---

## Testing

```sh
cargo test -p meghaduta-config
```

---

## RFC & Architecture References

- **RFCs:** N/A (platform config)
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
