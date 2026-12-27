# meghaduta-cli

**Architectural layer:** Application Binary (Layer 1)  
**Workspace path:** `apps/meghaduta-cli/`  
**Status:** Implemented

Administrative CLI for config validation, Argon2id password hashing, atomic user provisioning (`--password-stdin`), Maildir/SQLite mailbox listing, and Tantivy search rebuild/query.

---

## Responsibility & Public API

**Primary exports / interface:** CLI: `config-check`, `hash-password`, `user-add`, `mailbox-list`, `search-rebuild`, `search-query`

See `src/` for full rustdoc documentation and the companion guide: [docs/reference/config_and_cli.md](../../docs/reference/config_and_cli.md).

---

## Dependencies

- **Runtime dependencies (from `Cargo.toml`):** `anyhow`, `tokio`, `clap`, `secrecy`, `meghaduta-config`, `meghaduta-security`, `meghaduta-domain`, `meghaduta-search`, `meghaduta-storage-maildir`, `meghaduta-storage-sqlite`
- **MUST NOT depend on:** library crates must never depend on `apps/*`

---

## Invariants

- Prefers `--password-stdin` to keep secrets out of shell history and process lists.

---

## Testing

```sh
cargo test -p meghaduta-cli
```

---

## RFC & Architecture References

- **RFCs:** RFC 9106
- **Full Crate Architecture:** [Ch 13 - Workspace Crates](../../docs/handbook/part5_architecture/ch13_workspace_crates_and_async_runtime.md)
- **Handbook Index:** [`docs/INDEX.md`](../../docs/INDEX.md)
