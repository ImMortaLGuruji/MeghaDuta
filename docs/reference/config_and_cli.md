# Configuration & CLI Reference

Single-source reference synced directly to `kernel/meghaduta-config/src/lib.rs` and `apps/*/src/main.rs`.

---

## 1. Configuration Precedence

1. CLI flags (e.g., `--port-relay`, `--batch-size`)
2. Environment variables (`MEGHADUTA__*`)
3. TOML config file (`--config path/to/config.toml`)
4. Built-in defaults

Unknown TOML keys are rejected strictly (`#[serde(deny_unknown_fields)]`). Top-level `version = 1` is mandatory.

---

## 2. TOML Schema & Environment Overrides

| Key                              | Type                   | Default                              | Env Override                                | Notes                                                  |
| :------------------------------- | :--------------------- | :----------------------------------- | :------------------------------------------ | :----------------------------------------------------- |
| `version`                        | `u32`                  | _(required)_                         | -                                           | Must be `1`.                                           |
| `server.hostname`                | `String`               | `"localhost"`                        | `MEGHADUTA__SERVER__HOSTNAME`               | Announced in banners & DSNs.                           |
| `server.local_domains`           | `Vec<String>`          | `["localhost"]`                      | `MEGHADUTA__SERVER__LOCAL_DOMAINS` (CSV)    | Accepted on Port 25 & delivered locally by `worker`.   |
| `server.max_message_size_bytes`  | `usize`                | `36700160`                           | `MEGHADUTA__SERVER__MAX_MESSAGE_SIZE_BYTES` | 35 MiB ceiling (`SIZE`).                               |
| `server.inactivity_timeout_secs` | `u64`                  | `30`                                 | -                                           | Per-read socket idle timeout.                          |
| `server.max_connections`         | `usize`                | `1024`                               | -                                           | Global concurrency cap.                                |
| `server.max_connections_per_ip`  | `usize`                | `32`                                 | -                                           | Per-IP (IPv6 `/64`) concurrency cap.                   |
| `smtp.relay_listen`              | `String`               | `"0.0.0.0:25"`                       | `MEGHADUTA__SMTP__RELAY_LISTEN`             | MX relay listener.                                     |
| `smtp.submission_listen`         | `String`               | `"0.0.0.0:587"`                      | `MEGHADUTA__SMTP__SUBMISSION_LISTEN`        | `STARTTLS` submission.                                 |
| `smtp.submissions_listen`        | `String`               | `"0.0.0.0:465"`                      | `MEGHADUTA__SMTP__SUBMISSIONS_LISTEN`       | Implicit TLS submission.                               |
| `smtp.max_recipients`            | `usize`                | `100`                                | -                                           | `RCPT TO` cap per txn.                                 |
| `imap.listen`                    | `String`               | `"0.0.0.0:993"`                      | `MEGHADUTA__IMAP__LISTEN`                   | IMAP4rev2 listener.                                    |
| `pop3.listen`                    | `String`               | `"0.0.0.0:995"`                      | `MEGHADUTA__POP3__LISTEN`                   | POP3 listener.                                         |
| `storage.backend`                | `String`               | `"maildir"`                          | `MEGHADUTA__STORAGE__BACKEND`               | `"maildir"` or `"sqlite"` (WAL).                       |
| `storage.maildir_root`           | `PathBuf`              | `"/var/mail/meghaduta"`              | `MEGHADUTA__STORAGE__MAILDIR_ROOT`          | Immutable Maildir++ payloads (+ Maildir metadata).     |
| `storage.spool_dir`              | `PathBuf`              | `"/var/spool/meghaduta"`             | `MEGHADUTA__STORAGE__SPOOL_DIR`             | Queue/delivery spools & default SQLite/search root.    |
| `storage.sqlite_path`            | `Option<PathBuf>`      | `None`                               | `MEGHADUTA__STORAGE__SQLITE_PATH`           | Defaults to `<spool_dir>/meghaduta.db`.                |
| `storage.search_enabled`         | `bool`                 | `false`                              | `MEGHADUTA__STORAGE__SEARCH_ENABLED`        | Enables Tantivy indexing (`worker`) & query (`imapd`). |
| `storage.search_index_path`      | `Option<PathBuf>`      | `None`                               | `MEGHADUTA__STORAGE__SEARCH_INDEX_PATH`     | Defaults to `<spool_dir>/search_index`.                |
| `storage.search_commit_max_docs` | `usize`                | `100`                                | `MEGHADUTA__STORAGE__SEARCH_COMMIT_MAX_DOCS` | Pending writes before auto-commit (`0` = immediate).  |
| `storage.search_commit_interval_secs` | `u64`             | `5`                                  | `MEGHADUTA__STORAGE__SEARCH_COMMIT_INTERVAL_SECS` | Timer flush interval in seconds (`0` = immediate). |
| `tls.cert_path`                  | `PathBuf`              | `"/etc/meghaduta/tls/fullchain.pem"` | `MEGHADUTA__TLS__CERT_PATH`                 | PEM certificate chain.                                 |
| `tls.key_path`                   | `PathBuf`              | `"/etc/meghaduta/tls/privkey.pem"`   | `MEGHADUTA__TLS__KEY_PATH`                  | PKCS#8 / PKCS#1 / SEC1 PEM key.                        |
| `telemetry.level`                | `String`               | `"info"`                             | `MEGHADUTA__TELEMETRY__LEVEL`               | `EnvFilter` directive.                                 |
| `telemetry.json`                 | `bool`                 | `true`                               | `MEGHADUTA__TELEMETRY__JSON`                | JSON vs compact console logs.                          |
| `security.admin_token`           | `Option<SecretString>` | `None`                               | -                                           | Redacted from logs/debug.                              |
| `security.require_tls_for_auth`  | `Option<bool>`         | `Some(true)`                         | `MEGHADUTA__SECURITY__REQUIRE_TLS_FOR_AUTH` | RFC 8314 TLS gate.                                     |
| `security.users_path`            | `Option<PathBuf>`      | `None`                               | `MEGHADUTA__SECURITY__USERS_PATH`           | Argon2id `username:phc_hash` file.                     |
| `outbound.starttls_enabled`      | `bool`                 | `true`                               | `MEGHADUTA__OUTBOUND__STARTTLS_ENABLED`     | Opportunistic outbound `STARTTLS` (RFC 3207).          |
| `outbound.require_tls`           | `bool`                 | `false`                              | `MEGHADUTA__OUTBOUND__REQUIRE_TLS`          | Reject plaintext-only remote MX targets.               |
| `outbound.require_tls_domains`   | `Vec<String>`          | `[]`                                 | -                                           | Per-domain strict TLS enforcement (`exact`/`.suffix`). |
| `dkim.keys`                      | `Vec<DkimKeyEntry>`    | `[]`                                 | -                                           | Dual RSA/Ed25519 PKCS#8 PEM signing keys.              |
| `dmarc.reporting_enabled`        | `bool`                 | `false`                              | -                                           | Enable bounded DMARC aggregate report collection.      |
| `dmarc.org_name`                 | `String`               | `"MeghaDuta"`                        | -                                           | `<org_name>` in RFC 7489 XML reports.                  |
| `dmarc.contact_email`            | `String`               | `"dmarc-reports@localhost"`          | -                                           | `<email>` in RFC 7489 XML reports.                     |
| `dmarc.max_buckets`              | `usize`                | `10000`                              | -                                           | Max distinct observation buckets in memory.            |

---

## 3. Binary CLI Commands

| Binary              | Invocation                                                                                                                  |
| :------------------ | :-------------------------------------------------------------------------------------------------------------------------- |
| **`smtpd`**         | `smtpd [--config <PATH>] [--port-relay <PORT>] [--port-submission <PORT>] [--port-submissions <PORT>]`                      |
| **`imapd`**         | `imapd [--config <PATH>] [--port <PORT>]`                                                                                   |
| **`pop3d`**         | `pop3d [--config <PATH>] [--port <PORT>]`                                                                                   |
| **`worker`**        | `worker [--config <PATH>] [--batch-size <N>]` _(default `32`)_                                                              |
| **`meghaduta-cli`** | `meghaduta-cli config-check --config <PATH>`                                                                                |
|                     | `meghaduta-cli hash-password (--password-stdin \| --password <PW>)`                                                         |
|                     | `meghaduta-cli user-add --users-file <PATH> --username <USER> (--password-stdin \| --password <PW>)`                        |
|                     | `meghaduta-cli mailbox-list --maildir-root <PATH> [--sqlite-path <DB>] --user <USER> [--folder INBOX]`                      |
|                     | `meghaduta-cli search-rebuild --maildir-root <PATH> [--sqlite-path <DB>] --index-path <DIR> --user <USER> [--folder INBOX]` |
|                     | `meghaduta-cli search-query --index-path <DIR> --user <USER> [--folder <NAME>] --query <TEXT> [--limit 20]`                 |
|                     | `meghaduta-cli migrate-users --maildir-root <PATH> [--sqlite-path <DB>]`                                                    |
