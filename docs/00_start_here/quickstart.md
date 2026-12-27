# Quickstart Guide - Running MeghaDūta Locally

This guide walks you from a fresh clone to sending, queuing, storing, and retrieving an email across MeghaDūta's daemons on your own machine - without needing public DNS, port 25 ISP access, or an external database.

---

## 1. Prerequisites

- **Rust 1.80+** (Edition 2021) with `cargo`, `rustfmt`, and `clippy`.
- **OpenSSL** (for generating a self-signed test TLS certificate).
- **Optional CLI tools:** `nc` / `netcat`, `openssl s_client`, or `swaks` for talking raw SMTP/IMAP/POP3.
- **Windows note:** If Windows Smart App Control blocks `target/debug/build/*.exe` (`os error 4551`), build and run tests either on a **Windows Dev Drive** or inside Docker:
  ```sh
  docker run --rm -v "$(pwd):/workspace" -w /workspace rust:1-slim cargo test --workspace
  ```

---

## 2. Build the Workspace

```sh
cargo build --workspace
```

The five runnable binaries are built under `target/debug/`:

| Binary          | Role                                                            | Default Ports       |
| :-------------- | :-------------------------------------------------------------- | :------------------ |
| `smtpd`         | Inbound relay & authenticated submission daemon                 | `25`, `587`, `465`  |
| `imapd`         | IMAP4rev2 + `IDLE` mailbox access daemon                        | `993`               |
| `pop3d`         | Legacy POP3 access daemon                                       | `995`               |
| `worker`        | Background queue processor & outbound relay engine              | None (headless)     |
| `meghaduta-cli` | Config validation, Argon2id user management, mailbox inspection | None (one-shot CLI) |

---

## 3. Create Local Directories, TLS Certificate, and a Test User

Using unprivileged ports (`> 1024`) avoids needing `sudo`:

```sh
mkdir -p ./local-run/{maildir,spool,tls}

# 1. Generate a self-signed X.509 certificate (PKCS#8 private key)
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout ./local-run/tls/privkey.pem \
  -out ./local-run/tls/fullchain.pem \
  -days 365 \
  -subj "/CN=localhost"

# 2. Provision user 'alice' with an Argon2id password hash (via stdin, not argv!)
printf '%s\n' 'correct-horse-battery-staple' | \
  ./target/debug/meghaduta-cli user-add \
    --users-file ./local-run/users.db \
    --username alice \
    --password-stdin
```

Inspect `./local-run/users.db` - it contains a single line formatted as `alice:$argon2id$v=19$...` with a random per-user CSPRNG salt. Plaintext passwords are never stored.

---

## 4. Create `config.toml` and Validate It

Copy [`config.example.toml`](../../config.example.toml) to `./local-run/config.toml` and point paths at `./local-run/`:

```toml
version = 1

[server]
hostname = "localhost"
local_domains = ["example.test", "localhost"]
max_message_size_bytes = 36700160
inactivity_timeout_secs = 60
max_connections = 128
max_connections_per_ip = 32

[smtp]
relay_listen = "127.0.0.1:2525"
submission_listen = "127.0.0.1:2587"
submissions_listen = "127.0.0.1:2465"
max_recipients = 50

[imap]
listen = "127.0.0.1:2993"

[pop3]
listen = "127.0.0.1:2995"

[storage]
backend = "maildir"
maildir_root = "./local-run/maildir"
spool_dir = "./local-run/spool"

[tls]
cert_path = "./local-run/tls/fullchain.pem"
key_path = "./local-run/tls/privkey.pem"

[telemetry]
level = "info"
json = false

[security]
require_tls_for_auth = true
users_path = "./local-run/users.db"
```

Validate strictly (unknown keys and wrong `version` fail immediately):

```sh
./target/debug/meghaduta-cli config-check --config ./local-run/config.toml
```

---

## 5. Start the Daemons (4 Terminals)

```sh
# Terminal 1: SMTP ingress
./target/debug/smtpd --config ./local-run/config.toml

# Terminal 2: Background worker (polls queue every 5 seconds)
./target/debug/worker --config ./local-run/config.toml --batch-size 16

# Terminal 3: IMAP4rev2 access
./target/debug/imapd --config ./local-run/config.toml

# Terminal 4: POP3 access
./target/debug/pop3d --config ./local-run/config.toml
```

---

## 6. Send a Test Email Over Raw SMTP (`nc -C` enforces `<CRLF>`)

```sh
nc -C 127.0.0.1 2525
```

Type line by line:

```smtp
EHLO tester.local
MAIL FROM:<sender@example.org>
RCPT TO:<alice@example.test>
DATA
From: Alice Sender <sender@example.org>
To: Alice <alice@example.test>
Subject: First local email

Hello from raw SMTP!
..This line started with one dot on the wire.
.
QUIT
```

### Verify Anti-Open-Relay & Smuggling Defenses

- Try `RCPT TO:<victim@other-domain.net>` on port `2525` → expect `550 5.7.1 Relaying denied`.
- Send a line with a bare LF (using `nc` without `-C`) → expect `500 5.5.2 Bare CR/LF or NUL not allowed`.

---

## 7. Inspect On-Disk Artifacts

Within 5 seconds, `worker` claims the `ProcessingJob`, parses MIME, saves metadata, and delivers a reference to `alice`'s `INBOX`:

```sh
find ./local-run/maildir ./local-run/spool -maxdepth 4 -type f
./target/debug/meghaduta-cli mailbox-list \
  --maildir-root ./local-run/maildir \
  --user alice \
  --folder INBOX
```

You will see:

- `maildir/mail/new/<mail_id>.eml` - immutable raw RFC 5322 bytes (dot-unstuffed).
- `maildir/mail/envelopes/<mail_id>.json` - SMTP transport envelope.
- `maildir/metadata/<mail_id>.json` - derived analytical metadata sidecar.
- `maildir/users/alice/.uidlist` - IMAP UID/UIDVALIDITY index.
- `maildir/users/alice/new/<mail_id>` - unread marker (moves to `cur/<mail_id>:2,S` when marked `\Seen`).
- `spool/queue/<job_id>.json` - `ProcessingJob` with `"status": "Completed"`.

---

## 8. Read Your Message via Implicit TLS IMAP

```sh
openssl s_client -quiet -crlf -connect 127.0.0.1:2993
```

```imap
A001 LOGIN alice correct-horse-battery-staple
A002 SELECT INBOX
A003 FETCH 1 (UID FLAGS BODY[])
A004 STORE 1 +FLAGS (\Seen)
A005 LOGOUT
```

Notice that `FETCH 1 (UID FLAGS BODY[])` now sets `\Seen` automatically unless you request `BODY.PEEK[]`!

---

## 9. Read & Verify via Implicit TLS POP3

```sh
openssl s_client -quiet -crlf -connect 127.0.0.1:2995
```

```pop3
USER alice
PASS correct-horse-battery-staple
STAT
LIST
RETR 1
DELE 1
RSET
QUIT
```

Because `RSET` cleared the deletion mark before `QUIT`, the message remains in `INBOX`.

---

## Next Steps

- Walk through [`reading_tracks.md`](reading_tracks.md) to pick a structured learning path.
- Try the hands-on exercises in [`docs/labs/`](../labs/lab_01_raw_smtp_and_framing.md).
- Read [Ch 15 §15.1 - Wire-Trace Cookbook](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md) for annotated protocol transcripts.
