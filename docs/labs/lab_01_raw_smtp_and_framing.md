# Lab 1 - Raw SMTP, Dot-Stuffing & Smuggling Defense

> **Previous:** [Chapter 15 - Wire Traces, Testing, CI & Roadmap](../handbook/part6_verification/ch15_wire_traces_testing_ci_and_roadmap.md) | **Next:** [Lab 2 - SPF, DKIM & DMARC Audit](lab_02_spf_dkim_dmarc_audit.md)  
> **Companion Reading:** [Chapter 3 - Message Format & SMTP](../handbook/part2_protocols/ch03_message_format_and_smtp.md)

**Time:** 20 minutes | **Goal:** Drive raw RFC 5321 wire commands by hand and verify dot-unstuffing, open-relay denial, bare-`<LF>` rejection, and consecutive-error disconnect.

---

## Setup

Start `smtpd` on an unprivileged port using a minimal local config (no TLS required for Port 25 relay tests):

```sh
cargo run -p smtpd -- --config config.toml --port-relay 2525
```

Ensure `local_domains = ["local.test"]` in `config.toml`.

---

## Exercise 1: Valid Dot-Stuffed Delivery

Connect with `nc -C 127.0.0.1 2525` (`-C` sends `<CRLF>` line endings):

```text
EHLO learner.test
MAIL FROM:<alice@example.org>
RCPT TO:<bob@local.test>
DATA
From: alice@example.org
To: bob@local.test
Subject: Dot stuffing lab

Line 1
..Starts with one dot
...Starts with two dots
.
QUIT
```

**Expected:** Server returns `250 2.0.0 OK` after `.\r\n`. Inspect the stored `.eml` file under `maildir_root/mail/` and verify the leading dot was stripped once (`..` -> `.`, `...` -> `..`).

---

## Exercise 2: Open-Relay Denial

Reconnect and try relaying to a domain _not_ in `local_domains`:

```text
EHLO stranger.test
MAIL FROM:<spammer@evil.example>
RCPT TO:<victim@other.example>
QUIT
```

**Expected:** `550 5.7.1 Relaying denied` (implemented in `protocols/meghaduta-smtp/src/session.rs`).

---

## Exercise 3: Bare-`<LF>` SMTP Smuggling Attempt

Use Python to transmit raw bytes containing `\n` without `\r`:

```sh
python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 2525))
print(s.recv(1024).decode())
for cmd in [b"EHLO test\r\n", b"MAIL FROM:<a@b.test>\r\n", b"RCPT TO:<bob@local.test>\r\n", b"DATA\r\n"]:
    s.sendall(cmd); print(s.recv(1024).decode())
s.sendall(b"Subject: smuggle\n.\n")
print(s.recv(1024).decode())
'
```

**Expected:** `500 5.5.2` bare-`<LF>` syntax error.

---

## Exercise 4: Consecutive Error Disconnect

Send invalid verbs repeatedly (`FOO\r\n`) on one TCP session. Observe `smtpd` closing the connection once the error threshold is reached (slowing down probing/brute-force clients).

---

## Check Your Understanding (with Answers)

1. **Why does `-C` matter in `nc -C`?**
   - _Answer:_ Without `-C`, Unix `nc` sends bare `\n`, which `SmtpCodec` strictly rejects to block SMTP smuggling.
2. **What happens if `DATA` hits a queue enqueue failure?**
   - _Answer:_ `smtpd` deletes the just-stored `.eml` file and replies `451 4.3.0` (fail-closed Two-Phase Ingress) instead of emitting a false `250 OK`.
3. **Why does `smtpd` allow `MAIL FROM:<alice@example.org>` on Port 25 without `AUTH`?**
   - _Answer:_ Port 25 receives mail from remote MTAs across the open Internet; sender identity is checked via SPF/DKIM/DMARC rather than human passwords.
