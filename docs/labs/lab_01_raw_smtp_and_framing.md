# Lab 1 - Drive Raw SMTP & Test Anti-Smuggling Defenses

**Goal:** Experience SMTP framing, dot-stuffing, anti-open-relay checks, and bare-`<LF>` rejection firsthand against a running `smtpd`.  
**Prerequisites:** Completed [`quickstart.md`](../00_start_here/quickstart.md) with `smtpd` listening on `127.0.0.1:2525`.

---

## Step 1: Valid Dot-Stuffed Transaction

Run `nc -C 127.0.0.1 2525` (`-C` sends `<CRLF>`):

```smtp
EHLO lab1.local
MAIL FROM:<alice@example.org>
RCPT TO:<alice@example.test>
DATA
From: alice@example.org
To: alice@example.test
Subject: Dot-stuffing Lab

Line 1
..Line 2 starts with one dot
...Line 3 starts with two dots
.
QUIT
```

**Verify on disk:** Open the new `.eml` file under `local-run/maildir/mail/new/`. Confirm:

- `..Line 2` became `.Line 2`
- `...Line 3` became `..Line 3`
- The terminating `.\r\n` was stripped.

## Step 2: Test Open-Relay Rejection

```smtp
EHLO lab1.local
MAIL FROM:<alice@example.org>
RCPT TO:<target@not-my-domain.example>
```

Expected: `550 5.7.1 Relaying denied`.

## Step 3: Trigger Bare-`<LF>` Smuggling Rejection

```sh
printf 'NOOP\n' | nc 127.0.0.1 2525
```

Expected: `500 5.5.2 Bare CR/LF or NUL not allowed`, followed by immediate connection close.

## Step 4: Trigger `BDAT` Rejection & `MAX_CONSECUTIVE_ERRORS`

Send `BDAT 5\r\n` → expect `502 5.5.1 BDAT/CHUNKING not supported`.  
Then send 5 unrecognized commands (`FOO\r\n` × 5) → on the 5th error, expect `421 4.7.0 Too many syntax or policy errors; closing`.

## Reflection Questions

1. Why must `SmtpCodec` reject bare `<LF>` even _before_ `DATA` begins?
2. Why does `EHLO` repeat `-` on intermediate lines and a space on the final line?
3. What happens in `SmtpSession` if `MAIL FROM` advertises `SIZE=999999999`?
