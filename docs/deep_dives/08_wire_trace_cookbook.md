# Deep Dive 8 - Annotated Wire-Trace Cookbook

> **Purpose:** Byte-accurate protocol transcripts you can read side-by-side with `nc -C` or `openssl s_client -crlf`. `S:` = Server, `C:` = Client. Every line ends in `<CRLF>` (`\r\n`).

---

## 1. SMTP Relay with Dot-Stuffing (Port 25)

```smtp
S: 220 mx1.example.com ESMTP MeghaDuta
C: EHLO relay.sender.org
S: 250-mx1.example.com greets you
S: 250-SIZE 36700160
S: 250-8BITMIME
S: 250-STARTTLS
S: 250 SMTPUTF8
C: MAIL FROM:<alice@sender.org>
S: 250 2.1.0 Originator OK
C: RCPT TO:<bob@example.com>
S: 250 2.1.5 Recipient OK
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: Alice <alice@sender.org>
C: To: Bob <bob@example.com>
C: Subject: Leading dot test
C:
C: Normal line.
C: ..This line begins with ONE dot after unstuffing.
C: ...This line begins with TWO dots after unstuffing.
C: .
S: 250 2.0.0 OK: queued as 019412ab-cdef-7000-8000-000000000001
C: QUIT
S: 221 2.0.0 mx1.example.com closing connection
```

---

## 2. SMTP Submission: `STARTTLS` + `SASL PLAIN` (Port 587)

```smtp
S: 220 mx1.example.com ESMTP MeghaDuta
C: EHLO laptop.home
S: 250-mx1.example.com greets you
S: 250-SIZE 36700160
S: 250-8BITMIME
S: 250-STARTTLS
S: 250 SMTPUTF8
C: STARTTLS
S: 220 2.0.0 Ready to start TLS
   [... TLS 1.3 handshake completes ...]
C: EHLO laptop.home                          # RFC 3207 §4.2: MUST re-send EHLO!
S: 250-mx1.example.com greets you
S: 250-SIZE 36700160
S: 250-8BITMIME
S: 250-AUTH PLAIN LOGIN                      # Advertised ONLY after TLS!
S: 250 SMTPUTF8
C: AUTH PLAIN AGFsaWNlAHNlY3JldA==           # base64("\0alice\0secret")
S: 235 2.7.0 Authentication successful
C: MAIL FROM:<alice@example.com>
S: 250 2.1.0 Originator OK
C: RCPT TO:<friend@remote.net>               # Allowed because client authenticated!
S: 250 2.1.5 Recipient OK
```

---

## 3. Security Rejections on SMTP

```smtp
# Open-relay attempt on unauthenticated Port 25
C: RCPT TO:<victim@other.net>
S: 550 5.7.1 Relaying denied

# Bare LF smuggling attempt
C: NOOP<LF>
S: 500 5.5.2 Bare CR/LF or NUL not allowed
   [connection aborted]

# Disabled CHUNKING (BDAT)
C: BDAT 10
S: 502 5.5.1 BDAT/CHUNKING not supported

# Duplicate From: header
C: DATA
S: 354 End data with <CR><LF>.<CR><LF>
C: From: a@sender.org
C: From: ceo@bank.example
C:
C: spoof
C: .
S: 550 5.7.1 Duplicate From: header is prohibited

# DMARC p=reject failure
S: 550 5.7.1 DMARC policy reject for bank.example

# Queue failure during Phase 2 commit (never lies with 250 OK!)
S: 451 4.3.0 Temporary queue failure
```

---

## 4. IMAP4rev2 Session with `FETCH`, `STORE`, `EXPUNGE` & `IDLE` (Port 993)

```imap
   [... Implicit TLS handshake completes ...]
S: * OK [CAPABILITY IMAP4rev2 IDLE] imap.example.com MeghaDuta IMAP4rev2
C: A001 LOGIN alice correct-horse-battery-staple
S: A001 OK LOGIN completed
C: A002 SELECT INBOX
S: * 2 EXISTS
S: * FLAGS (\Seen \Answered \Flagged \Deleted \Draft)
S: * OK [UIDVALIDITY 1]
S: * OK [UIDNEXT 3]
S: A002 OK [READ-WRITE] SELECT completed
C: A003 FETCH 1 (UID FLAGS BODY.PEEK[])      # Does NOT set \Seen
S: * 1 FETCH (UID 1 FLAGS () BODY[] {42}
S: Subject: Hello
S:
S: First message body.
S: )
S: A003 OK FETCH completed
C: A004 STORE 1 +FLAGS (\Seen \Deleted)
S: * 1 FETCH (UID 1 FLAGS (\Seen \Deleted))
S: A004 OK STORE completed
C: A005 STORE 2 +FLAGS.SILENT (\Seen)        # No untagged FETCH emitted
S: A005 OK STORE completed
C: A006 EXPUNGE
S: * 1 EXPUNGE                               # Msg 2 shifts down to sequence 1
S: A006 OK EXPUNGE completed
C: A007 IDLE
S: + idling
   [... new mail arrives for alice in INBOX ...]
S: * 2 EXISTS
C: DONE
S: A007 OK IDLE terminated
C: A008 LOGOUT
S: * BYE MeghaDuta IMAP4rev2 logging out
S: A008 OK LOGOUT completed
```

---

## 5. POP3 Session with Exclusive Locking & `DELE` / `QUIT` (Port 995)

```pop3
   [... Implicit TLS handshake completes ...]
S: +OK pop3.example.com MeghaDuta POP3 server ready
C: USER alice
S: +OK User accepted
C: PASS correct-horse-battery-staple
S: +OK Mailbox locked (1 messages)
   [... A second concurrent POP3 session for alice gets: -ERR [IN-USE] Mailbox locked ...]
C: STAT
S: +OK 1 42
C: UIDL
S: +OK Unique-ID listing follows
S: 1 2
S: .
C: RETR 1
S: +OK 42 octets
S: Subject: Hello
S:
S: First message body.
S: .
C: DELE 1
S: +OK Message 1 marked for deletion
C: QUIT
S: +OK pop3.example.com POP3 server signing off
```
