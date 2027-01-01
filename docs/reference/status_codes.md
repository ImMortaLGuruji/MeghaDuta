# Protocol Status Codes Reference

---

## 1. SMTP Reply Codes (RFC 5321) & Enhanced Status Codes (RFC 3463)

| Code  | Enhanced | Meaning                                                             | Retryable? | Where MeghaDūta Emits It              |
| :---: | :------: | :------------------------------------------------------------------ | :--------: | :------------------------------------ |
| `220` | `2.0.0`  | Service ready / Ready to start TLS                                  |     -      | Greeting, `STARTTLS`                  |
| `221` | `2.0.0`  | Closing transmission channel                                        |     -      | `QUIT`                                |
| `235` | `2.7.0`  | Authentication successful                                           |     -      | `AUTH PLAIN`/`LOGIN`                  |
| `250` | `2.0.0`  | Requested action OK / queued                                        |     -      | `EHLO`, `RSET`, `NOOP`, `DATA` commit |
| `250` | `2.1.0`  | Originator OK                                                       |     -      | `MAIL FROM`                           |
| `250` | `2.1.5`  | Recipient OK                                                        |     -      | `RCPT TO`                             |
| `334` |    -     | SASL server challenge (Base64)                                      |     -      | `AUTH PLAIN`/`LOGIN`                  |
| `354` |    -     | Start mail input; end with `<CRLF>.<CRLF>`                          |     -      | `DATA`                                |
| `421` | `4.4.2`  | Inactivity timeout or `DATA` duration exceeded                      |  **Yes**   | `SmtpSession`                         |
| `421` | `4.7.0`  | Too many consecutive syntax/auth errors                             |  **Yes**   | `SmtpSession` (`>= 5`)                |
| `451` | `4.3.0`  | Temporary storage, queue, or processor error                        |  **Yes**   | `commit_two_phase_ingress`            |
| `451` | `4.7.1`  | Temporary policy deferral                                           |  **Yes**   | `ProcessorOutcome::Retry`             |
| `452` | `4.5.3`  | Too many recipients                                                 |  **Yes**   | `RCPT TO` > `max_recipients`          |
| `500` | `5.5.2`  | Syntax error, line > 1,000 octets, bare CR/LF, or NUL               |     No     | `SmtpCodec` / unknown verb            |
| `501` | `5.5.4`  | Syntax error in parameters/arguments                                |     No     | `SmtpCommand::parse`                  |
| `502` | `5.5.1`  | Command disabled by policy                                          |     No     | `VRFY`, `EXPN`, `BDAT`                |
| `503` | `5.5.1`  | Bad sequence of commands                                            |     No     | `MAIL`/`RCPT`/`DATA` out of order     |
| `504` | `5.5.4`  | Auth mechanism unsupported / unconfigured                           |     No     | `AUTH`                                |
| `530` | `5.7.0`  | Authentication required                                             |     No     | Unauthenticated submission            |
| `535` | `5.7.8`  | Authentication credentials invalid                                  |     No     | `AUTH` failure                        |
| `538` | `5.7.11` | Encryption required for authentication                              |     No     | `AUTH` without TLS                    |
| `550` | `5.1.1`  | User unknown (local recipient not found in credential store)           |     No     | `RCPT TO`                             |
| `550` | `5.7.1`  | Relaying denied / DMARC reject / dup `From:` / unauthorized `From:` |     No     | `RCPT TO` / `DATA`                    |
| `552` | `5.3.4`  | Message size exceeds fixed maximum                                  |     No     | `MAIL FROM SIZE=` / `SmtpCodec`       |
| `553` | `5.7.1`  | Envelope sender not owned by authenticated user                     |     No     | Submission `MAIL FROM`                |

---

## 2. IMAP4rev2 Responses (RFC 9051)

| Response        | Meaning                                                        | Example                                  |
| :-------------- | :------------------------------------------------------------- | :--------------------------------------- |
| `<tag> OK`      | Command succeeded                                              | `A001 OK LOGIN completed`                |
| `<tag> NO`      | Operational refusal (auth, missing folder, unsupported search) | `A001 NO [PRIVACYREQUIRED] TLS required` |
| `<tag> BAD`     | Syntax or protocol error                                       | `* BAD unknown IMAP command`             |
| `* OK`          | Greeting / informational                                       | `* OK [UIDVALIDITY 1]`                   |
| `* BYE`         | Server closing session                                         | `* BYE MeghaDuta IMAP4rev2 logging out`  |
| `* <n> EXISTS`  | Total messages currently in selected folder                    | `* 5 EXISTS`                             |
| `* <n> EXPUNGE` | Message with sequence `<n>` removed (later seqs decrement!)    | `* 1 EXPUNGE`                            |
| `+ <text>`      | Continuation request                                           | `+ idling`                               |

---

## 3. POP3 Responses (RFC 1939 & RFC 2449)

| Response        | Meaning                                                         |
| :-------------- | :-------------------------------------------------------------- |
| `+OK ...`       | Command succeeded                                               |
| `-ERR ...`      | Command failed                                                  |
| `-ERR [AUTH]`   | Invalid credentials                                             |
| `-ERR [IN-USE]` | Mailbox exclusively locked by another POP3 session              |
| `.<CRLF>`       | Terminates multi-line response (`CAPA`, `LIST`, `UIDL`, `RETR`) |
