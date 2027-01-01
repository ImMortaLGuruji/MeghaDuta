# Lab 8 - IMAP4rev2 Interop, `imaptest` & Sandboxed Sieve Rules

**Companion Chapter:** [Chapter 17 - Deep IMAP Synchronization, Sieve & LMTP](../handbook/part6_verification/ch17_deep_imap_sieve_and_lmtp.md)  
**Goal:** Run MeghaDūta's new `v0.4.0` protocol compliance tests, configure a sandboxed `default.sieve` rule with vacation loop protection, and run Dovecot's `imaptest` against a live local `imapd`.

---

## Step 1: Run the `v0.4.0` Protocol & Sieve Test Suite

```bash
cargo test -p meghaduta-imap imap_v040_folder_ops_append_move_bodystructure_and_boolean_search
cargo test -p meghaduta-pop3 pop3_top_and_plaintext_auth_rejection
cargo test -p meghaduta-domain sieve::tests
cargo test -p meghaduta-smtp lmtp::tests
```

**Checkpoint Question 1:** Why does `LmtpSession` return **two** status lines after `DATA` when a message has two accepted recipients, whereas SMTP returns only one?

---

## Step 2: Create a Sandboxed User Sieve Filter

Create `<maildir_root>/users/alice/default.sieve`:

```sieve
require ["fileinto", "vacation"];

if allof (address :domain :is "From" "lists.example.org", header :contains "Subject" "Rust") {
    fileinto "Rust-Lists";
    stop;
} elsif size :over 5M {
    fileinto "Large";
} else {
    vacation :days 7 :subject "Away" "I am out of the office.";
}
```

Deliver a test message containing `Auto-Submitted: auto-replied` or `List-Id: <rust.lists.example.org>` and confirm **no** vacation reply is emitted.

**Checkpoint Question 2:** What prevents two users who both turn on `vacation` from infinitely replying to each other's auto-replies?

---

## Step 3: Exercise `imapd` with Dovecot `imaptest`

With `imapd` running locally on port `1993` (TLS) and user `alice` provisioned:

```bash
imaptest host=127.0.0.1 port=1993 ssl=any user=alice pass=secret \
  secs=30 clients=4 msgs=50 \
  test=select,fetch,store,search,copy,expunge,append
```

Or test manually with `openssl s_client -crlf -connect 127.0.0.1:993`:

```text
A1 LOGIN alice secret
A2 LIST "" "%"
A3 CREATE Projects
A4 APPEND Projects (\Flagged) {48}
From: a@b.test\r\nSubject: Hi\r\n\r\nHello world!
A5 SELECT Projects
A6 SEARCH OR (FLAGGED NOT SEEN) (HEADER "Subject" "Missing")
A7 FETCH 1 (BODYSTRUCTURE ENVELOPE INTERNALDATE MODSEQ)
A8 MOVE 1 Archive
A9 LOGOUT
```

---

## Answer Key

1. **LMTP per-recipient status:** SMTP relays hop-by-hop and expects a single atomic verdict per `DATA` transaction (forcing the server to accept all recipients and generate backscatter bounces for failing ones). LMTP speaks directly from an edge MTA to a local MDA, so per-recipient status lines let the MTA immediately defer only the failing recipient (e.g., `452 4.2.2 Mailbox over quota`) while completing delivery to everyone else.
2. **Vacation loop suppression:** RFC 5230 / RFC 3834 require suppressing auto-replies whenever `Auto-Submitted` != `no`, `Precedence` is `bulk`/`list`/`junk`, `List-Id` is present, or the envelope sender is null `<>`. `VacationTracker` also enforces a minimum `:days N` gap per `(owner, sender)` pair.
