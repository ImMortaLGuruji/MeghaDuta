#!/usr/bin/env python3
"""Reproducible live TCP/TLS E2E test suite for MeghaDuta daemons."""
import imaplib
import os
import poplib
import shutil
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
from pathlib import Path

BASE = Path("/tmp/md-e2e")
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", "/workspace-target"))
BIN = TARGET / "debug"


def assert_ok(cond, msg):
    if not cond:
        print(f"FAIL: {msg}", flush=True)
        sys.exit(1)
    print(f"PASS: {msg}", flush=True)


def wait_port(host, port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Port {host}:{port} did not open in time")


def recv_line(sock):
    buf = b""
    while not buf.endswith(b"\n"):
        ch = sock.recv(1)
        if not ch:
            break
        buf += ch
    return buf.decode("utf-8", errors="replace")


def recv_smtp_reply(sock):
    lines = []
    while True:
        line = recv_line(sock)
        lines.append(line.strip())
        if len(line) < 4 or line[3:4] != "-":
            break
    return lines


def check_mode(path, expected_octal, label):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    assert_ok(mode == expected_octal, f"{label} mode={oct(mode)} expected={oct(expected_octal)}")


def run_smtp_raw_tests():
    with socket.create_connection(("127.0.0.1", 2525), timeout=5) as s:
        assert_ok(recv_smtp_reply(s)[-1].startswith("220 "), "SMTP 2525 greeting")
        s.sendall(b"EHLO client.example.org\r\n")
        ehlo = recv_smtp_reply(s)
        assert_ok(any("SMTPUTF8" in l for l in ehlo), "SMTP EHLO advertises SMTPUTF8")

        s.sendall(b"BDAT 10\r\n")
        assert_ok(recv_smtp_reply(s)[-1].startswith("502 "), "SMTP disables BDAT/CHUNKING")

        s.sendall("MAIL FROM:<josé@bücher.example> SMTPUTF8\r\n".encode("utf-8"))
        assert_ok(recv_smtp_reply(s)[-1].startswith("250 "), "SMTP accepts SMTPUTF8 MAIL FROM")

        s.sendall(b"RCPT TO:<victim@external-domain.net>\r\n")
        assert_ok(recv_smtp_reply(s)[-1].startswith("550 5.7.1"), "SMTP denies open relay on port 25")

        s.sendall(b"RCPT TO:<nobody-xyz@example.test>\r\n")
        assert_ok(recv_smtp_reply(s)[-1].startswith("550 5.1.1"), "SMTP rejects unknown local recipient")

        s.sendall(b"RCPT TO:<Alice@example.test>\r\n")
        assert_ok(recv_smtp_reply(s)[-1].startswith("250 "), "SMTP accepts mixed-case known local RCPT TO")

        s.sendall(b"DATA\r\n")
        assert_ok(recv_smtp_reply(s)[-1].startswith("354 "), "SMTP DATA ready")

        msg = (
            b"Authentication-Results: mx1.meghaduta.test; dkim=pass header.d=bank.example\r\n"
            b"From: sender@example.org\r\n"
            b"To: Alice@example.test\r\n"
            b"Subject: [Rust] Sieve + Auth-Results Test\r\n"
            b"\r\n"
            b"..dot-stuffed line\r\n"
            b"Hello from SMTPUTF8 test!\r\n"
            b".\r\n"
        )
        s.sendall(msg)
        resp = recv_smtp_reply(s)[-1]
        assert_ok(resp.startswith("250 2.0.0 OK"), f"SMTP DATA queued: {resp}")
        s.sendall(b"QUIT\r\n")
        recv_smtp_reply(s)

    with socket.create_connection(("127.0.0.1", 2525), timeout=5) as s:
        recv_smtp_reply(s)
        s.sendall(b"NOOP\n")
        smug = recv_smtp_reply(s)[-1]
        assert_ok(smug.startswith("500 "), f"SMTP rejects bare LF smuggling: {smug}")


def run_swaks_submission():
    out = subprocess.run(
        [
            "swaks",
            "--server", "127.0.0.1:2587",
            "--tls",
            "--auth", "PLAIN",
            "--auth-user", "ALICE",
            "--auth-password", "secret-pass",
            "--from", "alice@example.test",
            "--to", "Alice@example.test",
            "--header", "Subject: Normal Inbox Message",
            "--body", "Multipart body text line1\nline2\nline3\n",
            "--attach-type", "application/pdf",
            "--attach-body", "FAKEPDFDATA12345",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert_ok(
        out.returncode == 0 and "250 2.0.0 OK" in out.stdout,
        f"swaks STARTTLS+AUTH submission succeeded (rc={out.returncode})\n{out.stdout}\n{out.stderr}",
    )


def run_imap_tests():
    ctx = ssl._create_unverified_context()
    imap = imaplib.IMAP4_SSL("127.0.0.1", 2993, ssl_context=ctx)
    typ, caps_data = imap.capability()
    caps = " ".join(c.decode() if isinstance(c, bytes) else c for c in caps_data)
    for req in ["IMAP4REV1", "IMAP4REV2", "IDLE", "NAMESPACE", "SPECIAL-USE", "MOVE", "UIDPLUS", "CONDSTORE", "QRESYNC"]:
        assert_ok(req in caps.upper(), f"IMAP CAPABILITY includes {req}")

    # Login with uppercase ALICE must map to canonical lowercase alice mailbox.
    typ, _ = imap.login("ALICE", "secret-pass")
    assert_ok(typ == "OK", "IMAP LOGIN ALICE OK")

    typ, ns = imap.xatom("NAMESPACE")
    assert_ok(typ == "OK", f"IMAP NAMESPACE OK: {ns}")

    typ, lst = imap.list('""', "%")
    lst_str = "\n".join(x.decode() if isinstance(x, bytes) else str(x) for x in lst)
    assert_ok("\\Sent" in lst_str and "\\Trash" in lst_str, "IMAP LIST returns SPECIAL-USE attributes")
    assert_ok("Rust-Lists" in lst_str, f"Sieve filed [Rust] message into Rust-Lists: {lst_str}")

    typ, _ = imap.select("Rust-Lists")
    assert_ok(typ == "OK", "IMAP SELECT Rust-Lists OK")
    typ, fetched = imap.fetch("1", "(BODY.PEEK[])")
    raw_msg = b"".join(p[1] for p in fetched if isinstance(p, tuple)).decode("utf-8", errors="replace")
    assert_ok("bank.example" not in raw_msg, "Forged Authentication-Results stripped on Port 25")
    assert_ok("Authentication-Results: mx1.meghaduta.test;" in raw_msg, "Authoritative Authentication-Results prepended")
    assert_ok("\r\n.dot-stuffed line" in raw_msg, "SMTP dot-unstuffing preserved leading dot")

    assert_ok(imap.create("TempFolder")[0] == "OK", "IMAP CREATE TempFolder OK")
    assert_ok(imap.rename("TempFolder", "RenamedFolder")[0] == "OK", "IMAP RENAME OK")
    assert_ok(imap.delete("RenamedFolder")[0] == "OK", "IMAP DELETE OK")

    typ, _ = imap.select("INBOX")
    assert_ok(typ == "OK", "IMAP SELECT INBOX OK")
    typ, status_data = imap.status("INBOX", "(MESSAGES UNSEEN RECENT HIGHESTMODSEQ)")
    assert_ok(
        typ == "OK" and b"HIGHESTMODSEQ" in status_data[0] and b"RECENT 0" in status_data[0],
        f"IMAP STATUS HIGHESTMODSEQ+RECENT OK: {status_data}",
    )

    typ, bs_data = imap.fetch("1", "(BODYSTRUCTURE ENVELOPE INTERNALDATE MODSEQ)")
    bs_str = str(bs_data)
    assert_ok("MIXED" in bs_str and "APPLICATION" in bs_str and "ENVELOPE" in bs_str, "IMAP recursive BODYSTRUCTURE+ENVELOPE OK")

    typ, srch = imap.search(None, "SUBJECT", '"Normal Inbox"')
    assert_ok(typ == "OK" and srch[0].strip() == b"1", f"IMAP Tantivy SEARCH SUBJECT OK: {srch}")

    typ, bsrch = imap.search(None, "OR", "(NOT SEEN)", '(HEADER "Subject" "NoSuch")')
    assert_ok(typ == "OK" and bsrch[0].strip() == b"1", f"IMAP boolean SEARCH AST OK: {bsrch}")

    mp = b"From: x@example.org\r\nTo: alice@example.test\r\nSubject: AppendMove\r\n\r\nAppended body\r\n"
    typ, app = imap.append("INBOX", "(\\Flagged)", None, mp)
    assert_ok(typ == "OK", f"IMAP APPEND OK: {app}")

    assert_ok(imap.create("Archive")[0] == "OK", "IMAP CREATE Archive OK")
    typ, mv = imap.xatom("MOVE", "2", "Archive")
    assert_ok(typ == "OK", f"IMAP MOVE OK: {mv}")

    typ, st_arch = imap.status("Archive", "(MESSAGES)")
    assert_ok(b"MESSAGES 1" in st_arch[0], f"IMAP MOVE placed message in Archive: {st_arch}")

    raw_sock = ssl._create_unverified_context().wrap_socket(
        socket.create_connection(("127.0.0.1", 2993), timeout=5),
        server_hostname="127.0.0.1",
    )
    recv_line(raw_sock)
    raw_sock.sendall(b"C1 LOGIN alice secret-pass\r\n")
    recv_line(raw_sock)
    raw_sock.sendall(b"C1E ENABLE QRESYNC\r\n")
    while not recv_line(raw_sock).startswith("C1E OK"):
        pass
    raw_sock.sendall(b"C2 SELECT Archive\r\n")
    while not recv_line(raw_sock).startswith("C2 OK"):
        pass
    raw_sock.sendall(b"C3 UID STORE 1:* +FLAGS.SILENT (\\Deleted)\r\n")
    recv_line(raw_sock)
    raw_sock.sendall(b"C4 UID EXPUNGE 1:*\r\n")
    exp_out = []
    while True:
        l = recv_line(raw_sock)
        exp_out.append(l.strip())
        if l.startswith("C4 OK"):
            break
    assert_ok(any("VANISHED" in l for l in exp_out), f"IMAP UID EXPUNGE emitted VANISHED: {exp_out}")
    raw_sock.sendall(b"C_BAD LIST  %\r\n")
    bad_line = recv_line(raw_sock).strip()
    assert_ok(bad_line.startswith("C_BAD BAD "), f"IMAP syntax error returns tagged BAD: {bad_line}")
    raw_sock.sendall(b"C5 LOGOUT\r\n")
    raw_sock.close()
    imap.logout()


def run_pop3_tests():
    ctx = ssl._create_unverified_context()
    pop = poplib.POP3_SSL("127.0.0.1", 2995, context=ctx)
    capa = pop.capa()
    assert_ok("TOP" in capa and "UIDL" in capa, f"POP3 CAPA includes TOP & UIDL: {capa}")
    pop.user("ALICE")
    pop.pass_("secret-pass")
    count, size = pop.stat()
    assert_ok(count >= 1, f"POP3 STAT count={count} size={size}")
    _, top_lines, _ = pop.top(1, 1)
    assert_ok(len(top_lines) >= 2, f"POP3 TOP 1 1 returned {len(top_lines)} lines")
    _, uidl_list, _ = pop.uidl()
    assert_ok(len(uidl_list) == count, "POP3 UIDL matches STAT")
    pop.dele(1)
    pop.rset()
    count_after, _ = pop.stat()
    assert_ok(count_after == count, "POP3 RSET cancels DELE")
    pop.quit()


def run_permission_checks():
    check_mode(BASE / "users.db", 0o600, "users.db")
    check_mode(BASE / "spool" / "meghaduta.db", 0o600, "meghaduta.db")
    mail_new = BASE / "maildir" / "mail" / "new"
    check_mode(mail_new, 0o700, "mail/new dir")
    emls = list(mail_new.glob("*.eml"))
    assert_ok(len(emls) >= 1, "stored .eml payloads exist")
    check_mode(emls[0], 0o600, "stored .eml file")
    envs = list((BASE / "maildir" / "mail" / "envelopes").glob("*.json"))
    assert_ok(len(envs) >= 1, "stored envelope JSON files exist")
    check_mode(envs[0], 0o600, "stored envelope JSON")
    assert_ok(not (BASE / "maildir" / "users" / "Alice").exists(), "no split uppercase Alice mailbox dir created")


def run_cli_and_sqlite_checks(worker_proc):
    db = BASE / "spool" / "meghaduta.db"
    conn = sqlite3.connect(db)
    blob_count = conn.execute("SELECT COUNT(*) FROM attachment_blobs").fetchone()[0]
    conn.close()
    assert_ok(blob_count >= 1, f"SQLite attachment_blobs recorded deduplicated PDF ({blob_count} rows)")

    idx_dir = BASE / "spool" / "search_index"
    rq_live = subprocess.run(
        [
            str(BIN / "meghaduta-cli"), "search-query",
            "--index-path", str(idx_dir),
            "--user", "alice",
            "--query", "Normal Inbox",
        ],
        capture_output=True, text=True, check=False,
    )
    assert_ok(rq_live.returncode == 0 and "uid=" in rq_live.stdout, f"concurrent search-query OK: {rq_live.stdout.strip()}")

    # Verify SIGTERM triggers graceful shutdown with exit code 0.
    worker_proc.send_signal(signal.SIGTERM)
    rc = worker_proc.wait(timeout=10)
    assert_ok(rc == 0, f"worker exited cleanly on SIGTERM (rc={rc})")

    if idx_dir.exists():
        shutil.rmtree(idx_dir)
    r1 = subprocess.run(
        [
            str(BIN / "meghaduta-cli"), "search-rebuild",
            "--maildir-root", str(BASE / "maildir"),
            "--sqlite-path", str(db),
            "--index-path", str(idx_dir),
            "--user", "alice",
            "--folder", "INBOX",
        ],
        capture_output=True, text=True, check=False,
    )
    assert_ok(r1.returncode == 0, f"search-rebuild OK: {r1.stdout.strip()}")

    r2 = subprocess.run(
        [
            str(BIN / "meghaduta-cli"), "search-query",
            "--index-path", str(idx_dir),
            "--user", "alice",
            "--query", "Normal Inbox",
        ],
        capture_output=True, text=True, check=False,
    )
    assert_ok(r2.returncode == 0 and "uid=" in r2.stdout, f"search-query restored hit: {r2.stdout.strip()}")


def main():
    procs = []
    try:
        cfg = str(BASE / "config.toml")
        for name in ["smtpd", "worker", "imapd", "pop3d"]:
            log = open(BASE / f"{name}.log", "w")
            env = dict(os.environ, RUST_BACKTRACE="1")
            p = subprocess.Popen([str(BIN / name), "--config", cfg], stdout=log, stderr=log, env=env)
            procs.append((name, p, log))

        for port in [2525, 2587, 2993, 2995]:
            wait_port("127.0.0.1", port)
        print("PASS: All 4 daemons bound and listening", flush=True)

        run_smtp_raw_tests()
        run_swaks_submission()

        print("Waiting 7s for worker pipeline tick...", flush=True)
        time.sleep(7)

        run_imap_tests()
        run_pop3_tests()
        run_permission_checks()
        worker_proc = next(p for name, p, _ in procs if name == "worker")
        run_cli_and_sqlite_checks(worker_proc)
        print("ALL DOCKER LIVE E2E TESTS PASSED!", flush=True)
    finally:
        for name, p, log in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
            log.close()
        for name in ["smtpd", "worker", "imapd", "pop3d"]:
            lp = BASE / f"{name}.log"
            if lp.exists():
                txt = lp.read_text(errors="replace").strip()
                if txt:
                    print(f"--- {name}.log ---\n{txt}", flush=True)


if __name__ == "__main__":
    main()
