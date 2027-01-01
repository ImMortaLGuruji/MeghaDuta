#!/bin/sh
# Builds official Dovecot imaptest (release-2.3.21) inside Debian Bookworm
# against dovecot-dev 2.3.19.1 headers and runs it against a live imapd.
set -e
export DEBIAN_FRONTEND=noninteractive

HOST="${IMAPTEST_HOST:-127.0.0.1}"
PORT="${IMAPTEST_PORT:-1143}"
USER="${IMAPTEST_USER:-alice}"
PASS="${IMAPTEST_PASS:-secret-pass}"
CLIENTS="${IMAPTEST_CLIENTS:-2}"
SECS="${IMAPTEST_SECS:-10}"
IMAPTEST_BIN="${IMAPTEST_BIN:-/opt/imaptest-bin/src/imaptest}"

apt-get update -qq
apt-get install -y -qq --no-install-recommends dovecot-core ca-certificates >/dev/null

if [ ! -x "$IMAPTEST_BIN" ]; then
  apt-get install -y -qq --no-install-recommends \
    git build-essential autoconf automake libtool pkg-config dovecot-dev libpcre3-dev >/dev/null
  rm -rf /tmp/imaptest-src
  git clone --depth 1 --branch release-2.3.21 https://github.com/dovecot/imaptest.git /tmp/imaptest-src
  cd /tmp/imaptest-src
  sed -i '/imap_parser_create/s/, (size_t)-1);/, (size_t)-1, NULL);/g' \
    src/commands.c src/imap-client.c src/test-parser.c
  ./autogen.sh
  ./configure --with-dovecot=/usr/lib/dovecot
  make -j"$(nproc)"
  mkdir -p "$(dirname "$IMAPTEST_BIN")"
  cp src/imaptest "$IMAPTEST_BIN"
fi

cat <<'MBOX' > /tmp/sample.mbox
From sender@example.org Wed Dec 30 09:00:00 2026
From: sender@example.org
To: alice@example.test
Subject: Imaptest sample 1
Date: Wed, 30 Dec 2026 09:00:00 +0000

Hello world line 1.
Hello world line 2.

From sender2@example.org Wed Dec 30 09:01:00 2026
From: sender2@example.org
To: alice@example.test
Subject: Imaptest sample 2
Date: Wed, 30 Dec 2026 09:01:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"

Second message body.
MBOX

LD_LIBRARY_PATH=/usr/lib/dovecot "$IMAPTEST_BIN" \
  host="$HOST" port="$PORT" \
  user="$USER" pass="$PASS" \
  mbox=/tmp/sample.mbox \
  clients="$CLIENTS" secs="$SECS"
