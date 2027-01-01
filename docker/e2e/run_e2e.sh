#!/bin/sh
set -e
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  openssl swaks libnet-ssleay-perl libio-socket-ssl-perl libauthen-sasl-perl \
  python3 ca-certificates >/dev/null

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/workspace-target}"
echo "=== Building all 5 binaries ==="
cargo build --workspace --bins

rm -rf /tmp/md-e2e
mkdir -p /tmp/md-e2e/tls /tmp/md-e2e/dkim /tmp/md-e2e/maildir/users/alice /tmp/md-e2e/spool

echo "=== Generating TLS cert & dual DKIM keys ==="
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /tmp/md-e2e/tls/privkey.pem \
  -out /tmp/md-e2e/tls/fullchain.pem \
  -days 365 -subj "/CN=127.0.0.1" >/dev/null 2>&1
openssl genpkey -algorithm ED25519 -out /tmp/md-e2e/dkim/ed2026.pem >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/md-e2e/dkim/rsa2026.pem >/dev/null 2>&1

echo "=== Provisioning alice & default.sieve ==="
umask 022
printf '%s\n' 'secret-pass' | "$CARGO_TARGET_DIR/debug/meghaduta-cli" user-add \
  --users-file /tmp/md-e2e/users.db \
  --username alice \
  --password-stdin

cat <<'SIEVE' > /tmp/md-e2e/maildir/users/alice/default.sieve
require ["fileinto", "vacation"];
if header :contains "Subject" "[Rust]" {
    fileinto "Rust-Lists";
    stop;
}
SIEVE

cat <<'TOML' > /tmp/md-e2e/config.toml
version = 1

[server]
hostname = "mx1.meghaduta.test"
local_domains = ["example.test", "mx1.meghaduta.test"]
max_message_size_bytes = 36700160
inactivity_timeout_secs = 15
max_connections = 64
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
backend = "sqlite"
maildir_root = "/tmp/md-e2e/maildir"
spool_dir = "/tmp/md-e2e/spool"
search_enabled = true
search_commit_max_docs = 1
search_commit_interval_secs = 1

[tls]
cert_path = "/tmp/md-e2e/tls/fullchain.pem"
key_path = "/tmp/md-e2e/tls/privkey.pem"

[telemetry]
level = "info"
json = false

[security]
require_tls_for_auth = true
users_path = "/tmp/md-e2e/users.db"

[outbound]
starttls_enabled = true
require_tls = false

[[dkim.keys]]
domain = "example.test"
selector = "rsa2026"
algorithm = "rsa-sha256"
key_path = "/tmp/md-e2e/dkim/rsa2026.pem"

[[dkim.keys]]
domain = "example.test"
selector = "ed2026"
algorithm = "ed25519-sha256"
key_path = "/tmp/md-e2e/dkim/ed2026.pem"
TOML

echo "=== Validating config ==="
"$CARGO_TARGET_DIR/debug/meghaduta-cli" config-check --config /tmp/md-e2e/config.toml

echo "=== Running live TCP/TLS E2E suite ==="
python3 "$(dirname "$0")/test_e2e.py"
