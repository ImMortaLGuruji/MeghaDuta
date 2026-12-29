# Lab 7 - Dual RSA/Ed25519 DKIM Key Generation, Rotation & ARC

**Companion Chapter:** [Chapter 16 - Outbound Trust, DKIM Signing, PSL & ARC](../handbook/part6_verification/ch16_outbound_trust_dkim_signing_and_arc.md)  
**Goal:** Generate PKCS#8 Ed25519 and RSA-2048 DKIM signing keys, configure dual-selector signing in `config.toml`, verify DNS TXT records, inspect `Authentication-Results` spoofing protection, and trace a two-hop ARC chain.

---

## Step 1: Generate Dual PKCS#8 Signing Keys

Create a temporary key directory and generate both an Ed25519 key (RFC 8463) and an RSA-2048 key (RFC 8301):

```bash
mkdir -p /tmp/md-dkim && chmod 700 /tmp/md-dkim

# Ed25519 PKCS#8 private key
openssl genpkey -algorithm ED25519 -out /tmp/md-dkim/ed2026.pem

# RSA-2048 PKCS#8 private key
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/md-dkim/rsa2026.pem

chmod 600 /tmp/md-dkim/*.pem
```

Verify both files begin with `-----BEGIN PRIVATE KEY-----` (PKCS#8 format expected by `DkimSigner::from_pkcs8_pem_file`).

---

## Step 2: Export Public Keys for DNS TXT Records

Extract the Base64-encoded public keys and inspect their lengths:

```bash
# Ed25519 raw 32-byte key (strip 12-byte SPKI header) -> 44 Base64 chars
ED_PUB=$(openssl pkey -in /tmp/md-dkim/ed2026.pem -pubout -outform DER | tail -c 32 | base64 -w0)
echo "ed2026._domainkey.example.com. IN TXT \"v=DKIM1; k=ed25519; p=${ED_PUB}\""

# RSA-2048 SPKI DER -> ~392 Base64 chars
RSA_PUB=$(openssl pkey -in /tmp/md-dkim/rsa2026.pem -pubout -outform DER | base64 -w0)
echo "rsa2026._domainkey.example.com. IN TXT \"v=DKIM1; k=rsa; p=${RSA_PUB}\""
```

**Checkpoint Question 1:** Why does `RingDkimVerifier` require at least `43` Base64 characters for Ed25519 and at least `160` for RSA?

---

## Step 3: Wire Dual Signing into `config.toml`

Add both entries under `[[dkim.keys]]` (plus outbound TLS and batched search commits):

```toml
version = 1

[outbound]
starttls_enabled = true
require_tls = false

[storage]
backend = "sqlite"
search_enabled = true
search_commit_max_docs = 100
search_commit_interval_secs = 5

[[dkim.keys]]
domain = "example.com"
selector = "rsa2026"
algorithm = "rsa-sha256"
key_path = "/tmp/md-dkim/rsa2026.pem"

[[dkim.keys]]
domain = "example.com"
selector = "ed2026"
algorithm = "ed25519-sha256"
key_path = "/tmp/md-dkim/ed2026.pem"
```

Validate with:

```bash
cargo run -p meghaduta-cli -- config-check --config /tmp/md-dkim/config.toml
```

---

## Step 4: Observe Zero-Downtime Key Rotation

To rotate `rsa2026` to `rsa2027` without breaking in-flight messages:

1. Generate `rsa2027.pem` and publish `rsa2027._domainkey.example.com` TXT in DNS.
2. Wait until the old DNS TTL expires so resolvers see both `rsa2026` and `rsa2027`.
3. Replace the `rsa2026` entry in `[[dkim.keys]]` with `rsa2027` and restart `worker`.
4. Keep `rsa2026` published in DNS for at least 7 days (longer than max outbound retry queues).
5. Replace `rsa2026`'s DNS value with `v=DKIM1; k=rsa; p=` (empty `p=`) to revoke it cleanly.

**Checkpoint Question 2:** Why must an old selector stay published in DNS after you stop signing with it?

---

## Step 5: Verify `Authentication-Results`, PSL, ARC & `SMTPUTF8` Tests

Run the targeted `v0.3.0` unit tests covering every component:

```bash
cargo test -p meghaduta-domain dkim_signer::tests arc::tests auth_results::tests dmarc_report::tests psl_organizational_domain
cargo test -p meghaduta-delivery relay_upgrades_via_starttls relay_require_tls_rejects
cargo test -p meghaduta-smtp smtp_strips_forged_auth_results
cargo test -p meghaduta-search tantivy_batched_commits
```

---

## Answer Key

1. **Minimum Base64 lengths:** An Ed25519 raw public key is 32 bytes (`ceil(32/3) * 4 = 44` chars, 43 without padding). An RSA key below 1024 bits is rejected per RFC 8301 (~160+ Base64 chars for the DER-encoded modulus/exponent); `ring`'s verifier enforces >= 2048-bit RSA in practice. Empty `p=` means the key has been explicitly revoked.
2. **Retaining old selectors:** Legitimate queued relays, mailing lists, and greylisted messages signed before the rollover may be verified hours or days later. Removing the DNS record immediately causes valid messages in transit to fail DKIM (and potentially DMARC `p=reject`).
