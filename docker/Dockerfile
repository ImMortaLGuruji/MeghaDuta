# syntax=docker/dockerfile:1
# Builder and runtime must share a Debian release, or binaries need a newer glibc.
FROM rust:1.90-slim-bookworm AS builder
WORKDIR /src
COPY . .
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends pkg-config ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN cargo build --release --locked --workspace --bins

FROM debian:bookworm-slim AS runtime
RUN apt-get update -qq \
    && apt-get install -y -qq --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/smtpd /usr/local/bin/
COPY --from=builder /src/target/release/imapd /usr/local/bin/
COPY --from=builder /src/target/release/pop3d /usr/local/bin/
COPY --from=builder /src/target/release/worker /usr/local/bin/
COPY --from=builder /src/target/release/meghaduta-cli /usr/local/bin/
CMD ["smtpd", "--config", "/etc/meghaduta/config.toml"]
